// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package webrtc

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/dtls/v4"
	"github.com/pion/dtls/v4/pkg/crypto/fingerprint"
	"github.com/pion/dtls/v4/pkg/protocol"
	"github.com/pion/interceptor"
	"github.com/pion/logging"
	"github.com/pion/rtcp"
	"github.com/pion/srtp/v3"
	"github.com/pion/webrtc/v4/internal/detacheddtls"
	"github.com/pion/webrtc/v4/internal/netconn"
	"github.com/pion/webrtc/v4/internal/util"
	"github.com/pion/webrtc/v4/pkg/rtcerr"
)

// DTLSTransport allows an application access to information about the DTLS
// transport over which RTP and RTCP packets are sent and received by
// RTPSender and RTPReceiver, as well other data such as SCTP packets sent
// and received by data channels.
type DTLSTransport struct {
	lock sync.RWMutex

	iceTransport          *ICETransport
	certificates          []Certificate
	remoteParameters      DTLSParameters
	remoteCertificate     []byte
	state                 DTLSTransportState
	srtpProtectionProfile srtp.ProtectionProfile
	localCryptexMode      srtp.CryptexMode // outbound (send) Cryptex mode
	remoteCryptexMode     srtp.CryptexMode // inbound (receive) Cryptex mode

	onStateChangeHandler   func(DTLSTransportState)
	internalOnCloseHandler func()

	conn     *detacheddtls.Conn
	dtlsConn *dtls.DetachedConn

	srtpSession, srtcpSession   atomic.Value
	srtpEndpoint, srtcpEndpoint *netconn.Conn
	simulcastStreams            []simulcastStreamPair
	// stopped is set by Stop. The state alone does not tell, because a peer close
	// moves a connected transport to Closed before Stop releases its resources.
	stopped      bool
	srtpReady    chan struct{}
	srtpWanted   bool // media was negotiated, guarded by lock
	srtpCanStart bool // DTLS is connected, guarded by lock

	api *API
	log logging.LeveledLogger
}

type simulcastStreamPair struct {
	srtp  *srtp.ReadStreamSRTP
	srtcp *srtp.ReadStreamSRTCP
}

type streamsForSSRCResult struct {
	rtpReadStream             *srtp.ReadStreamSRTP
	rtpInterceptor            interceptor.RTPReader
	startRTPReaderImmediately bool
	rtcpReadStream            *srtp.ReadStreamSRTCP
	rtcpInterceptor           interceptor.RTCPReader
}

type srtpRTPReader struct {
	readStream *srtp.ReadStreamSRTP
}

func (r *srtpRTPReader) Read(in []byte, a interceptor.Attributes) (int, interceptor.Attributes, error) {
	n, err := r.readStream.Read(in)
	if errors.Is(err, io.EOF) {
		// OpenReadStream returns the existing stream of a SSRC, so a stream may have more than one
		// reader: a remote description that names one RTX SSRC in several media sections, or a
		// simulcast probe still blocked on a SSRC that was declared afterwards. Closing the stream
		// only wakes up one of them, the deadline releases the others.
		_ = r.readStream.SetReadDeadline(time.Now())
	}

	return n, a, err
}

// NewDTLSTransport creates a new DTLSTransport.
// This constructor is part of the ORTC API. It is not
// meant to be used together with the basic WebRTC API.
func (api *API) NewDTLSTransport(transport *ICETransport, certificates []Certificate) (*DTLSTransport, error) {
	trans := &DTLSTransport{
		iceTransport: transport,
		api:          api,
		state:        DTLSTransportStateNew,
		srtpReady:    make(chan struct{}),
		log:          api.settingEngine.LoggerFactory.NewLogger("DTLSTransport"),
	}

	if len(certificates) > 0 {
		now := time.Now()
		for _, x509Cert := range certificates {
			if !x509Cert.Expires().IsZero() && now.After(x509Cert.Expires()) {
				return nil, &rtcerr.InvalidAccessError{Err: ErrCertificateExpired}
			}
			trans.certificates = append(trans.certificates, x509Cert)
		}
	} else {
		sk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, &rtcerr.UnknownError{Err: err}
		}
		certificate, err := GenerateCertificate(sk)
		if err != nil {
			return nil, err
		}
		trans.certificates = []Certificate{*certificate}
	}

	return trans, nil
}

// ICETransport returns the currently-configured *ICETransport or nil
// if one has not been configured.
func (t *DTLSTransport) ICETransport() *ICETransport {
	t.lock.RLock()
	defer t.lock.RUnlock()

	return t.iceTransport
}

// onStateChange notifies the handler after the state has been published.
// The caller must not hold the lock.
func (t *DTLSTransport) onStateChange(state DTLSTransportState) {
	t.lock.RLock()
	handler := t.onStateChangeHandler
	current := t.state
	t.lock.RUnlock()

	if handler != nil && current == state {
		handler(state)
	}
}

// OnStateChange sets a handler that is fired when the DTLS
// connection state changes.
func (t *DTLSTransport) OnStateChange(f func(DTLSTransportState)) {
	t.lock.Lock()
	defer t.lock.Unlock()
	t.onStateChangeHandler = f
}

// State returns the current dtls transport state.
func (t *DTLSTransport) State() DTLSTransportState {
	t.lock.RLock()
	defer t.lock.RUnlock()

	return t.state
}

// WriteRTCP sends a user provided RTCP packet to the connected peer. If no peer is connected the
// packet is discarded.
func (t *DTLSTransport) WriteRTCP(pkts []rtcp.Packet) (int, error) {
	if err := t.wantSRTP(); err != nil {
		return 0, err
	}
	raw, err := rtcp.Marshal(pkts)
	if err != nil {
		return 0, err
	}

	srtcpSession, err := t.getSRTCPSession()
	if err != nil {
		return 0, err
	}

	writeStream, err := srtcpSession.OpenWriteStream()
	if err != nil {
		// nolint
		return 0, fmt.Errorf("%w: %v", errPeerConnWriteRTCPOpenWriteStream, err)
	}

	return writeStream.Write(raw)
}

// GetLocalParameters returns the DTLS parameters of the local DTLSTransport upon construction.
func (t *DTLSTransport) GetLocalParameters() (DTLSParameters, error) {
	fingerprints := []DTLSFingerprint{}

	for _, c := range t.certificates {
		prints, err := c.GetFingerprints()
		if err != nil {
			return DTLSParameters{}, err
		}

		fingerprints = append(fingerprints, prints...)
	}

	return DTLSParameters{
		Role:         DTLSRoleAuto, // always returns the default role
		Fingerprints: fingerprints,
	}, nil
}

// GetRemoteCertificate returns the certificate chain in use by the remote side
// returns an empty list prior to selection of the remote certificate.
func (t *DTLSTransport) GetRemoteCertificate() []byte {
	t.lock.RLock()
	defer t.lock.RUnlock()

	return t.remoteCertificate
}

// wantSRTP starts the SRTP sessions now, or once DTLS connects. It is called
// when a negotiation brings media.
func (t *DTLSTransport) wantSRTP() error {
	t.lock.Lock()
	defer t.lock.Unlock()
	if t.srtpWanted {
		return nil
	}
	t.srtpWanted = true
	if !t.srtpCanStart {
		return nil
	}

	return t.startSRTP()
}

// startSRTP requires the caller holds the lock.
func (t *DTLSTransport) startSRTP() error { //nolint:cyclop
	srtpConfig := &srtp.Config{
		Profile:       t.srtpProtectionProfile,
		BufferFactory: t.api.settingEngine.BufferFactory,
		LoggerFactory: t.api.settingEngine.LoggerFactory,
	}

	// RFC 9335 Section 4: a=cryptex declares the advertising endpoint's own receive support, so the
	// outbound (local, what we send) and inbound (remote, what we accept receiving) modes may differ
	// when the offer/answer exchange was asymmetric.
	if t.localCryptexMode == srtp.CryptexModeEnabled || t.localCryptexMode == srtp.CryptexModeRequired {
		srtpConfig.LocalOptions = append(srtpConfig.LocalOptions, srtp.Cryptex(t.localCryptexMode))
	}
	if t.remoteCryptexMode == srtp.CryptexModeEnabled || t.remoteCryptexMode == srtp.CryptexModeRequired {
		srtpConfig.RemoteOptions = append(srtpConfig.RemoteOptions, srtp.Cryptex(t.remoteCryptexMode))
	}

	if t.api.settingEngine.replayProtection.SRTP != nil {
		srtpConfig.RemoteOptions = append(
			srtpConfig.RemoteOptions,
			srtp.SRTPReplayProtection(*t.api.settingEngine.replayProtection.SRTP),
		)
	}

	if t.api.settingEngine.disableSRTPReplayProtection {
		srtpConfig.RemoteOptions = append(
			srtpConfig.RemoteOptions,
			srtp.SRTPNoReplayProtection(),
		)
	}

	if t.api.settingEngine.replayProtection.SRTCP != nil {
		srtpConfig.RemoteOptions = append(
			srtpConfig.RemoteOptions,
			srtp.SRTCPReplayProtection(*t.api.settingEngine.replayProtection.SRTCP),
		)
	}

	if t.api.settingEngine.disableSRTCPReplayProtection {
		srtpConfig.RemoteOptions = append(
			srtpConfig.RemoteOptions,
			srtp.SRTCPNoReplayProtection(),
		)
	}

	connState, ok := t.dtlsConn.ConnectionState()
	if !ok {
		// nolint
		return fmt.Errorf("%w: Failed to get DTLS ConnectionState", errDtlsKeyExtractionFailed)
	}

	err := srtpConfig.ExtractSessionKeysFromDTLS(&connState, t.role() == DTLSRoleClient)
	if err != nil {
		// nolint
		return fmt.Errorf("%w: %v", errDtlsKeyExtractionFailed, err)
	}

	srtpSession, err := srtp.NewSessionSRTP(t.srtpEndpoint, srtpConfig)
	if err != nil {
		// nolint
		return fmt.Errorf("%w: %v", errFailedToStartSRTP, err)
	}

	srtcpSession, err := srtp.NewSessionSRTCP(t.srtcpEndpoint, srtpConfig)
	if err != nil {
		// nolint
		return fmt.Errorf("%w: %v", errFailedToStartSRTCP, err)
	}

	t.srtpSession.Store(srtpSession)
	t.srtcpSession.Store(srtcpSession)
	close(t.srtpReady)

	return nil
}

func (t *DTLSTransport) getSRTPSession() (*srtp.SessionSRTP, error) {
	if value, ok := t.srtpSession.Load().(*srtp.SessionSRTP); ok {
		return value, nil
	}

	return nil, errDtlsTransportNotStarted
}

func (t *DTLSTransport) getSRTCPSession() (*srtp.SessionSRTCP, error) {
	if value, ok := t.srtcpSession.Load().(*srtp.SessionSRTCP); ok {
		return value, nil
	}

	return nil, errDtlsTransportNotStarted
}

func (t *DTLSTransport) role() DTLSRole {
	// If remote has an explicit role use the inverse
	switch t.remoteParameters.Role {
	case DTLSRoleClient:
		return DTLSRoleServer
	case DTLSRoleServer:
		return DTLSRoleClient
	default:
	}

	// If SettingEngine has an explicit role
	switch t.api.settingEngine.answeringDTLSRole {
	case DTLSRoleServer:
		return DTLSRoleServer
	case DTLSRoleClient:
		return DTLSRoleClient
	default:
	}

	// Remote was auto and no explicit role was configured via SettingEngine
	if t.iceTransport.Role() == ICERoleControlling {
		return DTLSRoleServer
	}

	return defaultDtlsRoleAnswer
}

// Start DTLS transport negotiation with the parameters of the remote DTLS transport.
func (t *DTLSTransport) Start(remoteParameters DTLSParameters) error {
	return t.start(remoteParameters, t.api.settingEngine.dtls.connectContextMaker)
}

// StartContext starts DTLS negotiation. Canceling ctx interrupts the handshake.
//
//nolint:contextcheck
func (t *DTLSTransport) StartContext(ctx context.Context, remoteParameters DTLSParameters) error {
	return t.start(remoteParameters, func() (context.Context, func()) { return ctx, nil })
}

//nolint:cyclop
func (t *DTLSTransport) start(
	remoteParameters DTLSParameters, newContext func() (context.Context, func()),
) error {
	t.lock.Lock()
	if err := t.ensureICEConn(); err != nil {
		t.lock.Unlock()

		return err
	}
	if t.state != DTLSTransportStateNew {
		state := t.state
		t.lock.Unlock()

		return &rtcerr.InvalidStateError{Err: fmt.Errorf("%w: %s", errInvalidDTLSStart, state)}
	}
	if t.srtpEndpoint == nil {
		t.srtpEndpoint = t.iceTransport.newEndpoint(iceEndpointSRTP)
		t.srtcpEndpoint = t.iceTransport.newEndpoint(iceEndpointSRTCP)
	}
	t.remoteParameters, t.remoteCertificate = remoteParameters, nil
	conn, cert, role := t.conn, t.certificates[0], t.role()
	t.state = DTLSTransportStateConnecting
	t.lock.Unlock()

	t.onStateChange(DTLSTransportStateConnecting)

	ctx := context.Background()
	if newContext != nil {
		var cancel func()
		ctx, cancel = newContext()
		if cancel != nil {
			defer cancel()
		}
	}
	dtlsConn, err := t.connectDTLS(ctx, role, t.dtlsSharedOptions(tls.Certificate{
		Certificate: [][]byte{cert.x509Cert.Raw}, PrivateKey: cert.privateKey,
	}))
	if err != nil {
		return t.failStart(err)
	}

	t.lock.Lock()
	if t.state != DTLSTransportStateConnecting {
		state := t.state
		t.lock.Unlock()
		_ = dtlsConn.Close()

		return &rtcerr.InvalidStateError{Err: fmt.Errorf("%w: %s", errInvalidDTLSStart, state)}
	}
	if conn == nil {
		startFinished, cancel := context.WithCancel(context.WithoutCancel(ctx))
		defer cancel()
		conn = detacheddtls.New(detacheddtls.Config{
			WriteDatagram:      t.iceTransport.write,
			SetDatagramHandler: t.iceTransport.setDTLSHandler,
			PiggybackDatagrams: t.spedPiggyback(),
			TransportClosed:    t.iceTransport.readLoopFinished(),
			NetConn: netconn.Config{
				LocalAddr:        t.iceTransport.localAddr,
				RemoteAddr:       t.iceTransport.remoteAddr,
				SetWriteDeadline: t.iceTransport.setWriteDeadline,
			},
			OnClose: func() {
				go func() {
					<-startFinished.Done()
					t.lock.Lock()
					closed := false
					// Only a clean close of a connected transport moves DTLS to
					// Closed; a handshake failure leaves the Failed state failStart
					// already set. internalOnCloseHandler fires on either, so DTLS
					// failure (e.g. bad fingerprint) also closes the PeerConnection,
					// matching the pre-DetachedConn mux behavior. It self-guards on
					// isClosed/disableCloseByDTLS. detacheddtls only exists once the
					// handshake started, so pre-handshake failures never reach here.
					if t.state == DTLSTransportStateConnected {
						t.state = DTLSTransportStateClosed
						closed = true
					}
					handler := t.internalOnCloseHandler
					t.lock.Unlock()
					if closed {
						t.onStateChange(DTLSTransportStateClosed)
					}
					if handler != nil {
						handler()
					}
				}()
			},
		})
		t.conn = conn
	}
	t.dtlsConn = dtlsConn
	t.lock.Unlock()

	if t.api.settingEngine.enableSped {
		sconn := conn
		t.iceTransport.SetDtlsCallback(func(packet []byte, _ net.Addr) {
			t.iceTransport.ReportDtlsPacket(packet)
			if herr := sconn.HandleDatagram(packet); herr != nil {
				t.log.Warnf("sped: handle inbound datagram: %v", herr)
			}
		})
	}

	err = conn.Start(ctx, dtlsConn)
	if err == nil {
		err = t.completeStart(dtlsConn)
	}
	if err != nil {
		return t.failStart(err)
	}

	return nil
}

func (t *DTLSTransport) dtlsSharedOptions(certificate tls.Certificate) []dtls.Option {
	sharedOpts := []dtls.Option{
		dtls.WithMinVersion(cmp.Or(t.api.settingEngine.dtls.minVersion, protocol.Version1_2)),
		dtls.WithMaxVersion(cmp.Or(t.api.settingEngine.dtls.maxVersion, protocol.Version1_3)),
		dtls.WithCertificates(certificate),
		dtls.WithSRTPProtectionProfiles(t.srtpProtectionProfiles()...),
		dtls.WithExtendedMasterSecret(t.api.settingEngine.dtls.extendedMasterSecret),
		// DTLS runs over ICE, which checks the remote source address, so skipping the
		// built-in peer-certificate verification here is acceptable.
		dtls.WithInsecureSkipVerify(true),
		dtls.WithLoggerFactory(t.api.settingEngine.LoggerFactory),
		dtls.WithVerifyPeerCertificate(t.verifyPeerCertificateFunc()),
	}

	if t.api.settingEngine.dtls.customCipherSuites != nil {
		sharedOpts = append(
			sharedOpts,
			dtls.WithCustomCipherSuites(t.api.settingEngine.dtls.customCipherSuites),
		)
	}

	// For SPED the handshake is piggybacked on STUN rather than timer-driven, so a longer
	// flight interval may be preferable; left as configured unless explicitly overridden.
	if t.api.settingEngine.dtls.retransmissionInterval > 0 {
		sharedOpts = append(
			sharedOpts,
			dtls.WithFlightInterval(t.api.settingEngine.dtls.retransmissionInterval),
		)
	}

	if t.api.settingEngine.replayProtection.DTLS != nil {
		sharedOpts = append(
			sharedOpts,
			dtls.WithReplayProtectionWindow(int(*t.api.settingEngine.replayProtection.DTLS)), //nolint:gosec // G115
		)
	}

	if t.api.settingEngine.dtls.cipherSuites != nil {
		sharedOpts = append(
			sharedOpts,
			dtls.WithCipherSuites(t.api.settingEngine.dtls.cipherSuites...),
		)
	}

	if len(t.api.settingEngine.dtls.ellipticCurves) > 0 {
		sharedOpts = append(
			sharedOpts,
			dtls.WithEllipticCurves(t.api.settingEngine.dtls.ellipticCurves...),
		)
	}

	if t.api.settingEngine.dtls.rootCAs != nil {
		sharedOpts = append(sharedOpts, dtls.WithRootCAs(t.api.settingEngine.dtls.rootCAs))
	}

	if t.api.settingEngine.dtls.keyLogWriter != nil {
		sharedOpts = append(sharedOpts, dtls.WithKeyLogWriter(t.api.settingEngine.dtls.keyLogWriter))
	}

	if len(t.api.settingEngine.dtls.supportedProtocols) > 0 {
		sharedOpts = append(
			sharedOpts,
			dtls.WithSupportedProtocols(t.api.settingEngine.dtls.supportedProtocols...),
		)
	}

	if t.api.settingEngine.enableSped {
		// Shrink records so a flight (including post-quantum key shares) fits into
		// a STUN attribute without IP fragmentation, like libwebrtc.
		sharedOpts = append(sharedOpts, dtls.WithMTU(spedDTLSMTU))
	}

	return sharedOpts
}

func (t *DTLSTransport) srtpProtectionProfiles() []dtls.SRTPProtectionProfile {
	if len(t.api.settingEngine.srtpProtectionProfiles) > 0 {
		return t.api.settingEngine.srtpProtectionProfiles
	}

	return defaultSrtpProtectionProfiles()
}

func (t *DTLSTransport) verifyPeerCertificateFunc() func([][]byte, [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errNoRemoteCertificate
		}

		t.lock.Lock()
		defer t.lock.Unlock()
		t.remoteCertificate = rawCerts[0]

		if t.api.settingEngine.disableCertificateFingerprintVerification {
			return nil
		}

		parsedRemoteCert, err := x509.ParseCertificate(t.remoteCertificate)
		if err != nil {
			return err
		}

		return t.validateFingerPrint(parsedRemoteCert)
	}
}

// spedDTLSMTU leaves room for the STUN overhead when a flight is embedded.
const spedDTLSMTU = 900

// spedRemoteAddr stands in as the DTLS peer address until ICE selects a pair, so
// SPED can start the handshake immediately (piggybacking the ClientHello into the
// first STUN) instead of waiting for connectivity checks to finish. Datagrams are
// routed via ICE/Piggyback, not this address, so the placeholder is never dialed.
var spedRemoteAddr = &net.UDPAddr{} //nolint:gochecknoglobals

// dtlsRemoteAddr is the address connectDTLS creates the association with. For SPED
// it returns the placeholder before a pair exists so the handshake can fold into
// ICE; otherwise it waits for the real selected-pair address.
func (t *DTLSTransport) dtlsRemoteAddr() net.Addr {
	if addr := t.iceTransport.remoteAddr(); addr != nil || !t.api.settingEngine.enableSped {
		return addr
	}

	return spedRemoteAddr
}

// spedPiggyback returns the outbound-datagram hook for detacheddtls, or nil when
// SPED is disabled. Each batch is one handshake flight; the last datagram marks
// the end of the flight for the ICE agent.
func (t *DTLSTransport) spedPiggyback() func([][]byte) (bool, error) {
	if !t.api.settingEngine.enableSped {
		return nil
	}

	return func(datagrams [][]byte) (bool, error) {
		consumed := true
		for i, datagram := range datagrams {
			if !t.iceTransport.Piggyback(datagram, i == len(datagrams)-1) {
				consumed = false
			}
		}

		return consumed, nil
	}
}

func (t *DTLSTransport) connectDTLS(
	ctx context.Context, role DTLSRole, opts []dtls.Option,
) (*dtls.DetachedConn, error) {
	for {
		if t.State() == DTLSTransportStateClosed || t.iceTransport.State() == ICETransportStateClosed ||
			t.iceTransport.State() == ICETransportStateFailed {
			return nil, io.ErrClosedPipe
		}
		if addr := t.dtlsRemoteAddr(); addr != nil {
			if role == DTLSRoleClient {
				return dtls.DetachedClient(addr, t.toDTLSClientOptions(opts)...)
			}

			return dtls.DetachedServer(addr, t.toDTLSServerOptions(opts)...)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-t.iceTransport.connectionChanged:
		}
	}
}

func (t *DTLSTransport) toDTLSServerOptions(sharedOpts []dtls.Option) []dtls.ServerOption {
	serverOpts := make([]dtls.ServerOption, 0, len(sharedOpts)+5)
	for _, opt := range sharedOpts {
		serverOpts = append(serverOpts, opt)
	}

	clientAuth := dtls.RequireAnyClientCert
	if t.api.settingEngine.dtls.clientAuth != nil {
		clientAuth = *t.api.settingEngine.dtls.clientAuth
	}

	serverOpts = append(serverOpts,
		dtls.WithClientAuth(clientAuth),
		dtls.WithClientCAs(t.api.settingEngine.dtls.clientCAs),
		dtls.WithInsecureSkipVerifyHello(
			t.api.settingEngine.dtls.insecureSkipHelloVerify || t.api.settingEngine.enableSped,
		),
	)

	if t.api.settingEngine.dtls.serverHelloMessageHook != nil {
		serverOpts = append(
			serverOpts,
			dtls.WithServerHelloMessageHook(t.api.settingEngine.dtls.serverHelloMessageHook),
		)
	}

	if t.api.settingEngine.dtls.certificateRequestMessageHook != nil {
		serverOpts = append(
			serverOpts,
			dtls.WithCertificateRequestMessageHook(t.api.settingEngine.dtls.certificateRequestMessageHook),
		)
	}

	return serverOpts
}

func (t *DTLSTransport) toDTLSClientOptions(sharedOpts []dtls.Option) []dtls.ClientOption {
	clientOpts := make([]dtls.ClientOption, 0, len(sharedOpts)+1)
	for _, opt := range sharedOpts {
		clientOpts = append(clientOpts, opt)
	}

	if t.api.settingEngine.dtls.clientHelloMessageHook != nil {
		clientOpts = append(
			clientOpts,
			dtls.WithClientHelloMessageHook(t.api.settingEngine.dtls.clientHelloMessageHook),
		)
	}

	return clientOpts
}

func (t *DTLSTransport) completeStart(dtlsConn *dtls.DetachedConn) error {
	srtpProtectionProfile, err := srtpProtectionProfileFromDTLSConn(dtlsConn)

	t.lock.Lock()
	if t.state != DTLSTransportStateConnecting {
		t.lock.Unlock()

		return io.ErrClosedPipe
	}
	// WebRTC requires a peer certificate even when DTLS client auth is optional.
	if err == nil && len(t.remoteCertificate) == 0 {
		err = errNoRemoteCertificate
	}
	// The handshake is over either way, so ICE stops carrying DTLS on STUN.
	t.stopSped()
	if err != nil {
		t.lock.Unlock()

		return err
	}
	t.srtpProtectionProfile = srtpProtectionProfile
	t.state = DTLSTransportStateConnected

	// SRTP starts once media is negotiated, so data-only connections have no SRTP sessions.
	t.srtpCanStart = true
	if t.srtpWanted {
		err = t.startSRTP()
	}
	t.lock.Unlock()

	t.onStateChange(DTLSTransportStateConnected)

	return err
}

func (t *DTLSTransport) failStart(err error) error {
	t.lock.Lock()
	failed := false
	if t.state != DTLSTransportStateClosed {
		t.state = DTLSTransportStateFailed
		failed = true
	}
	conn := t.conn
	t.conn, t.dtlsConn = nil, nil
	t.lock.Unlock()
	// The PeerConnection may outlive a failed handshake (DisableCloseByDTLS), so
	// ICE must stop piggybacking stale flights and feeding the dead conn.
	t.stopSped()
	if failed {
		t.onStateChange(DTLSTransportStateFailed)
	}
	if conn != nil {
		_ = conn.Close()
	}

	return err
}

// stopSped ends DTLS-in-STUN on the ICE transport. It is idempotent.
func (t *DTLSTransport) stopSped() {
	if !t.api.settingEngine.enableSped {
		return
	}
	// A closed ICE transport has no agent left to piggyback on.
	if t.iceTransport.State() != ICETransportStateClosed {
		t.iceTransport.Piggyback(nil, true)
	}
	t.iceTransport.SetDtlsCallback(nil)
}

func srtpProtectionProfileFromDTLSConn(dtlsConn *dtls.DetachedConn) (srtp.ProtectionProfile, error) {
	srtpProfile, ok := dtlsConn.SelectedSRTPProtectionProfile()
	if !ok {
		return 0, ErrNoSRTPProtectionProfile
	}

	return srtpProtectionProfileFromDTLS(srtpProfile)
}

func srtpProtectionProfileFromDTLS(srtpProfile dtls.SRTPProtectionProfile) (srtp.ProtectionProfile, error) {
	switch srtpProfile {
	case dtls.SRTP_AEAD_AES_128_GCM:
		return srtp.ProtectionProfileAeadAes128Gcm, nil
	case dtls.SRTP_AEAD_AES_256_GCM:
		return srtp.ProtectionProfileAeadAes256Gcm, nil
	case dtls.SRTP_AES128_CM_HMAC_SHA1_80:
		return srtp.ProtectionProfileAes128CmHmacSha1_80, nil
	case dtls.SRTP_NULL_HMAC_SHA1_80:
		return srtp.ProtectionProfileNullHmacSha1_80, nil
	default:
		return 0, ErrNoSRTPProtectionProfile
	}
}

// Stop stops and closes the DTLSTransport object.
func (t *DTLSTransport) Stop() error {
	t.lock.Lock()
	if t.stopped {
		t.lock.Unlock()

		return nil
	}
	t.stopped = true
	conn := t.conn
	simulcastStreams := t.simulcastStreams
	t.simulcastStreams = nil
	wasClosed := t.state == DTLSTransportStateClosed
	t.state = DTLSTransportStateClosed
	t.lock.Unlock()
	if !wasClosed {
		t.onStateChange(DTLSTransportStateClosed)
	}
	if t.iceTransport != nil {
		t.iceTransport.notifyConnectionChanged()
	}

	return t.closeResources(conn, simulcastStreams)
}

// closeResources closes the SRTP sessions, the simulcast streams and the DTLS
// connection, and returns their errors.
func (t *DTLSTransport) closeResources(conn *detacheddtls.Conn, simulcastStreams []simulcastStreamPair) error {
	var closeErrs []error

	if srtpSession, err := t.getSRTPSession(); err == nil && srtpSession != nil {
		closeErrs = append(closeErrs, srtpSession.Close())
	}

	if srtcpSession, err := t.getSRTCPSession(); err == nil && srtcpSession != nil {
		closeErrs = append(closeErrs, srtcpSession.Close())
	}

	for i := range simulcastStreams {
		closeErrs = append(closeErrs, simulcastStreams[i].srtp.Close())
		closeErrs = append(closeErrs, simulcastStreams[i].srtcp.Close())
	}

	if conn != nil {
		// dtls connection may be closed on sctp close.
		if err := conn.Close(); err != nil && !errors.Is(err, dtls.ErrConnClosed) {
			closeErrs = append(closeErrs, err)
		}
	}

	return util.FlattenErrs(closeErrs)
}

func (t *DTLSTransport) validateFingerPrint(remoteCert *x509.Certificate) error {
	for _, fp := range t.remoteParameters.Fingerprints {
		hashAlgo, err := fingerprint.HashFromString(fp.Algorithm)
		if err != nil {
			return err
		}

		remoteValue, err := fingerprint.Fingerprint(remoteCert, hashAlgo)
		if err != nil {
			return err
		}

		if strings.EqualFold(remoteValue, fp.Value) {
			return nil
		}
	}

	return errNoMatchingCertificateFingerprint
}

func (t *DTLSTransport) ensureICEConn() error {
	if t.iceTransport == nil {
		return errICEConnectionNotStarted
	}

	return nil
}

// storeSimulcastStream keeps the streams so that Stop can close them.
// It returns false if the transport has already stopped or closed.
func (t *DTLSTransport) storeSimulcastStream(
	srtpReadStream *srtp.ReadStreamSRTP,
	srtcpReadStream *srtp.ReadStreamSRTCP,
) bool {
	t.lock.Lock()
	defer t.lock.Unlock()

	if t.stopped || t.state == DTLSTransportStateClosed {
		return false
	}

	t.simulcastStreams = append(t.simulcastStreams, simulcastStreamPair{srtpReadStream, srtcpReadStream})

	return true
}

// removeSimulcastStream forgets the streams after the RTPReceiver that used them has closed them.
func (t *DTLSTransport) removeSimulcastStream(srtpReadStream *srtp.ReadStreamSRTP) {
	t.lock.Lock()
	defer t.lock.Unlock()

	t.simulcastStreams = slices.DeleteFunc(t.simulcastStreams, func(pair simulcastStreamPair) bool {
		return pair.srtp == srtpReadStream
	})
}

func (t *DTLSTransport) streamsForSSRC(
	ssrc SSRC,
	streamInfo *interceptor.StreamInfo,
) (*streamsForSSRCResult, error) {
	if err := t.wantSRTP(); err != nil {
		return nil, err
	}
	srtpSession, err := t.getSRTPSession()
	if err != nil {
		return nil, err
	}

	rtpReadStream, err := srtpSession.OpenReadStream(uint32(ssrc))
	if err != nil {
		return nil, err
	}

	srtcpSession, err := t.getSRTCPSession()
	if err != nil {
		return nil, err
	}

	rtcpReadStream, err := srtcpSession.OpenReadStream(uint32(ssrc))
	if err != nil {
		return nil, err
	}

	rtpReader := &srtpRTPReader{readStream: rtpReadStream}
	rtpInterceptor := t.api.interceptor.BindRemoteStream(streamInfo, rtpReader)

	rtcpInterceptor := t.api.interceptor.BindRTCPReader(interceptor.RTCPReaderFunc(
		func(in []byte, a interceptor.Attributes) (n int, attributes interceptor.Attributes, err error) {
			n, err = rtcpReadStream.Read(in)

			return n, a, err
		}),
	)

	return &streamsForSSRCResult{
		rtpReadStream:             rtpReadStream,
		rtpInterceptor:            rtpInterceptor,
		startRTPReaderImmediately: rtpInterceptor != rtpReader && t.api.settingEngine.BufferFactory == nil,
		rtcpReadStream:            rtcpReadStream,
		rtcpInterceptor:           rtcpInterceptor,
	}, nil
}

func (t *DTLSTransport) getLocalCryptexMode() srtp.CryptexMode {
	t.lock.RLock()
	defer t.lock.RUnlock()

	return t.localCryptexMode
}

func (t *DTLSTransport) setLocalCryptexMode(mode srtp.CryptexMode) {
	t.lock.Lock()
	defer t.lock.Unlock()

	t.localCryptexMode = mode
}

func (t *DTLSTransport) getRemoteCryptexMode() srtp.CryptexMode {
	t.lock.RLock()
	defer t.lock.RUnlock()

	return t.remoteCryptexMode
}

func (t *DTLSTransport) setRemoteCryptexMode(mode srtp.CryptexMode) {
	t.lock.Lock()
	defer t.lock.Unlock()

	t.remoteCryptexMode = mode
}

// updateCryptexModes applies localMode/remoteMode to the respective direction of the
// already-started SRTP session, if any, and updates the bookkeeping used by
// getLocalCryptexMode/getRemoteCryptexMode. SRTCP is unaffected by Cryptex mode and is not updated.
func (t *DTLSTransport) updateCryptexModes(localMode, remoteMode srtp.CryptexMode) error {
	t.lock.Lock()
	defer t.lock.Unlock()

	srtpSession, err := t.getSRTPSession()
	sessionStarted := err == nil && srtpSession != nil

	if localMode != t.localCryptexMode {
		if sessionStarted {
			if err := srtpSession.UpdateLocalOptions(srtp.Cryptex(localMode)); err != nil {
				return err
			}
		}
		t.localCryptexMode = localMode
	}

	if remoteMode != t.remoteCryptexMode {
		if sessionStarted {
			if err := srtpSession.UpdateRemoteOptions(srtp.Cryptex(remoteMode)); err != nil {
				return err
			}
		}
		t.remoteCryptexMode = remoteMode
	}

	return nil
}

// rtpHeaderEncryptionNegotiated reports if RFC 9335 RTP Header Extension Encryption ("Cryptex")
// has been negotiated and is enabled for this transceiver.
func (t *DTLSTransport) rtpHeaderEncryptionNegotiated() bool {
	t.lock.RLock()
	defer t.lock.RUnlock()

	return t.localCryptexMode == srtp.CryptexModeEnabled || t.localCryptexMode == srtp.CryptexModeRequired
}

func (t *DTLSTransport) collectStats(collector *statsReportCollector) {
	collector.Collecting()
	stats := t.iceTransport.Stats()

	t.lock.RLock()
	stats.DTLSState = t.state
	if t.dtlsConn != nil {
		stats.SRTPCipher = t.srtpProtectionProfile.String()
		if state, ok := t.dtlsConn.ConnectionState(); ok {
			stats.TLSVersion = fmt.Sprintf("%04X", uint16(state.NegotiatedVersion()))
			stats.DTLSCipher = state.CipherSuiteID.String()
		}
	}
	t.lock.RUnlock()

	collector.Collect(stats.ID, stats)
}
