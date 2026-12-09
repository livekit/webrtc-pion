// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package webrtc

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/transport/v5/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// spedLifecycleCase is one SPED setup: which side is the DTLS server, and
// whether the answerer is ICE-lite like an SFU.
type spedLifecycleCase struct {
	name       string
	liteAnswer bool
	modify     func(string) string
}

func spedLifecycleCases() []spedLifecycleCase {
	return []spedLifecycleCase{
		{name: "answer_dtls_client", modify: func(s string) string { return s }},
		{name: "answer_dtls_server", modify: func(s string) string {
			return strings.ReplaceAll(s, "setup:actpass", "setup:active")
		}},
		{name: "lite_answer", liteAnswer: true, modify: func(s string) string { return s }},
	}
}

func newSpedLifecyclePair(t *testing.T, liteAnswer bool) (*PeerConnection, *PeerConnection) {
	t.Helper()

	newPC := func(lite bool) *PeerConnection {
		se := SettingEngine{}
		se.EnableSped(true)
		se.SetLite(lite)
		if lite {
			se.SetNetworkTypes([]NetworkType{NetworkTypeUDP4})
		}
		pc, err := NewAPI(WithSettingEngine(se)).NewPeerConnection(Configuration{})
		require.NoError(t, err)

		return pc
	}

	return newPC(false), newPC(liteAnswer)
}

// dtlsStateRecorder records the DTLS transport states. It calls State() from the
// handler, which deadlocks if the handler runs while the transport lock is held.
type dtlsStateRecorder struct {
	mu         sync.Mutex
	states     []DTLSTransportState
	mismatches []string
}

func (r *dtlsStateRecorder) attach(transport *DTLSTransport) {
	transport.OnStateChange(func(state DTLSTransportState) {
		current := transport.State()
		r.mu.Lock()
		defer r.mu.Unlock()
		r.states = append(r.states, state)
		if current != state && current != DTLSTransportStateClosed && current != DTLSTransportStateFailed {
			r.mismatches = append(r.mismatches, current.String()+" during "+state.String())
		}
	})
}

func (r *dtlsStateRecorder) snapshot() []DTLSTransportState {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]DTLSTransportState{}, r.states...)
}

func (r *dtlsStateRecorder) requireConsistent(t *testing.T, name string) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	assert.Empty(t, r.mismatches, "%s: State() disagreed with the notified state", name)
}

// startVideo adds a video track to offer and counts the RTP packets answer receives.
func startVideo(t *testing.T, offer, answer *PeerConnection) (*TrackLocalStaticSample, *atomic.Int64) {
	t.Helper()

	track, err := NewTrackLocalStaticSample(RTPCodecCapability{MimeType: MimeTypeVP8}, "video", "sped")
	require.NoError(t, err)
	_, err = offer.AddTrack(track)
	require.NoError(t, err)

	var received atomic.Int64
	answer.OnTrack(func(remote *TrackRemote, _ *RTPReceiver) {
		for {
			if _, _, readErr := remote.ReadRTP(); readErr != nil {
				return
			}
			received.Add(1)
		}
	})

	return track, &received
}

func requireMoreRTP(t *testing.T, received *atomic.Int64, want int64, phase string) {
	t.Helper()

	start := received.Load()
	require.Eventuallyf(t, func() bool { return received.Load() >= start+want }, 10*time.Second,
		20*time.Millisecond, "%s: received %d RTP packets, want %d more", phase, received.Load()-start, want)
}

func requireDataChannelEcho(t *testing.T, offer, answer *PeerConnection, label string) {
	t.Helper()

	answer.OnDataChannel(func(dc *DataChannel) {
		dc.OnMessage(func(msg DataChannelMessage) {
			assert.NoError(t, dc.Send(msg.Data))
		})
	})

	dc, err := offer.CreateDataChannel(label, nil)
	require.NoError(t, err)
	echoed := make(chan struct{})
	var once sync.Once
	dc.OnMessage(func(DataChannelMessage) { once.Do(func() { close(echoed) }) })
	dc.OnOpen(func() { assert.NoError(t, dc.SendText("ping")) })

	select {
	case <-echoed:
	case <-time.After(10 * time.Second):
		require.FailNow(t, "data channel echo timed out")
	}
}

// TestSpedMediaDataAndClose runs SRTP and SCTP over a SPED handshake, then closes
// one side and checks the other side's DTLS transport and PeerConnection close
// without leaking goroutines.
func TestSpedMediaDataAndClose(t *testing.T) {
	for _, tc := range spedLifecycleCases() {
		t.Run(tc.name, func(t *testing.T) {
			lim := test.TimeOut(45 * time.Second)
			defer lim.Stop()
			report := test.CheckRoutines(t)
			defer report()

			offer, answer := newSpedLifecyclePair(t, tc.liteAnswer)
			var offerStates, answerStates dtlsStateRecorder
			offerStates.attach(offer.SCTP().Transport())
			answerStates.attach(answer.SCTP().Transport())

			track, received := startVideo(t, offer, answer)
			_, err := offer.CreateDataChannel("init", nil)
			require.NoError(t, err)

			connected := untilConnectionState(PeerConnectionStateConnected, offer, answer)
			require.NoError(t, signalPairWithModification(offer, answer, tc.modify))
			<-connected
			requireSpedActive(t, offer)
			requireSpedActive(t, answer)

			done := make(chan struct{})
			sendDone := make(chan struct{})
			go func() {
				defer close(sendDone)
				sendVideoUntilDone(t, done, []*TrackLocalStaticSample{track})
			}()

			requireMoreRTP(t, received, 20, "after SPED handshake")
			requireDataChannelEcho(t, offer, answer, "echo")

			close(done)
			<-sendDone

			// The answer closes first; the offer sees the peer close through DTLS.
			offerClosed := untilConnectionState(PeerConnectionStateClosed, offer)
			require.NoError(t, answer.Close())
			select {
			case <-offerClosed:
			case <-time.After(10 * time.Second):
				require.FailNow(t, "offer did not close after the answer closed")
			}
			require.NoError(t, offer.Close())

			offerStates.requireConsistent(t, "offerer")
			answerStates.requireConsistent(t, "answerer")
			for name, states := range map[string][]DTLSTransportState{
				"offerer": offerStates.snapshot(), "answerer": answerStates.snapshot(),
			} {
				require.NotEmpty(t, states, name)
				assert.Equal(t, DTLSTransportStateConnecting, states[0], "%s states %v", name, states)
				assert.Contains(t, states, DTLSTransportStateConnected, "%s states %v", name, states)
				assert.Equal(t, DTLSTransportStateClosed, states[len(states)-1], "%s states %v", name, states)
				closedCount := 0
				for _, s := range states {
					if s == DTLSTransportStateClosed {
						closedCount++
					}
				}
				assert.Equal(t, 1, closedCount, "%s states %v", name, states)
			}
		})
	}
}

// TestSpedICERestartKeepsMedia restarts ICE on a SPED connection, as a client does
// when it moves to a new network path, and checks media and data keep flowing on
// the same DTLS association.
func TestSpedICERestartKeepsMedia(t *testing.T) {
	for _, tc := range spedLifecycleCases() {
		t.Run(tc.name, func(t *testing.T) {
			lim := test.TimeOut(60 * time.Second)
			defer lim.Stop()
			report := test.CheckRoutines(t)
			defer report()

			offer, answer := newSpedLifecyclePair(t, tc.liteAnswer)
			var offerStates, answerStates dtlsStateRecorder
			offerStates.attach(offer.SCTP().Transport())
			answerStates.attach(answer.SCTP().Transport())

			track, received := startVideo(t, offer, answer)
			_, err := offer.CreateDataChannel("init", nil)
			require.NoError(t, err)

			connected := untilConnectionState(PeerConnectionStateConnected, offer, answer)
			require.NoError(t, signalPairWithModification(offer, answer, tc.modify))
			<-connected

			done := make(chan struct{})
			sendDone := make(chan struct{})
			go func() {
				defer close(sendDone)
				sendVideoUntilDone(t, done, []*TrackLocalStaticSample{track})
			}()
			requireMoreRTP(t, received, 20, "before ICE restart")

			for restart := 1; restart <= 2; restart++ {
				restartOffer, offerErr := offer.CreateOffer(&OfferOptions{ICERestart: true})
				require.NoError(t, offerErr)
				offerGathered := GatheringCompletePromise(offer)
				require.NoError(t, offer.SetLocalDescription(restartOffer))
				<-offerGathered
				require.NoError(t, answer.SetRemoteDescription(SessionDescription{
					Type: SDPTypeOffer, SDP: tc.modify(offer.LocalDescription().SDP),
				}))

				restartAnswer, answerErr := answer.CreateAnswer(nil)
				require.NoError(t, answerErr)
				answerGathered := GatheringCompletePromise(answer)
				require.NoError(t, answer.SetLocalDescription(restartAnswer))
				<-answerGathered
				require.NoError(t, offer.SetRemoteDescription(*answer.LocalDescription()))

				requireMoreRTP(t, received, 20, "after ICE restart")
				requireDataChannelEcho(t, offer, answer, "after-restart")
				assert.Equal(t, PeerConnectionStateConnected, offer.ConnectionState())
				assert.Equal(t, PeerConnectionStateConnected, answer.ConnectionState())
			}

			close(done)
			<-sendDone

			// A restart reuses the DTLS association: no second handshake.
			for name, states := range map[string][]DTLSTransportState{
				"offerer": offerStates.snapshot(), "answerer": answerStates.snapshot(),
			} {
				assert.Equal(t, []DTLSTransportState{DTLSTransportStateConnecting, DTLSTransportStateConnected},
					states, name)
			}

			closePairNow(t, offer, answer)
		})
	}
}
