package factory

import (
	"context"
	"testing"
	"time"
)

// TestSubmitAnswer_EmitsResolvedEvent: SubmitAnswer must publish an
// auth.prompt.resolved event after delivering the answer. The
// frontend uses this to clear its live prompt when the SSE
// history-replay would otherwise resurrect an already-answered
// auth.prompt event (transient reconnect, tab visibility change).
func TestSubmitAnswer_EmitsResolvedEvent(t *testing.T) {
	s := newDialSession("t1")
	defer s.Close()

	// Publish a prompt the way the dial goroutine would.
	s.Publish(DialEvent{
		Kind: EventAuthPrompt,
		Time: time.Now().UTC(),
		Prompt: &AuthPrompt{
			SessionID: "sess-1",
			Host:      "h", User: "u",
			Questions: []string{"Password: "},
			Echos:     []bool{false},
		},
	})

	// Drain the answer channel in the background — without a
	// consumer SubmitAnswer would time out and return false.
	pc := s.PromptChannel()
	done := make(chan struct{})
	go func() {
		<-pc.Answers
		close(done)
	}()

	ok := s.SubmitAnswer(context.Background(), AuthResponse{
		SessionID: "sess-1",
		Answers:   []string{"hunter2"},
	})
	if !ok {
		t.Fatal("SubmitAnswer returned false")
	}
	<-done

	// New subscriber sees the full history. The resolved event
	// must follow the prompt event in order.
	ch, cancel := s.Subscribe(context.Background())
	defer cancel()

	want := []DialEventKind{EventAuthPrompt, EventAuthPromptResolved}
	for i, w := range want {
		select {
		case ev := <-ch:
			if ev.Kind != w {
				t.Errorf("event %d: kind=%q; want %q", i, ev.Kind, w)
			}
		case <-time.After(time.Second):
			t.Fatalf("event %d (%q) never delivered", i, w)
		}
	}
}

// TestSubmitAnswer_NoConsumer_NoResolvedEmit: when SubmitAnswer
// times out (no goroutine waiting on the answer channel), it must
// NOT publish a resolved event — otherwise a stale prompt would
// look answered to a subscriber even though the dial goroutine
// never saw the response. The frontend's UI would clear, the
// operator would think their answer landed, and the dial would
// quietly hang.
func TestSubmitAnswer_NoConsumer_NoResolvedEmit(t *testing.T) {
	s := newDialSession("t2")
	defer s.Close()

	s.Publish(DialEvent{
		Kind: EventAuthPrompt,
		Time: time.Now().UTC(),
		Prompt: &AuthPrompt{
			SessionID: "sess-2",
			Questions: []string{"OTP: "},
			Echos:     []bool{true},
		},
	})

	// Fill the answer channel so a *second* SubmitAnswer call has
	// nowhere to land — that's the "no goroutine reading my answer"
	// situation we want to exercise. Without this prefill the
	// channel's size-1 buffer would absorb the first send and
	// return true regardless of consumer state.
	pc := s.PromptChannel()
	pc.Answers <- AuthResponse{SessionID: "sess-prefill"}

	// Tight context so we don't wait the full 2s timeout that
	// SubmitAnswer's internal select fallback applies.
	ctx, cancel := context.WithTimeout(context.Background(),
		200*time.Millisecond)
	defer cancel()
	if s.SubmitAnswer(ctx, AuthResponse{SessionID: "sess-2"}) {
		t.Fatal("SubmitAnswer should return false when no consumer is draining the channel")
	}

	// Subscriber sees the prompt, but no resolution.
	ch, scancel := s.Subscribe(context.Background())
	defer scancel()
	deadline := time.After(200 * time.Millisecond)
	sawPrompt, sawResolved := false, false
loop:
	for {
		select {
		case ev := <-ch:
			switch ev.Kind {
			case EventAuthPrompt:
				sawPrompt = true
			case EventAuthPromptResolved:
				sawResolved = true
			}
		case <-deadline:
			break loop
		}
	}
	if !sawPrompt {
		t.Errorf("subscriber should have seen the auth.prompt event")
	}
	if sawResolved {
		t.Errorf("subscriber should NOT have seen an auth.prompt.resolved (SubmitAnswer failed)")
	}
}
