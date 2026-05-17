// Dial-session event bus.
//
// Each `POST /targets/{id}/dial` creates a DialSession that the dial
// goroutine pushes events into. Operators connect to a per-session
// SSE stream at `GET /targets/{id}/dial/events` to watch progress in
// real time. When the SSH server requests keyboard-interactive auth,
// the prompt is surfaced as an event and the answer is POSTed back at
// `POST /targets/{id}/dial/answer`.
//
// Modeled loosely on pelican's `NotifyStatus(host, msg)` pattern (see
// reference/pelican/ssh_posixv2/websocket.go:335), but keyed on the
// htgoose target ID and supporting N concurrent subscribers per
// session (so refreshing the page doesn't disconnect another tab).
package factory

import (
	"context"
	"sync"
	"time"
)

// DialEventKind identifies one kind of progress event.
type DialEventKind string

const (
	EventDialStart      DialEventKind = "dial.start"
	EventHopConnecting  DialEventKind = "hop.connecting"
	EventHopConnected   DialEventKind = "hop.connected"
	EventAuthTry        DialEventKind = "auth.try"
	EventAuthBanner     DialEventKind = "auth.banner"
	EventAuthPrompt     DialEventKind = "auth.prompt"
	// EventAuthPromptResolved fires immediately after a successful
	// SubmitAnswer. Its purpose is purely for SSE subscribers: the
	// session's full event history is replayed to every new
	// subscriber, so without this sentinel a transient reconnect
	// (network blip, browser tab-visibility flicker) would re-fire
	// every past auth.prompt event and the UI would resurrect a
	// prompt the operator already answered. Subscribers see
	// auth.prompt → auth.prompt.resolved in order and end up with
	// the live prompt cleared.
	EventAuthPromptResolved DialEventKind = "auth.prompt.resolved"
	EventAuthAccepted   DialEventKind = "auth.accepted"
	EventStageStart     DialEventKind = "stage.start"
	EventStageDone      DialEventKind = "stage.done"
	EventAgentLaunching DialEventKind = "agent.launching"
	EventAgentStarted   DialEventKind = "agent.started"
	EventAgentExited    DialEventKind = "agent.exited"
	EventDialError      DialEventKind = "dial.error"
	EventDialSuccess    DialEventKind = "dial.success"
	EventInfo           DialEventKind = "info"
)

// DialEvent is one progress entry pushed onto a DialSession.
type DialEvent struct {
	Kind    DialEventKind  `json:"kind"`
	Time    time.Time      `json:"time"`
	Host    string         `json:"host,omitempty"`
	Message string         `json:"message,omitempty"`
	Method  string         `json:"method,omitempty"` // auth method name
	// Prompt carries one keyboard-interactive challenge. The UI shows
	// it as an answer form; the answer is POSTed back and routed to
	// the dial goroutine via DialSession.SubmitAnswer.
	Prompt *AuthPrompt `json:"prompt,omitempty"`
}

// DialSession is the per-dial state shared by the dial goroutine and
// any number of SSE subscribers.
type DialSession struct {
	TargetID string

	mu          sync.Mutex
	history     []DialEvent
	subscribers []chan DialEvent
	closed      bool

	// promptCh and answerCh bridge SSH kbd-interactive prompts to
	// HTTP POST answers. promptCh is read by the dial's auth
	// callback; answerCh is written by the answer endpoint.
	promptCh chan AuthPrompt
	answerCh chan AuthResponse
}

// newDialSession constructs an empty session. The dial goroutine is
// expected to call Close when it's done so subscribers see the SSE
// stream terminate.
func newDialSession(targetID string) *DialSession {
	return &DialSession{
		TargetID: targetID,
		promptCh: make(chan AuthPrompt, 1),
		answerCh: make(chan AuthResponse, 1),
	}
}

// Publish records an event in the session's history and fans it out to
// every current subscriber. Non-blocking: a slow subscriber drops its
// own events rather than backpressuring the dial.
func (s *DialSession) Publish(e DialEvent) {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.history = append(s.history, e)
	if len(s.history) > 512 {
		s.history = s.history[len(s.history)-512:]
	}
	subs := append([]chan DialEvent(nil), s.subscribers...)
	s.mu.Unlock()
	for _, ch := range subs {
		select {
		case ch <- e:
		default:
			// Subscriber is slow; drop. SSE handlers reconnect with the
			// history replay if they lose alignment.
		}
	}
}

// Subscribe returns a channel that receives every subsequent event,
// preceded by the in-memory history of past events. The returned
// closer must be called when the subscriber disconnects.
func (s *DialSession) Subscribe(ctx context.Context) (<-chan DialEvent, func()) {
	ch := make(chan DialEvent, 64)
	s.mu.Lock()
	hist := append([]DialEvent(nil), s.history...)
	closed := s.closed
	if !closed {
		s.subscribers = append(s.subscribers, ch)
	}
	s.mu.Unlock()

	// Replay history first.
	go func() {
		for _, e := range hist {
			select {
			case ch <- e:
			case <-ctx.Done():
				return
			}
		}
		if closed {
			close(ch)
		}
	}()

	closer := func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		for i, c := range s.subscribers {
			if c == ch {
				s.subscribers = append(s.subscribers[:i], s.subscribers[i+1:]...)
				break
			}
		}
	}
	return ch, closer
}

// Close terminates the session: subsequent Publish calls are no-ops
// and existing subscribers receive a close.
func (s *DialSession) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	for _, ch := range s.subscribers {
		close(ch)
	}
	s.subscribers = nil
}

// PromptChannel returns a PromptChannel view of this session so the
// SSH backend can route keyboard-interactive challenges through it.
func (s *DialSession) PromptChannel() *PromptChannel {
	return &PromptChannel{Prompts: s.promptCh, Answers: s.answerCh}
}

// AwaitPrompt blocks until the SSH auth callback emits a prompt onto
// the session, then returns it. Used by the SSE handler to surface
// prompts to subscribers.
func (s *DialSession) AwaitPrompt(ctx context.Context) (AuthPrompt, bool) {
	select {
	case p := <-s.promptCh:
		return p, true
	case <-ctx.Done():
		return AuthPrompt{}, false
	}
}

// SubmitAnswer hands an operator's answer back to the dial goroutine.
// Returns false when no answer was expected (the dial goroutine isn't
// currently waiting on a prompt).
//
// On success we publish an auth.prompt.resolved event so SSE
// subscribers — including the EventSource that just reconnected
// mid-prompt — can collapse the now-stale auth.prompt entry in the
// replayed history.
func (s *DialSession) SubmitAnswer(ctx context.Context, ans AuthResponse) bool {
	select {
	case s.answerCh <- ans:
		s.Publish(DialEvent{
			Kind: EventAuthPromptResolved,
			Time: time.Now().UTC(),
		})
		return true
	case <-ctx.Done():
		return false
	case <-time.After(2 * time.Second):
		return false
	}
}

// ---- registry on the Factory -------------------------------------------

// dialRegistry is keyed by targetID. We only allow one in-flight dial
// per target — a second request replaces (and supersedes) the first.
type dialRegistry struct {
	mu sync.Mutex
	m  map[string]*DialSession
}

func newDialRegistry() *dialRegistry {
	return &dialRegistry{m: make(map[string]*DialSession)}
}

// start returns a freshly-allocated session for targetID, replacing
// any previously-active one (which is closed first).
func (r *dialRegistry) start(targetID string) *DialSession {
	r.mu.Lock()
	defer r.mu.Unlock()
	if prev, ok := r.m[targetID]; ok {
		prev.Close()
	}
	sess := newDialSession(targetID)
	r.m[targetID] = sess
	return sess
}

func (r *dialRegistry) get(targetID string) *DialSession {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.m[targetID]
}

// finish marks a session as done (closes it). The session row stays
// in the map until another dial replaces it, so late subscribers can
// still pick up the history.
func (r *dialRegistry) finish(targetID string, sess *DialSession) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cur, ok := r.m[targetID]; ok && cur == sess {
		sess.Close()
	}
}
