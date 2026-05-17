package factory

import (
	"errors"
	"sync"
	"time"
)

// bootstrapTokens is a small in-memory map of one-shot tokens we mint
// when dialing an SSH target. The agent passes the token back via
// /clients/register; we verify and consume it, then mint an API key.
//
// Kept in-memory because (a) tokens are short-lived (~5 min), and
// (b) loss on restart is acceptable — the factory will simply re-dial
// the target and mint a fresh one.
type bootstrapTokens struct {
	mu     sync.Mutex
	tokens map[string]bootstrapEntry
}

type bootstrapEntry struct {
	ClientID string
	TargetID string
	Expires  time.Time
}

// newBootstrapTokens returns a fresh tracker.
func newBootstrapTokens() *bootstrapTokens {
	return &bootstrapTokens{tokens: make(map[string]bootstrapEntry)}
}

// Mint creates and stores a new token valid for ttl.
func (b *bootstrapTokens) Mint(clientID, targetID string, ttl time.Duration) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.evictExpiredLocked()
	tok := randURLToken(32)
	b.tokens[tok] = bootstrapEntry{
		ClientID: clientID,
		TargetID: targetID,
		Expires:  time.Now().Add(ttl),
	}
	return tok
}

// Consume looks up and removes a token, returning its entry. An expired
// or missing token returns an error.
func (b *bootstrapTokens) Consume(tok string) (bootstrapEntry, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.evictExpiredLocked()
	e, ok := b.tokens[tok]
	if !ok {
		return bootstrapEntry{}, errors.New("factory: bootstrap token unknown or expired")
	}
	delete(b.tokens, tok)
	if time.Now().After(e.Expires) {
		return bootstrapEntry{}, errors.New("factory: bootstrap token expired")
	}
	return e, nil
}

func (b *bootstrapTokens) evictExpiredLocked() {
	now := time.Now()
	for k, e := range b.tokens {
		if now.After(e.Expires) {
			delete(b.tokens, k)
		}
	}
}
