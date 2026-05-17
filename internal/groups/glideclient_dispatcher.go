package groups

import (
	"context"
	"errors"
	"fmt"
)

// GlideClientDispatcher routes glidein requests to a legacy
// GlideinWMS factory daemon by minting a SciToken and advertising
// a glideclient ad to the factory's collector. It's the
// FactoryKindGlideinWMS half of the routing fork the control loop
// makes per-Factory.
//
// Unlike FactoryTaskDispatcher (which writes a durable task row),
// this dispatcher is inline and idempotent: every loop cycle
// re-advertises the current ask. The legacy factory daemon holds
// its own state — re-advertising is how production frontends
// communicate desired counts.
//
// The dispatcher implements BOTH Dispatcher (legacy 1-at-a-time
// fallback) and BatchDispatcher (the natural shape — one ad with
// IdleGlideins=N). When the control loop sees BatchDispatcher, it
// calls DispatchBatch with the entry's full Ask and we emit a
// single ad; otherwise the loop's N×Dispatch loop drives us with
// N=1 ads (correct but chatty).
//
// Dependencies are injected as closures rather than concrete types
// to keep the production-wiring decisions decoupled from this code:
//
//   - MintSciToken: how to produce the per-request SciToken bytes
//     (production: SignNewToken against a factory-bound credential;
//     tests: a fixture token string).
//   - FactoryPubKey: how to find the factory's RSA pubkey for
//     ad-param encryption (production wiring TODO — needs schema
//     storage; tests pass a fixture-derived key).
//   - FrontendIdentity: how to mint the IDTOKEN htgoose presents
//     to the factory's collector for IDTOKENS auth (production
//     wiring TODO — likely reuses the user-pool signing-key path;
//     tests use condortoken.MintTokenFromFile).
//   - AdNames: how to resolve the four name-fields the glideclient
//     ad needs (factory/glidein/frontend/group) — these mirror the
//     glideinwms.xml registry on the factory side and have to
//     match byte-for-byte or findGroupWork drops the ad silently.
//
// The CollectorAddr is taken from the Factory.Endpoint of the
// entry's parent factory. The loop hands us Factory in the
// GlideinRequest's plan context (req.Factory).
type GlideClientDispatcher struct {
	// MintSciToken returns the per-request SciToken bytes. Called
	// once per DispatchBatch (per loop cycle). Empty return value
	// produces a glideclient ad without frontend_scitoken — fine
	// for non-grid-universe entries.
	MintSciToken func(ctx context.Context, req GlideinRequest) (string, error)

	// FactoryPubKey returns the RSA pubkey htgoose encrypts the
	// glideclient ad's per-param sym key with. The factory will
	// decrypt with the matching private key it holds in rsa.key.
	FactoryPubKey func(ctx context.Context, factoryID string) (*FactoryPublicKey, error)

	// FrontendIdentity returns the AuthenticatedID (must match
	// what condor stamps from the JWT's sub claim) AND the IDTOKEN
	// bytes htgoose presents to the factory's collector. The two
	// MUST be consistent: the factory's findGroupWork compares the
	// ad's encrypted ReqEncIdentity against condor's authenticated
	// peer and silently drops on mismatch.
	FrontendIdentity func(ctx context.Context, req GlideinRequest) (id, idtoken string, err error)

	// AdNames resolves the four glideclient-ad name fields. The
	// factory side gets these from its glideinwms.xml; htgoose has
	// to speak the same names or the ad fails the
	// `Name = "<entry>@<glidein>@<factory>.<frontend>@<group>"`
	// constraint.
	AdNames func(req GlideinRequest) (GlideClientAdNames, error)
}

// GlideClientAdNames is the bundle of name-fields the dispatcher
// stamps onto every advertise. Kept as its own type so future
// schema additions (e.g. per-factory glidein_name override) extend
// cleanly without breaking the closure signature.
type GlideClientAdNames struct {
	FactoryName  string
	GlideinName  string
	FrontendName string
	GroupName    string
}

// Dispatch satisfies the base Dispatcher interface. The control
// loop calls this when the dispatcher is treated as non-batching
// (loop iterates Ask times, each call with implicit count=1). We
// route to DispatchBatch with count=1 to keep behavior identical.
//
// In practice the loop checks for BatchDispatcher first and uses
// DispatchBatch, so Dispatch here is the safety net for callers
// (and InProcessDispatcher-style tests) that only know the base
// interface.
func (d *GlideClientDispatcher) Dispatch(ctx context.Context, req GlideinRequest) error {
	return d.DispatchBatch(ctx, req, 1)
}

// DispatchBatch emits ONE glideclient ad with IdleGlideins=count.
// Production semantics:
//
//	IdleGlideins = how many glideins the frontend WANTS the
//	               factory to keep idle for this entry
//	MaxGlideins  = upper bound the factory will not exceed
//
// We set both to `count` so the legacy factory treats `count` as
// the steady-state ask. The pressure controller already throttled
// the value upstream, so handing it straight through is correct.
func (d *GlideClientDispatcher) DispatchBatch(ctx context.Context, req GlideinRequest, count int) error {
	if d == nil {
		return errors.New("GlideClientDispatcher not initialised")
	}
	if d.MintSciToken == nil || d.FactoryPubKey == nil ||
		d.FrontendIdentity == nil || d.AdNames == nil {
		return errors.New("GlideClientDispatcher: missing dependency closure")
	}
	if count <= 0 {
		// Nothing to ask for. The factory's findGroupWork treats
		// idle=0 as a deconfigure (the entry stops submitting),
		// which is the correct shape — but a defensive caller
		// should not arrive here via the loop, since pressure
		// drops idle=0 plans before dispatch.
		return nil
	}

	names, err := d.AdNames(req)
	if err != nil {
		return fmt.Errorf("glideclient ad names: %w", err)
	}

	sciToken, err := d.MintSciToken(ctx, req)
	if err != nil {
		return fmt.Errorf("glideclient mint scitoken: %w", err)
	}

	id, idtoken, err := d.FrontendIdentity(ctx, req)
	if err != nil {
		return fmt.Errorf("glideclient frontend identity: %w", err)
	}

	pub, err := d.FactoryPubKey(ctx, req.Entry.FactoryID)
	if err != nil {
		return fmt.Errorf("glideclient factory pubkey: %w", err)
	}

	ad, err := BuildGlideClientAd(GlideClientAd{
		FactoryName:     names.FactoryName,
		GlideinName:     names.GlideinName,
		EntryName:       req.Entry.Name,
		FrontendName:    names.FrontendName,
		GroupName:       names.GroupName,
		AuthenticatedID: id,
		IdleGlideins:    count,
		MaxGlideins:     count,
		RemoveExcess:    false,
		SciToken:        sciToken,
		// IDToken (glidein → user-pool) is set by Frontend
		// closure if applicable. The legacy factory tolerates an
		// empty `<entry>.idtoken` GlideinEncParam; the glidein
		// itself fails-soft when it can't talk to the user pool.
	}, pub)
	if err != nil {
		return fmt.Errorf("glideclient build ad: %w", err)
	}

	if req.Factory.Endpoint == "" {
		return fmt.Errorf("glideclient: factory %q has empty Endpoint (collector address required)", req.Entry.FactoryID)
	}
	return AdvertiseGlideClient(ctx, req.Factory.Endpoint, ad, AdvertiseGlideClientOptions{
		UseTCP:  true,
		WithAck: false,
		Token:   idtoken,
	})
}

// BatchDispatcher is satisfied by Dispatcher implementations whose
// natural unit is "one advertise of N" rather than "N submits of
// one". The control loop checks for this interface before falling
// back to the legacy N×Dispatch loop, so dispatchers can opt in
// without breaking the Dispatcher contract.
//
// FactoryTaskDispatcher (queue-shaped) keeps the 1-by-1 semantics
// and does NOT implement this. GlideClientDispatcher does.
type BatchDispatcher interface {
	Dispatcher
	DispatchBatch(ctx context.Context, req GlideinRequest, count int) error
}
