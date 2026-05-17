package groups

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/rs/zerolog"
)

// StoreBackedUserPools satisfies UserPoolResolver as a config-only
// resolver: it returns the user pool's collector + trust_domain
// for a group, with EMPTY Token. Token minting happens per-glidein
// in `FactoryTaskDispatcher.Dispatch` (via the Minter field) so
// each dispatched glidein gets a fresh JTI + entry-scoped subject.
//
// Cadence design (per user direction):
//
//   - Built-in factory path (Factory.Kind = "agent"): per-glidein.
//     FactoryTaskDispatcher.Minter mints inside Dispatch with the
//     dispatching entry's name as part of the subject.
//
//   - GlideinWMS path (Factory.Kind = "glideinwms"): per-entry-
//     per-Tick. GlideClientDispatcher already mints the SciToken
//     for each request via GlideClientResolvers.MintSciToken,
//     which passes req.Entry.Name to SignNewToken. The frontend→
//     factory IDTOKEN is static (pasted by the operator, written
//     unchanged on the wire).
//
// This resolver no longer takes Validity / Scopes — those are now
// the dispatcher's concern at mint time. The fields were removed
// in the Phase 8 refactor; the loop only needs collector +
// trust_domain to thread through to the dispatcher's request.
type StoreBackedUserPools struct {
	UserPool *UserPoolStore
	Logger   zerolog.Logger
}

// ResolveUserPool returns the user pool's collector + trust_domain
// for a group. Token is intentionally empty — the dispatcher mints
// per-glidein. Returns ErrNoUserPool when collector/credentials
// aren't configured, so the loop's "skipping group: no user-pool
// credentials" path fires.
//
// The configured check is intentionally weaker than a full mint:
// we read settings + ensure SOME credential exists (signing key OR
// static token), but don't unseal or sign here. That's the
// dispatcher's job, once per glidein.
func (r *StoreBackedUserPools) ResolveUserPool(groupID string) (GroupUserPool, error) {
	if r == nil || r.UserPool == nil {
		return GroupUserPool{}, errors.New("StoreBackedUserPools: UserPool store not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cfg, err := r.UserPool.Get(ctx)
	if err != nil {
		if errors.Is(err, ErrUserPoolNotConfigured) {
			r.Logger.Debug().Str("group_id", groupID).
				Msg("user pool not configured; skipping group")
			return GroupUserPool{}, ErrNoUserPool
		}
		return GroupUserPool{}, fmt.Errorf("StoreBackedUserPools: read pool: %w", err)
	}
	if cfg.Collector == "" {
		return GroupUserPool{}, fmt.Errorf("StoreBackedUserPools: collector empty (configure target_pool in /settings)")
	}
	if !cfg.HasSigningKey && !cfg.HasStaticToken {
		r.Logger.Debug().Str("group_id", groupID).
			Msg("user pool has no credential (signing key or static token); skipping group")
		return GroupUserPool{}, ErrNoUserPool
	}
	return GroupUserPool{
		GroupID:     groupID,
		Collector:   cfg.Collector,
		TrustDomain: cfg.TrustDomain,
		// Token left empty — minted per-glidein in dispatcher.
	}, nil
}
