package groups

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
)

// FactoryMetadataCache holds in-memory state harvested from each
// glideinwms factory's `glidefactory` ads:
//
//   - The factory's per-instance RSA public key (rotated by the
//     legacy factory daemon; we have to re-pick-up every cycle).
//   - The {FactoryName, GlideinName, EntryName} triple the factory
//     stamps on each entry — htgoose has to echo these back
//     byte-for-byte in its glideclient ad or findGroupWork drops
//     the ad silently.
//
// The cache is in-memory only (per design memo): pubkeys are
// short-lived, refresh is cheap, persisting to disk would just
// invite stale state after a factory rotation. The control loop
// calls Refresh() once per cycle alongside its other discovery
// work. Lookups are O(1) under a read-lock.
//
// Failure mode design: a stale cache (factory unreachable this
// cycle) keeps serving the last known values rather than
// returning errors — the legacy factory tolerates ads minted
// against the previous pubkey for several minutes. A truly fresh
// factory the cache has never seen returns ErrFactoryNotCached.
type FactoryMetadataCache struct {
	// Discover is called per-Factory each Refresh cycle. It must
	// return the LiveEntry slice the cache then ingests. In
	// production this points at DiscoverEntries — tests can pass
	// a closure that returns canned values without standing up a
	// real collector.
	Discover func(ctx context.Context, collectorHost string) (*DiscoveryResult, error)

	// Logger receives per-factory refresh outcomes. The cache
	// keeps refreshing even when one factory errors, so the
	// logger is how operators see partial-failure modes.
	Logger zerolog.Logger

	mu     sync.RWMutex
	perFac map[string]*factoryMeta // keyed by htgoose Factory.ID
}

// ErrFactoryNotCached means the cache has no record of this
// factory ID — typically because Refresh has never seen the
// factory or the factory's collector has been unreachable since
// process start. Callers (GlideClientDispatcher closures) should
// surface this as a transient skip, not a hard failure.
var ErrFactoryNotCached = errors.New("factory metadata not yet cached")

// ErrEntryNotCached means the factory IS cached but doesn't have
// this entry name. Either the entry is downtime'd, was renamed,
// or our config is out of sync with what the factory advertises.
var ErrEntryNotCached = errors.New("entry metadata not yet cached")

type factoryMeta struct {
	pubKey      *FactoryPublicKey
	entries     map[string]GlideClientAdNames // keyed by EntryName
	lastRefresh time.Time
	// lastErr remembers the most recent Refresh error so the next
	// LookupPubKey/AdNames call can return a more informative
	// error than the bare "not cached" if we've ever seen this
	// factory before.
	lastErr error
}

// NewFactoryMetadataCache returns an empty cache. The Discover
// closure MUST be set before the first Refresh call.
func NewFactoryMetadataCache(logger zerolog.Logger) *FactoryMetadataCache {
	return &FactoryMetadataCache{
		Logger: logger,
		perFac: make(map[string]*factoryMeta),
	}
}

// Refresh queries each glideinwms-kind factory and re-populates
// the cache. Factories with empty Endpoint are skipped (the loop
// can't query without an address). Errors from individual factory
// queries are logged but don't fail the whole refresh — partial
// freshness is more useful than no freshness.
//
// Refresh is safe to call concurrently with Lookup* methods; the
// cache uses an RWMutex with copy-on-write semantics for each
// factory's entry.
func (c *FactoryMetadataCache) Refresh(ctx context.Context, factories []Factory) {
	if c.Discover == nil {
		c.Logger.Error().Msg("FactoryMetadataCache.Refresh called with nil Discover; cache unchanged")
		return
	}
	for _, f := range factories {
		if f.Kind != FactoryKindGlideinWMS {
			continue
		}
		if f.Endpoint == "" {
			c.Logger.Warn().Str("factory_id", f.ID).Str("factory_name", f.Name).
				Msg("glideinwms factory has empty Endpoint; cannot refresh metadata")
			continue
		}
		c.refreshOne(ctx, f)
	}
}

func (c *FactoryMetadataCache) refreshOne(ctx context.Context, f Factory) {
	result, err := c.Discover(ctx, f.Endpoint)
	if err != nil {
		c.mu.Lock()
		if existing, ok := c.perFac[f.ID]; ok {
			existing.lastErr = err
		} else {
			c.perFac[f.ID] = &factoryMeta{lastErr: err, entries: map[string]GlideClientAdNames{}}
		}
		c.mu.Unlock()
		c.Logger.Warn().Err(err).
			Str("factory_id", f.ID).Str("collector", f.Endpoint).
			Msg("factory metadata refresh failed; serving stale (if any)")
		return
	}

	// Parse pubkey ONCE per refresh. The factory's pubkey is
	// shared across all its entries; just look at the first ad
	// that has one. (Old daemons publish entries without pubkeys
	// — we tolerate that by leaving pubKey nil.)
	var pubKey *FactoryPublicKey
	for _, e := range result.Entries {
		if e.PubKeyValue == "" {
			continue
		}
		if !strings.EqualFold(e.PubKeyType, "RSA") {
			c.Logger.Warn().
				Str("factory_id", f.ID).Str("pub_key_type", e.PubKeyType).
				Msg("unsupported PubKeyType; only RSA is implemented")
			continue
		}
		// Wire form: `\n` is escaped as the two-byte sequence
		// `\n` (backslash + n). Reverse it before parsing.
		pem := strings.ReplaceAll(e.PubKeyValue, `\n`, "\n")
		pk, perr := ParseFactoryPubKey(e.PubKeyID, pem)
		if perr != nil {
			c.Logger.Warn().Err(perr).
				Str("factory_id", f.ID).Str("entry_name", e.EntryName).
				Msg("failed to parse factory pub key from glidefactory ad")
			continue
		}
		pubKey = pk
		break
	}

	// Per-entry name triple. EntryName is the wire key; we map
	// to the (FactoryName, GlideinName) the factory stamps for
	// it. EntryName itself is intentionally redundant in
	// GlideClientAdNames so callers can use one struct.
	entries := make(map[string]GlideClientAdNames, len(result.Entries))
	for _, e := range result.Entries {
		if e.EntryName == "" {
			continue
		}
		entries[e.EntryName] = GlideClientAdNames{
			FactoryName: e.FactoryName,
			GlideinName: e.GlideinName,
			// FrontendName / GroupName are NOT carried in
			// glidefactory ads — they're htgoose's identity. The
			// resolver layer fills them in before handing the
			// names struct to BuildGlideClientAd.
		}
	}

	c.mu.Lock()
	c.perFac[f.ID] = &factoryMeta{
		pubKey:      pubKey,
		entries:     entries,
		lastRefresh: time.Now(),
		lastErr:     nil,
	}
	c.mu.Unlock()
	c.Logger.Debug().
		Str("factory_id", f.ID).Str("collector", f.Endpoint).
		Int("entries", len(entries)).Bool("pub_key", pubKey != nil).
		Msg("factory metadata refreshed")
}

// LookupPubKey returns the cached pubkey for a factory. Returns
// ErrFactoryNotCached when Refresh has never observed this
// factory; wraps the last Refresh error when the factory was
// seen but the most recent refresh failed AND no pubkey was ever
// captured.
func (c *FactoryMetadataCache) LookupPubKey(factoryID string) (*FactoryPublicKey, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	m, ok := c.perFac[factoryID]
	if !ok {
		return nil, ErrFactoryNotCached
	}
	if m.pubKey == nil {
		if m.lastErr != nil {
			return nil, fmt.Errorf("no pub key cached for factory %q (last refresh err: %w)", factoryID, m.lastErr)
		}
		return nil, fmt.Errorf("no pub key in cached glidefactory ads for %q", factoryID)
	}
	return m.pubKey, nil
}

// LookupAdNames returns the (FactoryName, GlideinName) the
// factory advertises for the given entry. Caller fills in
// FrontendName + GroupName separately (those are htgoose-side
// identity, not factory-side).
func (c *FactoryMetadataCache) LookupAdNames(factoryID, entryName string) (GlideClientAdNames, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	m, ok := c.perFac[factoryID]
	if !ok {
		return GlideClientAdNames{}, ErrFactoryNotCached
	}
	names, ok := m.entries[entryName]
	if !ok {
		return GlideClientAdNames{}, fmt.Errorf("entry %q on factory %q: %w", entryName, factoryID, ErrEntryNotCached)
	}
	return names, nil
}
