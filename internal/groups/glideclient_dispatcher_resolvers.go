package groups

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/rs/zerolog"
)

// GlideClientResolvers bundles the four production-shaped
// resolvers a `GlideClientDispatcher` needs and exposes them as
// closures the dispatcher can plug into its function fields.
// Putting them all on one type keeps the dispatcher's API
// closure-shaped (good for tests) while letting production wiring
// stay in one place.
//
// The four seams from the design memo (feedback_dispatcher_routing.md):
//
//  1. SciToken mint           — uses CredentialStore + SignNewToken,
//                               with the "first signing_key credential
//                               on this factory wins" rule below.
//  2. Factory public key      — read from FactoryMetadataCache,
//                               populated by per-cycle glidefactory ad
//                               queries (not on-demand).
//  3. Frontend identity       — IDTOKEN bytes + sub claim, read from
//                               CredentialStore (CredKindIDToken).
//  4. Ad names                — FactoryName/GlideinName come from
//                               FactoryMetadataCache; FrontendName +
//                               GroupName are htgoose's identity,
//                               supplied at construction.
//
// FrontendName is one global setting (per htgoose instance — the
// factory's frontend.descript expects ONE frontend per peer); a
// future migration may surface this in /settings. For now the
// caller passes it explicitly.
type GlideClientResolvers struct {
	Credentials  *CredentialStore
	Metadata     *FactoryMetadataCache
	FrontendName string
	// CollectorHost is htgoose's view of the user pool's collector,
	// passed through to SignNewToken for the {gatekeeper}
	// audience-template path. Empty means "skip audience
	// resolution" — tokens get whatever audience the credential's
	// signing config statically declares.
	CollectorHost string
	Logger        zerolog.Logger
}

// MintSciToken implements GlideClientDispatcher.MintSciToken.
// Picks the first signing_key credential on the factory and
// signs a fresh JWT scoped at the entry. Returns "" + nil error
// (NOT an error) when the factory has no signing-key credential
// — the legacy factory's findGroupWork tolerates an empty
// frontend_scitoken, and an entry that genuinely doesn't need
// one shouldn't be hard-blocked by missing config.
func (r *GlideClientResolvers) MintSciToken(ctx context.Context, req GlideinRequest) (string, error) {
	if r == nil || r.Credentials == nil {
		return "", errors.New("GlideClientResolvers: CredentialStore not set")
	}
	cred, err := r.pickCredential(ctx, req.Entry.FactoryID, CredKindSigningKey)
	if err != nil {
		if errors.Is(err, errNoCredentialOfKind) {
			r.Logger.Debug().
				Str("factory_id", req.Entry.FactoryID).
				Str("entry", req.Entry.Name).
				Msg("no signing-key credential for factory; minting empty SciToken slot")
			return "", nil
		}
		return "", fmt.Errorf("pick signing credential: %w", err)
	}
	minted, err := SignNewToken(ctx, r.Credentials,
		req.Entry.FactoryID, cred.ID, req.Entry.Name, r.CollectorHost)
	if err != nil {
		return "", fmt.Errorf("sign scitoken: %w", err)
	}
	return minted.Token, nil
}

// FactoryPubKey implements GlideClientDispatcher.FactoryPubKey.
// Pulls from the in-memory cache; refresh is the loop's job.
func (r *GlideClientResolvers) FactoryPubKey(_ context.Context, factoryID string) (*FactoryPublicKey, error) {
	if r == nil || r.Metadata == nil {
		return nil, errors.New("GlideClientResolvers: FactoryMetadataCache not set")
	}
	return r.Metadata.LookupPubKey(factoryID)
}

// FrontendIdentity implements GlideClientDispatcher.FrontendIdentity.
// Reads the per-factory IDTOKEN credential, decodes the `sub`
// claim, returns (sub, idtoken_bytes). The IDTOKEN bytes ride the
// wire unchanged — htgoose never re-signs them.
//
// Why decode each call instead of caching: per the design memo,
// the IDTOKEN may rotate; we re-read so the next cycle picks up
// admin-supplied refreshes without restarting htgoose. The decode
// itself is microseconds (base64 + json.Unmarshal a few hundred
// bytes); not worth a cache layer.
func (r *GlideClientResolvers) FrontendIdentity(ctx context.Context, req GlideinRequest) (id, idtoken string, err error) {
	if r == nil || r.Credentials == nil {
		return "", "", errors.New("GlideClientResolvers: CredentialStore not set")
	}
	cred, err := r.pickCredential(ctx, req.Entry.FactoryID, CredKindIDToken)
	if err != nil {
		return "", "", fmt.Errorf("pick idtoken credential: %w", err)
	}
	bytes, err := r.Credentials.readSecret(ctx, req.Entry.FactoryID, cred.ID)
	if err != nil {
		return "", "", fmt.Errorf("read idtoken bytes: %w", err)
	}
	idtokenStr := strings.TrimSpace(string(bytes))
	sub, err := ExtractJWTSubject(idtokenStr)
	if err != nil {
		return "", "", fmt.Errorf("decode idtoken sub claim: %w", err)
	}
	return sub, idtokenStr, nil
}

// AdNames implements GlideClientDispatcher.AdNames.
// (FactoryName, GlideinName) come from the metadata cache;
// (FrontendName, GroupName) come from htgoose-side identity.
func (r *GlideClientResolvers) AdNames(req GlideinRequest) (GlideClientAdNames, error) {
	if r == nil || r.Metadata == nil {
		return GlideClientAdNames{}, errors.New("GlideClientResolvers: FactoryMetadataCache not set")
	}
	names, err := r.Metadata.LookupAdNames(req.Entry.FactoryID, req.Entry.Name)
	if err != nil {
		return GlideClientAdNames{}, err
	}
	if r.FrontendName == "" {
		return GlideClientAdNames{}, errors.New("GlideClientResolvers: FrontendName not configured")
	}
	if req.GroupName == "" {
		return GlideClientAdNames{}, errors.New("GlideinRequest.GroupName empty (cannot map to factory's frontend.descript entry)")
	}
	names.FrontendName = r.FrontendName
	names.GroupName = req.GroupName
	return names, nil
}

// Apply binds all four resolver closures onto a dispatcher. The
// dispatcher's existing closure-shaped API is preserved so tests
// can still override individual closures (e.g. a fake mint) while
// production code goes through one call.
func (r *GlideClientResolvers) Apply(d *GlideClientDispatcher) {
	d.MintSciToken = r.MintSciToken
	d.FactoryPubKey = r.FactoryPubKey
	d.FrontendIdentity = r.FrontendIdentity
	d.AdNames = r.AdNames
}

// errNoCredentialOfKind is returned (and wrapped) by pickCredential
// when the factory has no credential of the requested kind. The
// MintSciToken path special-cases this to a soft skip; callers
// that need the credential surface a hard error.
var errNoCredentialOfKind = errors.New("no credential of requested kind")

// pickCredential applies the "first credential of kind K on
// factory F wins" rule. The list is sorted by created_at via
// CredentialStore.List, so first = oldest = the operator's
// initial setup.
//
// When operators wire multiple credentials of the same kind
// (e.g. rotating a signing key) this still works — the new one
// becomes the latest, the old one stays first. Operators wanting
// a rotation should delete the old one when promoting the new.
// (A richer per-Factory "default credential" binding can come
// later if the first-wins rule proves too blunt.)
func (r *GlideClientResolvers) pickCredential(ctx context.Context, factoryID, kind string) (*GlideinCredential, error) {
	creds, err := r.Credentials.List(ctx, factoryID)
	if err != nil {
		return nil, fmt.Errorf("list credentials: %w", err)
	}
	for _, c := range creds {
		if c.Kind == kind {
			return c, nil
		}
	}
	return nil, fmt.Errorf("factory %q kind %q: %w", factoryID, kind, errNoCredentialOfKind)
}

// ExtractJWTSubject decodes a JWT's payload and returns the `sub`
// claim. We deliberately don't verify the signature — htgoose
// doesn't have the factory's pool signing key, and that's OK: the
// IDTOKEN is presented unchanged on the wire and condor verifies
// at the receiving end. Our only job here is to read the sub for
// the AuthenticatedID we set on the glideclient ad.
//
// The factory's findGroupWork compares the ad's encrypted
// ReqEncIdentity against condor's AuthenticatedIdentity (which
// condor sets from the JWT's sub claim, condor_auth_passwd.cpp);
// they MUST match exactly or the ad gets silently dropped.
// Decoding here means htgoose stamps the matching identity at
// ad-build time.
func ExtractJWTSubject(jwtStr string) (string, error) {
	parts := strings.Split(jwtStr, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("malformed JWT: want 3 segments, got %d", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("decode JWT payload: %w", err)
	}
	var claims struct {
		Sub string `json:"sub"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", fmt.Errorf("parse JWT claims: %w", err)
	}
	if claims.Sub == "" {
		return "", errors.New("JWT has empty sub claim")
	}
	return claims.Sub, nil
}
