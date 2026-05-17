package groups

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/bbockelm/htgoose/internal/auth"
)

// EntryBindingStore persists EntryBinding rows. Holds the same
// AES-GCM seal as CredentialStore — the site-pool IDTOKEN is
// stored sealed, never as plaintext.
//
// One binding per entry (the entry_id column is the primary key);
// upserts overwrite the previous row. Operators stub a binding,
// then fill in fields over time via PUT updates — the resolver
// returns the row as-is, and the control loop's downstream
// dispatchers skip dispatches that obviously lack required fields
// (empty site_pool_collector, etc.) with a clear warn.
type EntryBindingStore struct {
	db   *sql.DB
	seal *AESGCMSeal
}

func NewEntryBindingStore(db *sql.DB, seal *AESGCMSeal) *EntryBindingStore {
	return &EntryBindingStore{db: db, seal: seal}
}

// ErrNoEntryBinding is returned by ResolveBinding when the entry
// has no row in entry_bindings. The control loop maps this to
// ErrNoBinding (the interface-level sentinel) so existing skip
// logic works unchanged.
var ErrNoEntryBinding = errors.New("no entry_bindings row for entry")

// UpsertEntryBindingInput is the create/update payload. Token is
// the cleartext IDTOKEN bytes; the store seals before persisting.
// Pass an empty Token to leave the existing sealed value alone
// (so a PUT that only updates collector/tarball doesn't blow away
// the token).
type UpsertEntryBindingInput struct {
	EntryID             string
	TargetID            string // empty allowed (no FK pin yet)
	ClientID            string
	SitePoolCollector   string
	SitePoolTrustDomain string
	SitePoolToken       string // cleartext; sealed at write
	// PreserveExistingToken: when true and SitePoolToken is
	// empty, keep the previously-stored token instead of
	// clearing it. Default false matches POST/PUT semantics
	// (empty = clear).
	PreserveExistingToken bool
	CondorTarball         string
	CondorTarballSha256   string
}

// Upsert writes (or overwrites) the binding for the given entry.
// FK on factory_entries means we surface a useful error if the
// entry doesn't exist.
func (s *EntryBindingStore) Upsert(ctx context.Context, in UpsertEntryBindingInput) error {
	if in.EntryID == "" {
		return errors.New("entry_id is required")
	}
	if in.SitePoolToken != "" && s.seal == nil {
		return errors.New("entry binding: token storage disabled (configure credential KEK)")
	}

	tokenEnv := ""
	if in.SitePoolToken != "" {
		v, err := s.seal.Seal([]byte(in.SitePoolToken))
		if err != nil {
			return fmt.Errorf("entry binding: seal token: %w", err)
		}
		tokenEnv = v
	} else if in.PreserveExistingToken {
		// Fetch the existing envelope and re-write it as-is.
		// One extra SELECT per Upsert when the caller opted in;
		// keeps the API a single Upsert call instead of forcing
		// a read-modify-write dance on the caller's side.
		row := s.db.QueryRowContext(ctx,
			`SELECT site_pool_token_envelope FROM entry_bindings WHERE entry_id = ?`,
			in.EntryID)
		var prev string
		if err := row.Scan(&prev); err == nil {
			tokenEnv = prev
		}
		// sql.ErrNoRows is fine — the row doesn't exist yet, we'll
		// INSERT a new one with empty token below.
	}

	var targetIDArg any
	if in.TargetID != "" {
		targetIDArg = in.TargetID
	} else {
		targetIDArg = nil
	}

	_, err := s.db.ExecContext(ctx,
		`INSERT INTO entry_bindings (
			entry_id, target_id, client_id,
			site_pool_collector, site_pool_trust_domain, site_pool_token_envelope,
			condor_tarball, condor_tarball_sha256
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(entry_id) DO UPDATE SET
			target_id = excluded.target_id,
			client_id = excluded.client_id,
			site_pool_collector = excluded.site_pool_collector,
			site_pool_trust_domain = excluded.site_pool_trust_domain,
			site_pool_token_envelope = excluded.site_pool_token_envelope,
			condor_tarball = excluded.condor_tarball,
			condor_tarball_sha256 = excluded.condor_tarball_sha256,
			updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')`,
		in.EntryID, targetIDArg, in.ClientID,
		in.SitePoolCollector, in.SitePoolTrustDomain, tokenEnv,
		in.CondorTarball, in.CondorTarballSha256,
	)
	if err != nil {
		return fmt.Errorf("entry binding: upsert: %w", err)
	}
	return nil
}

// Delete removes the binding. No-op when the row doesn't exist
// (idempotent — callers can hit DELETE without checking GET first).
func (s *EntryBindingStore) Delete(ctx context.Context, entryID string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM entry_bindings WHERE entry_id = ?`, entryID)
	if err != nil {
		return fmt.Errorf("entry binding: delete: %w", err)
	}
	return nil
}

// Get returns the binding for an entry, without decrypting the
// token (the API layer returns a `has_token` boolean to clients
// rather than echoing the secret back). Returns ErrNoEntryBinding
// when absent.
func (s *EntryBindingStore) Get(ctx context.Context, entryID string) (*EntryBindingRecord, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT entry_id, COALESCE(target_id, ''), client_id,
		        site_pool_collector, site_pool_trust_domain, site_pool_token_envelope,
		        condor_tarball, condor_tarball_sha256
		 FROM entry_bindings WHERE entry_id = ?`,
		entryID)
	var r EntryBindingRecord
	var tokenEnv string
	if err := row.Scan(&r.EntryID, &r.TargetID, &r.ClientID,
		&r.SitePoolCollector, &r.SitePoolTrustDomain, &tokenEnv,
		&r.CondorTarball, &r.CondorTarballSha256); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNoEntryBinding
		}
		return nil, fmt.Errorf("entry binding: get: %w", err)
	}
	r.HasToken = tokenEnv != ""
	return &r, nil
}

// List returns every binding. Useful for the admin UI / a health
// check that surfaces bindings missing required fields.
func (s *EntryBindingStore) List(ctx context.Context) ([]*EntryBindingRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT entry_id, COALESCE(target_id, ''), client_id,
		        site_pool_collector, site_pool_trust_domain, site_pool_token_envelope,
		        condor_tarball, condor_tarball_sha256
		 FROM entry_bindings ORDER BY entry_id`)
	if err != nil {
		return nil, fmt.Errorf("entry binding: list: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*EntryBindingRecord
	for rows.Next() {
		var r EntryBindingRecord
		var tokenEnv string
		if err := rows.Scan(&r.EntryID, &r.TargetID, &r.ClientID,
			&r.SitePoolCollector, &r.SitePoolTrustDomain, &tokenEnv,
			&r.CondorTarball, &r.CondorTarballSha256); err != nil {
			return nil, err
		}
		r.HasToken = tokenEnv != ""
		out = append(out, &r)
	}
	return out, rows.Err()
}

// EntryBindingRecord is the API/JSON projection of a binding row.
// HasToken replaces the raw token bytes — clients should NEVER
// see the IDTOKEN bytes back over the wire (write-only secret).
type EntryBindingRecord struct {
	EntryID             string `json:"entry_id"`
	TargetID            string `json:"target_id,omitempty"`
	ClientID            string `json:"client_id,omitempty"`
	SitePoolCollector   string `json:"site_pool_collector,omitempty"`
	SitePoolTrustDomain string `json:"site_pool_trust_domain,omitempty"`
	HasToken            bool   `json:"has_token"`
	CondorTarball       string `json:"condor_tarball,omitempty"`
	CondorTarballSha256 string `json:"condor_tarball_sha256,omitempty"`
}

// ResolveBinding satisfies the control-loop BindingResolver
// interface. Returns the EntryBinding the loop hands to the
// dispatcher (cleartext token; the seal is local to this read,
// the token doesn't escape this process via JSON).
//
// The lookup is per-entry-per-Tick on the hot path; SQLite with
// the implicit PK index is fast enough that caching here is
// premature optimization. A 50-entry deployment with a 30s Tick
// is ~1.6 lookups/second.
func (s *EntryBindingStore) ResolveBinding(entryID string) (EntryBinding, error) {
	if entryID == "" {
		return EntryBinding{}, errors.New("ResolveBinding: empty entryID")
	}
	// Use Background context — the BindingResolver interface
	// doesn't carry one and we don't want to bolt on a global.
	// Per-call timeout would mask the real-time SQL contention
	// signal; if the DB is slow operators should see it via the
	// loop's existing timing logs.
	row := s.db.QueryRowContext(context.Background(),
		`SELECT entry_id, COALESCE(target_id, ''), client_id,
		        site_pool_collector, site_pool_trust_domain, site_pool_token_envelope,
		        condor_tarball, condor_tarball_sha256
		 FROM entry_bindings WHERE entry_id = ?`, entryID)
	var b EntryBinding
	var tokenEnv string
	if err := row.Scan(&b.EntryID, &b.TargetID, &b.ClientID,
		&b.SitePoolCollector, &b.SitePoolTrustDomain, &tokenEnv,
		&b.CondorTarball, &b.CondorTarballSha256); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return EntryBinding{}, ErrNoBinding
		}
		return EntryBinding{}, fmt.Errorf("ResolveBinding %q: %w", entryID, err)
	}
	if tokenEnv != "" {
		if s.seal == nil {
			return EntryBinding{}, errors.New("ResolveBinding: token sealed but seal unavailable")
		}
		tok, err := s.seal.Open(tokenEnv)
		if err != nil {
			return EntryBinding{}, fmt.Errorf("ResolveBinding %q: unseal token: %w", entryID, err)
		}
		b.SitePoolToken = string(tok)
	}
	return b, nil
}

// ensureUUID is a small helper for the API layer to assign IDs
// the same way the rest of groups does. Exported here so the API
// handler doesn't need to import the auth package directly just
// for one helper.
func ensureUUID(s *string) {
	if s != nil && *s == "" {
		*s = auth.NewUUID()
	}
}

// BindingHealthIssues returns the human-readable list of "required
// field missing" issues for one binding row, given the parent
// Factory's Kind. Empty slice = healthy.
//
// Required fields differ by kind:
//
//   - agent: the binding drives a task-queue row that an SSH-
//     tunneled remote agent picks up. The agent needs everything
//     (target_id, client_id, site-pool config, condor tarball).
//
//   - glideinwms: the legacy factory handles its own site-pool
//     credentials + tarball. htgoose only needs to know which
//     entry to advertise glideins for; the binding can be empty
//     and the dispatch still works.
//
// `rec` may be nil — that's reported as "no binding row" iff the
// kind needs one.
func BindingHealthIssues(rec *EntryBindingRecord, kind FactoryKind) []string {
	var issues []string
	switch kind {
	case FactoryKindAgent:
		if rec == nil {
			return []string{"no binding row (agent path needs target+client+site-pool config)"}
		}
		if rec.TargetID == "" {
			issues = append(issues, "missing target_id")
		}
		if rec.ClientID == "" {
			issues = append(issues, "missing client_id")
		}
		if rec.SitePoolCollector == "" {
			issues = append(issues, "missing site_pool_collector")
		}
		if !rec.HasToken {
			issues = append(issues, "missing site_pool_token (required for agent to auth to site pool)")
		}
		if rec.CondorTarball == "" {
			issues = append(issues, "missing condor_tarball (the glidein needs HTCondor binaries)")
		}
	case FactoryKindGlideinWMS, "":
		// glideinwms path doesn't need a binding row at all —
		// the legacy factory handles site-side credentials.
		// Empty kind defaults to agent in the schema; we treat
		// it the same as glideinwms here so a row absent for an
		// unknown-kind entry doesn't get a false-positive.
	default:
		issues = append(issues, fmt.Sprintf("unknown factory kind %q", string(kind)))
	}
	return issues
}
