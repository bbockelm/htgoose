package factory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/bbockelm/htgoose/internal/auth"
)

// GlideinLifecycle state constants. The state machine is small and
// linear; we keep it stringly-typed to match the DB column.
const (
	GlideinStateRunning   = "running"
	GlideinStateCompleted = "completed"
	GlideinStateHeld      = "held"
	GlideinStateRemoved   = "removed"
	GlideinStateArchived  = "archived"  // archive_glidein_logs task posted OK
	GlideinStateFailed    = "failed"    // glidein or archive task errored
	GlideinStateAbandoned = "abandoned" // gave up after too many polls
)

// GlideinLifecycle is the factory's per-glidein record. Created when a
// submit_glidein task posts back successfully; advanced by the
// GlideinWatcher control loop until the glidein finishes and its logs
// are archived.
type GlideinLifecycle struct {
	ID            string `json:"id"`
	SubmitTaskID  string `json:"submit_task_id"`
	ClientID      string `json:"client_id"`

	// Attribution (denormalised; comes from the submit task payload).
	GroupID      string `json:"group_id"`
	GroupName    string `json:"group_name"`
	EntryID      string `json:"entry_id"`
	EntryName    string `json:"entry_name"`
	ResourceName string `json:"resource_name"`

	// Site-side coordinates the watcher polls.
	ClusterID            int    `json:"cluster_id"`
	ProcID               int    `json:"proc_id"`
	ScheddAddress        string `json:"schedd_address"`
	SitePoolTokenDEK     []byte `json:"-"` // never JSON-leak
	SitePoolTokenPayload []byte `json:"-"`
	SiteTrustDomain      string `json:"site_trust_domain,omitempty"`

	WorkingDir string `json:"working_dir"`

	State        string     `json:"state"`
	FinalState   string     `json:"final_state,omitempty"`
	LastPolledAt *time.Time `json:"last_polled_at,omitempty"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`
	ArchiveTaskID string    `json:"archive_task_id,omitempty"`
	ArchivedAt    *time.Time `json:"archived_at,omitempty"`
	Error         string    `json:"error,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

const lifecycleSelectColumns = `
	id, submit_task_id, client_id,
	group_id, group_name, entry_id, entry_name, resource_name,
	cluster_id, proc_id, schedd_address,
	site_pool_token_dek, site_pool_token_payload, site_trust_domain,
	working_dir,
	state, final_state, last_polled_at, finished_at,
	archive_task_id, archived_at, error,
	created_at, updated_at`

func scanGlideinLifecycle(row interface{ Scan(...any) error }) (*GlideinLifecycle, error) {
	p := &GlideinLifecycle{}
	var lastPolled, finished, archived sql.NullString
	var created, updated string
	if err := row.Scan(
		&p.ID, &p.SubmitTaskID, &p.ClientID,
		&p.GroupID, &p.GroupName, &p.EntryID, &p.EntryName, &p.ResourceName,
		&p.ClusterID, &p.ProcID, &p.ScheddAddress,
		&p.SitePoolTokenDEK, &p.SitePoolTokenPayload, &p.SiteTrustDomain,
		&p.WorkingDir,
		&p.State, &p.FinalState, &lastPolled, &finished,
		&p.ArchiveTaskID, &archived, &p.Error,
		&created, &updated,
	); err != nil {
		return nil, err
	}
	p.LastPolledAt = parseTPtr(lastPolled)
	p.FinishedAt = parseTPtr(finished)
	p.ArchivedAt = parseTPtr(archived)
	p.CreatedAt = parseT(created)
	p.UpdatedAt = parseT(updated)
	return p, nil
}

// CreateGlideinLifecycle inserts a new glidein lifecycle row. The
// caller is expected to have already set the submit-side fields
// (SubmitTaskID, ClientID, attribution, ClusterID, ScheddAddress,
// WorkingDir, SitePoolToken*). State defaults to 'running'.
func (s *Store) CreateGlideinLifecycle(ctx context.Context, p *GlideinLifecycle) error {
	if p.SubmitTaskID == "" {
		return errors.New("factory: lifecycle requires submit_task_id")
	}
	if p.ClientID == "" {
		return errors.New("factory: lifecycle requires client_id")
	}
	if p.ResourceName == "" {
		return errors.New("factory: lifecycle requires resource_name")
	}
	if p.ID == "" {
		p.ID = auth.NewUUID()
	}
	if p.State == "" {
		p.State = GlideinStateRunning
	}
	n := nowUTC()
	_, err := s.db.ExecContext(ctx, `INSERT INTO glidein_lifecycles(
		id, submit_task_id, client_id,
		group_id, group_name, entry_id, entry_name, resource_name,
		cluster_id, proc_id, schedd_address,
		site_pool_token_dek, site_pool_token_payload, site_trust_domain,
		working_dir,
		state, final_state, last_polled_at, finished_at,
		archive_task_id, archived_at, error,
		created_at, updated_at)
		VALUES (?,?,?, ?,?,?,?,?, ?,?,?, ?,?,?, ?, ?,?,?,?, ?,?,?, ?,?)`,
		p.ID, p.SubmitTaskID, p.ClientID,
		p.GroupID, p.GroupName, p.EntryID, p.EntryName, p.ResourceName,
		p.ClusterID, p.ProcID, p.ScheddAddress,
		p.SitePoolTokenDEK, p.SitePoolTokenPayload, p.SiteTrustDomain,
		p.WorkingDir,
		p.State, p.FinalState, nullStringPtr(p.LastPolledAt), nullStringPtr(p.FinishedAt),
		p.ArchiveTaskID, nullStringPtr(p.ArchivedAt), p.Error,
		n, n,
	)
	if err != nil {
		return fmt.Errorf("factory: create glidein lifecycle: %w", err)
	}
	p.CreatedAt = parseT(n)
	p.UpdatedAt = p.CreatedAt
	return nil
}

// UpdateGlideinLifecycle rewrites the mutable fields. The watcher
// uses this after each poll to advance state, last_polled_at, and
// final_state. We don't try to be clever about partial updates;
// the row is tiny.
func (s *Store) UpdateGlideinLifecycle(ctx context.Context, p *GlideinLifecycle) error {
	if p.ID == "" {
		return errors.New("factory: UpdateGlideinLifecycle requires ID")
	}
	n := nowUTC()
	_, err := s.db.ExecContext(ctx, `UPDATE glidein_lifecycles
		SET state = ?, final_state = ?,
		    last_polled_at = ?, finished_at = ?,
		    archive_task_id = ?, archived_at = ?,
		    error = ?, updated_at = ?
		WHERE id = ?`,
		p.State, p.FinalState,
		nullStringPtr(p.LastPolledAt), nullStringPtr(p.FinishedAt),
		p.ArchiveTaskID, nullStringPtr(p.ArchivedAt),
		p.Error, n,
		p.ID,
	)
	if err != nil {
		return fmt.Errorf("factory: update glidein lifecycle: %w", err)
	}
	p.UpdatedAt = parseT(n)
	return nil
}

// GetGlideinLifecycle fetches one row. ErrNotFound if absent.
func (s *Store) GetGlideinLifecycle(ctx context.Context, id string) (*GlideinLifecycle, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+lifecycleSelectColumns+` FROM glidein_lifecycles WHERE id = ?`,
		id)
	p, err := scanGlideinLifecycle(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("factory: get glidein lifecycle: %w", err)
	}
	return p, nil
}

// ListGlideinLifecyclesByState walks rows in the given state ordered
// oldest-first (so the watcher catches up on stragglers before
// servicing fresh submissions). limit <= 0 → no cap.
func (s *Store) ListGlideinLifecyclesByState(ctx context.Context, state string, limit int) ([]*GlideinLifecycle, error) {
	q := `SELECT ` + lifecycleSelectColumns + `
		FROM glidein_lifecycles WHERE state = ? ORDER BY created_at ASC`
	args := []any{state}
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	return s.queryLifecycles(ctx, q, args...)
}

// ListGlideinLifecyclesByGroup returns rows for a group, newest
// first, for the UI's listing view. Capped at limit; 0 → unlimited.
func (s *Store) ListGlideinLifecyclesByGroup(ctx context.Context, groupID string, limit int) ([]*GlideinLifecycle, error) {
	q := `SELECT ` + lifecycleSelectColumns + `
		FROM glidein_lifecycles WHERE group_id = ? ORDER BY created_at DESC`
	args := []any{groupID}
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	return s.queryLifecycles(ctx, q, args...)
}

// ListGlideinLifecyclesByEntry mirrors ListGlideinLifecyclesByGroup
// keyed by entry_id.
func (s *Store) ListGlideinLifecyclesByEntry(ctx context.Context, entryID string, limit int) ([]*GlideinLifecycle, error) {
	q := `SELECT ` + lifecycleSelectColumns + `
		FROM glidein_lifecycles WHERE entry_id = ? ORDER BY created_at DESC`
	args := []any{entryID}
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	return s.queryLifecycles(ctx, q, args...)
}

// ListGlideinLifecycles returns rows newest-first with no filter.
// Used as the default UI listing when neither group nor entry is
// supplied. limit <= 0 → 100 (avoid an accidental table dump).
func (s *Store) ListGlideinLifecycles(ctx context.Context, limit int) ([]*GlideinLifecycle, error) {
	if limit <= 0 {
		limit = 100
	}
	q := `SELECT ` + lifecycleSelectColumns + `
		FROM glidein_lifecycles ORDER BY created_at DESC LIMIT ?`
	return s.queryLifecycles(ctx, q, limit)
}

func (s *Store) queryLifecycles(ctx context.Context, q string, args ...any) ([]*GlideinLifecycle, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("factory: query glidein lifecycles: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*GlideinLifecycle
	for rows.Next() {
		p, err := scanGlideinLifecycle(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// nullStringPtr formats a *time.Time as a NullString suitable for
// a TEXT NULL column. nil → NULL, non-nil → RFC3339Nano.
func nullStringPtr(t *time.Time) sql.NullString {
	if t == nil {
		return sql.NullString{}
	}
	return sql.NullString{String: t.UTC().Format(time.RFC3339Nano), Valid: true}
}
