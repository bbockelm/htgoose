package factory

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bbockelm/htgoose/internal/auth"
)

// ErrNotFound is returned when a lookup matches no rows.
var ErrNotFound = errors.New("factory: not found")

// Store persists factory state: targets, credentials, remote clients
// and device codes. All cryptographic operations on credentials go
// through the KEK held on the Store.
type Store struct {
	db  *sql.DB
	kek *KEK
}

// NewStore wraps a *sql.DB with the given KEK.
func NewStore(db *sql.DB, kek *KEK) *Store {
	return &Store{db: db, kek: kek}
}

// KEK exposes the configured KEK for callers that need to wrap
// credentials of their own (e.g. tests). Returns nil when none set.
func (s *Store) KEK() *KEK { return s.kek }

func nowUTC() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
}

func parseT(s string) time.Time {
	for _, l := range []string{"2006-01-02T15:04:05.000Z", time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func parseTPtr(ns sql.NullString) *time.Time {
	if !ns.Valid || ns.String == "" {
		return nil
	}
	t := parseT(ns.String)
	if t.IsZero() {
		return nil
	}
	return &t
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ---- targets ------------------------------------------------------------

// CreateTarget inserts a new target. ID is generated if blank.
//
// For ssh-mode targets we also seed a single offline RemoteClient row
// bound to the new target. The dial-now flow then flips this row to
// online when the agent calls back; the Clients tab shows it in the
// meantime as "this target hasn't been dialed yet".
func (s *Store) CreateTarget(ctx context.Context, t *Target) error {
	if t.ID == "" {
		t.ID = auth.NewUUID()
	}
	if t.Mode == "" {
		t.Mode = TargetModeManual
	}
	if t.BatchConfig == "" {
		t.BatchConfig = "{}"
	}
	if t.Mode == TargetModeSSH && t.SSHPort == 0 {
		t.SSHPort = 22
	}
	n := nowUTC()
	var creator any
	if t.CreatorID != nil {
		creator = *t.CreatorID
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO factory_targets
			(id, name, description, mode, enabled, creator_id,
			 ssh_host, ssh_port, ssh_user, proxy_jump, batch_config, created_at, updated_at)
		 VALUES (?,?,?,?,?,?, ?,?,?,?,?,?,?)`,
		t.ID, t.Name, t.Description, t.Mode, boolToInt(t.Enabled), creator,
		t.SSHHost, t.SSHPort, t.SSHUser, t.ProxyJump, t.BatchConfig, n, n,
	)
	if err != nil {
		return fmt.Errorf("factory: create target: %w", err)
	}
	t.CreatedAt = parseT(n)
	t.UpdatedAt = t.CreatedAt

	if t.Mode == TargetModeSSH {
		client := &RemoteClient{
			TargetID:   &t.ID,
			Name:       t.SSHHost,
			Mode:       TargetModeSSH,
			Status:     ClientStatusOffline,
			RemoteHost: t.SSHHost,
			RemoteUser: t.SSHUser,
		}
		if err := s.CreateClient(ctx, client); err != nil {
			return fmt.Errorf("factory: create placeholder client: %w", err)
		}
	}
	return nil
}

// UpdateTarget rewrites an existing target row. Returns ErrNotFound.
func (s *Store) UpdateTarget(ctx context.Context, t *Target) error {
	n := nowUTC()
	res, err := s.db.ExecContext(ctx,
		`UPDATE factory_targets
			SET name = ?, description = ?, mode = ?, enabled = ?,
			    ssh_host = ?, ssh_port = ?, ssh_user = ?, proxy_jump = ?,
			    batch_config = ?, updated_at = ?
		  WHERE id = ?`,
		t.Name, t.Description, t.Mode, boolToInt(t.Enabled),
		t.SSHHost, t.SSHPort, t.SSHUser, t.ProxyJump, t.BatchConfig, n, t.ID,
	)
	if err != nil {
		return fmt.Errorf("factory: update target: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrNotFound
	}
	t.UpdatedAt = parseT(n)
	return nil
}

// DeleteTarget removes a target row.
func (s *Store) DeleteTarget(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM factory_targets WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("factory: delete target: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrNotFound
	}
	return nil
}

const targetSelectColumns = `t.id, t.name, t.description, t.mode, t.enabled, t.creator_id,
	t.ssh_host, t.ssh_port, t.ssh_user, t.proxy_jump, t.batch_config,
	t.last_probe_report, t.last_probe_at,
	t.created_at, t.updated_at,
	COALESCE(u.display_name, COALESCE(u.email, ''))`

func scanTarget(row interface{ Scan(...any) error }) (*Target, error) {
	t := &Target{}
	var enabled int
	var creator sql.NullString
	var created, updated string
	var creatorDisplay sql.NullString
	var lastProbeAt sql.NullString
	if err := row.Scan(&t.ID, &t.Name, &t.Description, &t.Mode, &enabled, &creator,
		&t.SSHHost, &t.SSHPort, &t.SSHUser, &t.ProxyJump, &t.BatchConfig,
		&t.LastProbeReport, &lastProbeAt,
		&created, &updated, &creatorDisplay); err != nil {
		return nil, err
	}
	t.Enabled = enabled != 0
	if creator.Valid {
		v := creator.String
		t.CreatorID = &v
	}
	if creatorDisplay.Valid {
		t.CreatorName = creatorDisplay.String
	}
	t.LastProbeAt = parseTPtr(lastProbeAt)
	t.CreatedAt = parseT(created)
	t.UpdatedAt = parseT(updated)
	return t, nil
}

// SetProbeReport replaces the latest probe report stored on a target.
// The JSON body is opaque to the store.
func (s *Store) SetProbeReport(ctx context.Context, targetID, report string) error {
	if report == "" {
		report = "{}"
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE factory_targets SET last_probe_report = ?, last_probe_at = ?, updated_at = ?
		 WHERE id = ?`,
		report, nowUTC(), nowUTC(), targetID)
	if err != nil {
		return fmt.Errorf("factory: set probe report: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- target shapes -----------------------------------------------------

// CreateShape inserts a new shape. ID is generated when blank.
func (s *Store) CreateShape(ctx context.Context, sh *TargetShape) error {
	if sh.ID == "" {
		sh.ID = auth.NewUUID()
	}
	if sh.Env == "" {
		sh.Env = "{}"
	}
	if sh.SubmitArgs == "" {
		sh.SubmitArgs = "[]"
	}
	if sh.Extra == "" {
		sh.Extra = "{}"
	}
	n := nowUTC()
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO factory_target_shapes
			(id, target_id, name, description, enabled,
			 batch_system, submit_command, queue, account, cpus, memory_mb, disk_mb,
			 gpus, whole_node, walltime_seconds, executable, working_dir,
			 env, submit_args, extra, concurrent_jobs, created_at, updated_at)
		 VALUES (?,?,?,?,?, ?,?,?,?,?,?,?, ?,?,?,?,?, ?,?,?,?,?,?)`,
		sh.ID, sh.TargetID, sh.Name, sh.Description, boolToInt(sh.Enabled),
		sh.BatchSystem, sh.SubmitCommand, sh.Queue, sh.Account, sh.CPUs, sh.MemoryMB, sh.DiskMB,
		sh.GPUs, boolToInt(sh.WholeNode), sh.WalltimeSeconds, sh.Executable, sh.WorkingDir,
		sh.Env, sh.SubmitArgs, sh.Extra, sh.ConcurrentJobs, n, n,
	)
	if err != nil {
		return fmt.Errorf("factory: create shape: %w", err)
	}
	sh.CreatedAt = parseT(n)
	sh.UpdatedAt = sh.CreatedAt
	return nil
}

// UpdateShape rewrites an existing shape row.
func (s *Store) UpdateShape(ctx context.Context, sh *TargetShape) error {
	n := nowUTC()
	res, err := s.db.ExecContext(ctx,
		`UPDATE factory_target_shapes
			SET name = ?, description = ?, enabled = ?,
			    batch_system = ?, submit_command = ?, queue = ?, account = ?,
			    cpus = ?, memory_mb = ?, disk_mb = ?, gpus = ?, whole_node = ?,
			    walltime_seconds = ?, executable = ?, working_dir = ?,
			    env = ?, submit_args = ?, extra = ?, concurrent_jobs = ?,
			    updated_at = ?
		  WHERE id = ?`,
		sh.Name, sh.Description, boolToInt(sh.Enabled),
		sh.BatchSystem, sh.SubmitCommand, sh.Queue, sh.Account,
		sh.CPUs, sh.MemoryMB, sh.DiskMB, sh.GPUs, boolToInt(sh.WholeNode),
		sh.WalltimeSeconds, sh.Executable, sh.WorkingDir,
		sh.Env, sh.SubmitArgs, sh.Extra, sh.ConcurrentJobs,
		n, sh.ID,
	)
	if err != nil {
		return fmt.Errorf("factory: update shape: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrNotFound
	}
	sh.UpdatedAt = parseT(n)
	return nil
}

// DeleteShape removes a shape by id.
func (s *Store) DeleteShape(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM factory_target_shapes WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("factory: delete shape: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrNotFound
	}
	return nil
}

const shapeSelectColumns = `id, target_id, name, description, enabled,
	batch_system, submit_command, queue, account, cpus, memory_mb, disk_mb,
	gpus, whole_node, walltime_seconds, executable, working_dir,
	env, submit_args, extra, concurrent_jobs, created_at, updated_at`

func scanShape(row interface{ Scan(...any) error }) (*TargetShape, error) {
	sh := &TargetShape{}
	var enabled, wholeNode int
	var created, updated string
	if err := row.Scan(&sh.ID, &sh.TargetID, &sh.Name, &sh.Description, &enabled,
		&sh.BatchSystem, &sh.SubmitCommand, &sh.Queue, &sh.Account, &sh.CPUs, &sh.MemoryMB, &sh.DiskMB,
		&sh.GPUs, &wholeNode, &sh.WalltimeSeconds, &sh.Executable, &sh.WorkingDir,
		&sh.Env, &sh.SubmitArgs, &sh.Extra, &sh.ConcurrentJobs,
		&created, &updated); err != nil {
		return nil, err
	}
	sh.Enabled = enabled != 0
	sh.WholeNode = wholeNode != 0
	sh.CreatedAt = parseT(created)
	sh.UpdatedAt = parseT(updated)
	return sh, nil
}

// ListShapes returns every shape for the given target.
func (s *Store) ListShapes(ctx context.Context, targetID string) ([]*TargetShape, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+shapeSelectColumns+` FROM factory_target_shapes
		  WHERE target_id = ? ORDER BY name`, targetID)
	if err != nil {
		return nil, fmt.Errorf("factory: list shapes: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*TargetShape
	for rows.Next() {
		sh, err := scanShape(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sh)
	}
	return out, rows.Err()
}

// GetShape looks up one shape by id.
func (s *Store) GetShape(ctx context.Context, id string) (*TargetShape, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+shapeSelectColumns+` FROM factory_target_shapes WHERE id = ?`, id)
	sh, err := scanShape(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("factory: get shape: %w", err)
	}
	return sh, nil
}

// GetTarget looks up one target by id.
func (s *Store) GetTarget(ctx context.Context, id string) (*Target, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+targetSelectColumns+
		` FROM factory_targets t LEFT JOIN users u ON u.id = t.creator_id WHERE t.id = ?`, id)
	t, err := scanTarget(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("factory: get target: %w", err)
	}
	return t, nil
}

// ListTargets returns every target.
func (s *Store) ListTargets(ctx context.Context) ([]*Target, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+targetSelectColumns+
		` FROM factory_targets t LEFT JOIN users u ON u.id = t.creator_id ORDER BY t.name`)
	if err != nil {
		return nil, fmt.Errorf("factory: list targets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*Target
	for rows.Next() {
		t, err := scanTarget(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ---- credentials --------------------------------------------------------

// PutCredential upserts a credential of the given kind for the target.
// Plaintext is encrypted in-process; only ciphertext+wrappedDEK are
// written to the DB.
func (s *Store) PutCredential(ctx context.Context, targetID, kind string, plaintext []byte) error {
	if s.kek == nil {
		return errors.New("factory: no KEK configured; credential storage disabled")
	}
	wrapped, payload, err := s.kek.WrapAndEncrypt(plaintext)
	if err != nil {
		return err
	}
	id := auth.NewUUID()
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO factory_target_credentials (id, target_id, kind, wrapped_dek, payload)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(target_id, kind) DO UPDATE SET
			wrapped_dek = excluded.wrapped_dek, payload = excluded.payload`,
		id, targetID, kind, wrapped, payload)
	if err != nil {
		return fmt.Errorf("factory: put credential: %w", err)
	}
	return nil
}

// GetCredential reads + decrypts a credential. Returns ErrNotFound if
// no row exists for (targetID, kind).
func (s *Store) GetCredential(ctx context.Context, targetID, kind string) ([]byte, error) {
	if s.kek == nil {
		return nil, errors.New("factory: no KEK configured; credential storage disabled")
	}
	var wrapped, payload []byte
	err := s.db.QueryRowContext(ctx,
		`SELECT wrapped_dek, payload FROM factory_target_credentials
		  WHERE target_id = ? AND kind = ?`, targetID, kind).Scan(&wrapped, &payload)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("factory: get credential: %w", err)
	}
	return s.kek.DecryptWrapped(wrapped, payload)
}

// ListCredentialKinds returns the kinds (private_key, password, …)
// stored for a target. Plaintext is not loaded.
func (s *Store) ListCredentialKinds(ctx context.Context, targetID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT kind FROM factory_target_credentials WHERE target_id = ? ORDER BY kind`,
		targetID)
	if err != nil {
		return nil, fmt.Errorf("factory: list creds: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// DeleteCredential removes one credential.
func (s *Store) DeleteCredential(ctx context.Context, targetID, kind string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM factory_target_credentials WHERE target_id = ? AND kind = ?`,
		targetID, kind)
	return err
}

// ---- remote clients -----------------------------------------------------

// CreateClient inserts a new remote client row. ID is auto-generated.
func (s *Store) CreateClient(ctx context.Context, c *RemoteClient) error {
	if c.ID == "" {
		c.ID = auth.NewUUID()
	}
	if c.Status == "" {
		c.Status = ClientStatusPending
	}
	if c.StatusDetail == "" {
		c.StatusDetail = "{}"
	}
	var targetID any
	if c.TargetID != nil {
		targetID = *c.TargetID
	}
	var lastSeen any
	if c.LastSeen != nil {
		lastSeen = c.LastSeen.UTC().Format("2006-01-02T15:04:05.000Z")
	}
	n := nowUTC()
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO factory_remote_clients
			(id, target_id, name, mode, status, last_seen,
			 remote_user, remote_host, remote_os, remote_arch,
			 agent_version, agent_checksum, status_detail, created_at, updated_at)
		 VALUES (?,?,?,?,?,?, ?,?,?,?, ?,?,?,?,?)`,
		c.ID, targetID, c.Name, c.Mode, c.Status, lastSeen,
		c.RemoteUser, c.RemoteHost, c.RemoteOS, c.RemoteArch,
		c.AgentVersion, c.AgentChecksum, c.StatusDetail, n, n,
	)
	if err != nil {
		return fmt.Errorf("factory: create client: %w", err)
	}
	c.CreatedAt = parseT(n)
	c.UpdatedAt = c.CreatedAt
	return nil
}

// SetClientAPIKey writes a freshly hashed API key for the given
// client. Returns ErrNotFound if no client matches.
func (s *Store) SetClientAPIKey(ctx context.Context, clientID, rawKey string) error {
	h := hashAPIKey(rawKey)
	res, err := s.db.ExecContext(ctx,
		`UPDATE factory_remote_clients SET api_key_hash = ?, updated_at = ? WHERE id = ?`,
		h, nowUTC(), clientID)
	if err != nil {
		return fmt.Errorf("factory: set api key: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrNotFound
	}
	return nil
}

// LookupClientByAPIKey finds a client by its raw API key (we look up
// by its hash). Returns ErrNotFound when no client matches.
func (s *Store) LookupClientByAPIKey(ctx context.Context, rawKey string) (*RemoteClient, error) {
	if rawKey == "" {
		return nil, ErrNotFound
	}
	return s.findClient(ctx,
		"api_key_hash = ?", hashAPIKey(rawKey))
}

// GetClient looks up one client by ID.
func (s *Store) GetClient(ctx context.Context, id string) (*RemoteClient, error) {
	return s.findClient(ctx, "c.id = ?", id)
}

// ClientForSSHTarget returns the single ssh-mode client bound to the
// given target. Returns ErrNotFound if the target has no client row
// (shouldn't happen for targets created through the normal flow, but
// could on legacy data).
func (s *Store) ClientForSSHTarget(ctx context.Context, targetID string) (*RemoteClient, error) {
	return s.findClient(ctx,
		"c.target_id = ? AND c.mode = ? ORDER BY c.created_at ASC LIMIT 1",
		targetID, TargetModeSSH)
}

// ClientForTarget returns the most recently active client bound to
// the given target, regardless of mode (ssh or manual). Prefers
// online clients so the on-demand probe / submit_glidein endpoints
// don't enqueue work for a dead agent when a live one is sitting
// alongside it.
//
// Returns ErrNotFound when no client is bound. The caller surfaces
// that as "no agent has connected from this target yet".
func (s *Store) ClientForTarget(ctx context.Context, targetID string) (*RemoteClient, error) {
	// `status = 'online'` first; tie-broken by most-recent
	// last_seen. If no online client exists, fall back to any
	// client (best-effort: the operator may still want to enqueue
	// a task that will be claimed when the agent reconnects).
	c, err := s.findClient(ctx,
		`c.target_id = ? AND c.status = ?
		 ORDER BY c.last_seen DESC LIMIT 1`,
		targetID, ClientStatusOnline)
	if err == nil {
		return c, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	return s.findClient(ctx,
		"c.target_id = ? ORDER BY c.last_seen DESC LIMIT 1", targetID)
}

// ListClients returns every client, with target name joined.
func (s *Store) ListClients(ctx context.Context) ([]*RemoteClient, error) {
	rows, err := s.db.QueryContext(ctx, clientSelect+
		` FROM factory_remote_clients c LEFT JOIN factory_targets t ON t.id = c.target_id
		   ORDER BY c.created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("factory: list clients: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*RemoteClient
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

const clientSelect = `SELECT c.id, c.target_id, c.name, c.mode, c.status, c.last_seen,
	c.remote_user, c.remote_host, c.remote_os, c.remote_arch,
	c.agent_version, c.agent_checksum, c.status_detail, c.created_at, c.updated_at,
	COALESCE(t.name, '')`

func (s *Store) findClient(ctx context.Context, where string, args ...any) (*RemoteClient, error) {
	row := s.db.QueryRowContext(ctx, clientSelect+
		` FROM factory_remote_clients c LEFT JOIN factory_targets t ON t.id = c.target_id
		   WHERE `+where, args...)
	c, err := scanClient(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("factory: find client: %w", err)
	}
	return c, nil
}

func scanClient(row interface{ Scan(...any) error }) (*RemoteClient, error) {
	c := &RemoteClient{}
	var targetID sql.NullString
	var lastSeen sql.NullString
	var created, updated string
	if err := row.Scan(&c.ID, &targetID, &c.Name, &c.Mode, &c.Status, &lastSeen,
		&c.RemoteUser, &c.RemoteHost, &c.RemoteOS, &c.RemoteArch,
		&c.AgentVersion, &c.AgentChecksum, &c.StatusDetail, &created, &updated,
		&c.TargetName); err != nil {
		return nil, err
	}
	if targetID.Valid {
		v := targetID.String
		c.TargetID = &v
	}
	c.LastSeen = parseTPtr(lastSeen)
	c.CreatedAt = parseT(created)
	c.UpdatedAt = parseT(updated)
	return c, nil
}

// HeartbeatClient updates last_seen + status + status_detail for a client.
// MarkAllOnlineOffline transitions every currently-online client to
// offline and writes the supplied reason into status_detail. Used at
// daemon startup: htgoose has no in-memory knowledge of which agents
// survived a restart, and SSH-mode tunnels are torn down with the
// process. Manual-mode agents that are still alive will heartbeat
// themselves back to online within one heartbeat interval.
func (s *Store) MarkAllOnlineOffline(ctx context.Context, reason string) (int, error) {
	if reason == "" {
		reason = "htgoose restart"
	}
	detail := fmt.Sprintf(`{"offline_reason":%q,"swept_at":%q}`,
		reason, nowUTC())
	res, err := s.db.ExecContext(ctx,
		`UPDATE factory_remote_clients
		    SET status = ?, status_detail = ?, updated_at = ?
		  WHERE status = ?`,
		ClientStatusOffline, detail, nowUTC(), ClientStatusOnline)
	if err != nil {
		return 0, fmt.Errorf("factory: sweep all online: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// SweepStaleClients flips any 'online' client whose last_seen is older
// than staleAfter (or NULL) to 'offline'. Returns the count.
func (s *Store) SweepStaleClients(ctx context.Context, staleAfter time.Duration) (int, error) {
	cutoff := time.Now().Add(-staleAfter).UTC().Format("2006-01-02T15:04:05.000Z")
	detail := fmt.Sprintf(`{"offline_reason":"no heartbeat in %s","swept_at":%q}`,
		staleAfter, nowUTC())
	res, err := s.db.ExecContext(ctx,
		`UPDATE factory_remote_clients
		    SET status = ?, status_detail = ?, updated_at = ?
		  WHERE status = ? AND (last_seen IS NULL OR last_seen < ?)`,
		ClientStatusOffline, detail, nowUTC(), ClientStatusOnline, cutoff)
	if err != nil {
		return 0, fmt.Errorf("factory: sweep stale: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

func (s *Store) HeartbeatClient(ctx context.Context, clientID, status, statusDetail string) error {
	if status == "" {
		status = ClientStatusOnline
	}
	if statusDetail == "" {
		statusDetail = "{}"
	}
	n := nowUTC()
	res, err := s.db.ExecContext(ctx,
		`UPDATE factory_remote_clients
		   SET status = ?, status_detail = ?, last_seen = ?, updated_at = ?
		 WHERE id = ?`,
		status, statusDetail, n, n, clientID)
	if err != nil {
		return fmt.Errorf("factory: heartbeat: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkClientPlatform updates the user/host/os/arch/version fields once
// the agent's bootstrap reports them. Idempotent.
func (s *Store) MarkClientPlatform(ctx context.Context, clientID string, p ClientPlatform) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE factory_remote_clients
		   SET remote_user = ?, remote_host = ?, remote_os = ?, remote_arch = ?,
		       agent_version = ?, agent_checksum = ?, updated_at = ?
		 WHERE id = ?`,
		p.User, p.Host, p.OS, p.Arch, p.Version, p.Checksum, nowUTC(), clientID)
	if err != nil {
		return fmt.Errorf("factory: mark platform: %w", err)
	}
	return nil
}

// ClientPlatform bundles agent-reported platform information.
type ClientPlatform struct {
	User, Host, OS, Arch, Version, Checksum string
}

// SetClientTarget points a client at a target.
func (s *Store) SetClientTarget(ctx context.Context, clientID, targetID string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE factory_remote_clients SET target_id = ?, updated_at = ? WHERE id = ?`,
		targetID, nowUTC(), clientID)
	return err
}

// DeleteClient removes a client row.
func (s *Store) DeleteClient(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM factory_remote_clients WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("factory: delete client: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- tasks --------------------------------------------------------------

// CreateTask inserts a new pending task for a client.
func (s *Store) CreateTask(ctx context.Context, t *Task) error {
	if t.ID == "" {
		t.ID = auth.NewUUID()
	}
	if t.Status == "" {
		t.Status = TaskStatusPending
	}
	if t.Payload == "" {
		t.Payload = "{}"
	}
	if t.Result == "" {
		t.Result = "{}"
	}
	n := nowUTC()
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO factory_tasks (id, client_id, kind, payload, status, result, created_at)
		 VALUES (?,?,?,?,?,?,?)`,
		t.ID, t.ClientID, t.Kind, t.Payload, t.Status, t.Result, n)
	if err != nil {
		return fmt.Errorf("factory: create task: %w", err)
	}
	t.CreatedAt = parseT(n)
	return nil
}

const taskSelectColumns = `id, client_id, kind, payload, status, result, error,
	created_at, claimed_at, finished_at`

func scanTask(row interface{ Scan(...any) error }) (*Task, error) {
	t := &Task{}
	var created string
	var claimed, finished sql.NullString
	if err := row.Scan(&t.ID, &t.ClientID, &t.Kind, &t.Payload, &t.Status,
		&t.Result, &t.Error, &created, &claimed, &finished); err != nil {
		return nil, err
	}
	t.CreatedAt = parseT(created)
	t.ClaimedAt = parseTPtr(claimed)
	t.FinishedAt = parseTPtr(finished)
	return t, nil
}

// GetTask looks up one task by id.
func (s *Store) GetTask(ctx context.Context, id string) (*Task, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+taskSelectColumns+` FROM factory_tasks WHERE id = ?`, id)
	t, err := scanTask(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("factory: get task: %w", err)
	}
	return t, nil
}

// ClaimNextTask atomically flips the oldest pending task for clientID
// to 'claimed' and returns it. Returns ErrNotFound when the client
// has no pending tasks. Uses SQLite's RETURNING (3.35+) to keep the
// flip + read in one round-trip.
func (s *Store) ClaimNextTask(ctx context.Context, clientID string) (*Task, error) {
	return s.ClaimNextTaskOfKind(ctx, clientID, "")
}

// ClaimNextTaskOfKind is the kind-filtered claim variant used by
// the agent's per-kind worker pools. An empty kind means "any" and
// behaves identically to ClaimNextTask. Keeping both share the same
// SQL keeps the RETURNING semantics consistent.
func (s *Store) ClaimNextTaskOfKind(ctx context.Context, clientID, kind string) (*Task, error) {
	n := nowUTC()
	var row *sql.Row
	if kind == "" {
		row = s.db.QueryRowContext(ctx,
			`UPDATE factory_tasks
			    SET status = ?, claimed_at = ?
			  WHERE id = (
			      SELECT id FROM factory_tasks
			       WHERE client_id = ? AND status = ?
			       ORDER BY created_at ASC LIMIT 1)
			  RETURNING `+taskSelectColumns,
			TaskStatusClaimed, n, clientID, TaskStatusPending)
	} else {
		row = s.db.QueryRowContext(ctx,
			`UPDATE factory_tasks
			    SET status = ?, claimed_at = ?
			  WHERE id = (
			      SELECT id FROM factory_tasks
			       WHERE client_id = ? AND status = ? AND kind = ?
			       ORDER BY created_at ASC LIMIT 1)
			  RETURNING `+taskSelectColumns,
			TaskStatusClaimed, n, clientID, TaskStatusPending, kind)
	}
	t, err := scanTask(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("factory: claim task: %w", err)
	}
	return t, nil
}

// UpdateTaskProgress writes a partial result into a still-running
// task so the UI's polling reader sees state transitions before
// the task terminates. Only updates rows in 'claimed' (or
// 'pending', defensively); a 'done' / 'failed' row is final and we
// don't overwrite it from a late progress POST.
//
// The result string is opaque JSON; we leave status alone so the
// UI's poll loop continues to fire until FinishTask flips it. The
// agent typically calls this several times during a submit_test
// or submit_glidein action — once per state transition.
func (s *Store) UpdateTaskProgress(ctx context.Context, id, result string) error {
	if result == "" {
		result = "{}"
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE factory_tasks
		    SET result = ?
		  WHERE id = ? AND status IN (?, ?)`,
		result, id, TaskStatusPending, TaskStatusClaimed)
	if err != nil {
		return fmt.Errorf("factory: progress update: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		// Either the task is gone or it's already terminal; neither
		// is a real error from the agent's perspective.
		return ErrNotFound
	}
	return nil
}

// FinishTask records the agent's result on a claimed task.
func (s *Store) FinishTask(ctx context.Context, id, status, result, errMsg string) error {
	if status != TaskStatusDone && status != TaskStatusFailed {
		return fmt.Errorf("factory: finish task: status must be done|failed, got %q", status)
	}
	if result == "" {
		result = "{}"
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE factory_tasks
		    SET status = ?, result = ?, error = ?, finished_at = ?
		  WHERE id = ? AND status IN (?, ?)`,
		status, result, errMsg, nowUTC(),
		id, TaskStatusPending, TaskStatusClaimed)
	if err != nil {
		return fmt.Errorf("factory: finish task: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrNotFound
	}
	return nil
}

// ListTasksForClient returns recent tasks for a client, newest first.
func (s *Store) ListTasksForClient(ctx context.Context, clientID string, limit int) ([]*Task, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+taskSelectColumns+` FROM factory_tasks
		  WHERE client_id = ? ORDER BY created_at DESC LIMIT ?`,
		clientID, limit)
	if err != nil {
		return nil, fmt.Errorf("factory: list tasks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*Task
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ---- device codes -------------------------------------------------------

// IssueDeviceCode mints a fresh (device_code, user_code) pair for the
// given client and persists it with a 15-minute expiry. Returns the
// populated row.
func (s *Store) IssueDeviceCode(ctx context.Context, clientID string, ttl time.Duration) (*DeviceCode, error) {
	if ttl == 0 {
		ttl = 15 * time.Minute
	}
	dc := &DeviceCode{
		DeviceCode: randURLToken(32),
		UserCode:   randUserCode(),
		ClientID:   clientID,
		Status:     DeviceStatusPending,
		ExpiresAt:  time.Now().Add(ttl).UTC(),
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO factory_device_codes (device_code, user_code, client_id, status, expires_at)
		 VALUES (?, ?, ?, ?, ?)`,
		dc.DeviceCode, dc.UserCode, dc.ClientID, dc.Status,
		dc.ExpiresAt.Format("2006-01-02T15:04:05.000Z"),
	)
	if err != nil {
		return nil, fmt.Errorf("factory: issue device code: %w", err)
	}
	dc.CreatedAt = time.Now().UTC()
	return dc, nil
}

// GetDeviceCodeByUser looks up by user_code (operator-facing).
func (s *Store) GetDeviceCodeByUser(ctx context.Context, userCode string) (*DeviceCode, error) {
	return s.findDeviceCode(ctx, "user_code = ?", normalizeUserCode(userCode))
}

// GetDeviceCode looks up by device_code (agent-facing).
func (s *Store) GetDeviceCode(ctx context.Context, deviceCode string) (*DeviceCode, error) {
	return s.findDeviceCode(ctx, "device_code = ?", deviceCode)
}

// ApproveDeviceCode flips a pending code to approved, recording the
// approving user and (optionally) the target the agent should bind
// to. Empty values are stored as NULL so the foreign-key constraints
// don't fire on placeholder "" strings.
func (s *Store) ApproveDeviceCode(ctx context.Context, userCode, approverID, targetID string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE factory_device_codes SET status = ?, approved_by = ?, target_id = ?
		 WHERE user_code = ? AND status = ?`,
		DeviceStatusApproved, nullable(approverID), nullable(targetID),
		normalizeUserCode(userCode), DeviceStatusPending)
	if err != nil {
		return fmt.Errorf("factory: approve device code: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrNotFound
	}
	return nil
}

// ConsumeDeviceCode marks an approved code as consumed and returns its
// row (so the API layer can mint and return the API key).
func (s *Store) ConsumeDeviceCode(ctx context.Context, deviceCode string) (*DeviceCode, error) {
	dc, err := s.GetDeviceCode(ctx, deviceCode)
	if err != nil {
		return nil, err
	}
	if dc.Status != DeviceStatusApproved {
		return nil, fmt.Errorf("factory: device code in state %q, not approved", dc.Status)
	}
	if time.Now().After(dc.ExpiresAt) {
		return nil, errors.New("factory: device code expired")
	}
	_, err = s.db.ExecContext(ctx,
		`UPDATE factory_device_codes SET status = ? WHERE device_code = ?`,
		DeviceStatusConsumed, deviceCode)
	if err != nil {
		return nil, fmt.Errorf("factory: consume device code: %w", err)
	}
	dc.Status = DeviceStatusConsumed
	return dc, nil
}

func (s *Store) findDeviceCode(ctx context.Context, where string, args ...any) (*DeviceCode, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT device_code, user_code, client_id, status, approved_by, target_id, created_at, expires_at
		   FROM factory_device_codes WHERE `+where, args...)
	dc := &DeviceCode{}
	var approved sql.NullString
	var target sql.NullString
	var created, expires string
	if err := row.Scan(&dc.DeviceCode, &dc.UserCode, &dc.ClientID, &dc.Status,
		&approved, &target, &created, &expires); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("factory: find device code: %w", err)
	}
	if approved.Valid {
		v := approved.String
		dc.ApprovedBy = &v
	}
	if target.Valid {
		v := target.String
		dc.TargetID = &v
	}
	dc.CreatedAt = parseT(created)
	dc.ExpiresAt = parseT(expires)
	return dc, nil
}

// ---- token helpers ------------------------------------------------------

// MintAPIKey returns a fresh URL-safe random API key (256 bits).
// The caller is responsible for hashing+persisting it via SetClientAPIKey.
func MintAPIKey() string { return randURLToken(32) }

// hashAPIKey returns the lowercase hex SHA-256 of an API key.
func hashAPIKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func randURLToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("factory: rand: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// userCodeAlphabet is RFC 8628-style: unambiguous uppercase letters.
const userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"

// randUserCode mints a short human-readable activation code like
// "WDJB-MJHT". Eight chars from a 20-letter alphabet → 20^8 ≈ 2.5e10
// possibilities, plenty for the 15-minute window with rate-limiting.
func randUserCode() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("factory: rand: " + err.Error())
	}
	var out [9]byte
	for i, c := range b {
		out[i] = userCodeAlphabet[int(c)%len(userCodeAlphabet)]
	}
	// insert dash at position 4 → result fits in out[:9]
	copy(out[5:], out[4:8])
	out[4] = '-'
	return string(out[:9])
}

func normalizeUserCode(s string) string {
	return strings.ToUpper(strings.TrimSpace(s))
}

// nullable maps "" → SQL NULL (so callers don't have to juggle
// sql.NullString every time we have an optional column).
func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

