package groups

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/bbockelm/htgoose/internal/auth"
)

// scheddNamesJSON converts a Group's ScheddNames slice to the JSON
// blob persisted in the schedd_names column. Always returns a valid
// JSON array (empty -> "[]") so the column never holds an invalid
// value the next read has to defensively parse around.
func scheddNamesJSON(names []string) string {
	if names == nil {
		names = []string{}
	}
	b, _ := json.Marshal(names)
	return string(b)
}

func parseScheddNames(raw string) []string {
	if raw == "" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}

func normalizeScheddMode(mode string) string {
	switch mode {
	case ScheddModeAll, ScheddModeManual, ScheddModeExpression:
		return mode
	default:
		return ScheddModeAll
	}
}

var (
	ErrNotFound = errors.New("groups: not found")
)

// Store persists groups, schedds, factories, and their associations.
type Store struct {
	db *sql.DB
}

func NewStore(db *sql.DB) *Store { return &Store{db: db} }

func now() string {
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

// ---- Groups -------------------------------------------------------------

func (s *Store) CreateGroup(ctx context.Context, g *Group) error {
	if g.ID == "" {
		g.ID = auth.NewUUID()
	}
	if g.JobConstraint == "" {
		g.JobConstraint = "JobStatus == 1"
	}
	g.ScheddMode = normalizeScheddMode(g.ScheddMode)
	n := now()
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO groups
			(id, name, description, job_constraint, match_expr, enabled,
			 schedd_mode, schedd_expression, schedd_names,
			 created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?,  ?, ?, ?,  ?, ?)`,
		g.ID, g.Name, g.Description, g.JobConstraint, g.MatchExpr, boolToInt(g.Enabled),
		g.ScheddMode, g.ScheddExpression, scheddNamesJSON(g.ScheddNames),
		n, n,
	)
	if err != nil {
		return fmt.Errorf("groups: create group: %w", err)
	}
	g.CreatedAt = parseT(n)
	g.UpdatedAt = g.CreatedAt
	return nil
}

func (s *Store) UpdateGroup(ctx context.Context, g *Group) error {
	g.ScheddMode = normalizeScheddMode(g.ScheddMode)
	n := now()
	res, err := s.db.ExecContext(ctx,
		`UPDATE groups
			SET name = ?, description = ?, job_constraint = ?, match_expr = ?, enabled = ?,
			    schedd_mode = ?, schedd_expression = ?, schedd_names = ?,
			    updated_at = ?
		  WHERE id = ?`,
		g.Name, g.Description, g.JobConstraint, g.MatchExpr, boolToInt(g.Enabled),
		g.ScheddMode, g.ScheddExpression, scheddNamesJSON(g.ScheddNames),
		n, g.ID)
	if err != nil {
		return fmt.Errorf("groups: update group: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrNotFound
	}
	g.UpdatedAt = parseT(n)
	return nil
}

func (s *Store) DeleteGroup(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM groups WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("groups: delete group: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) GetGroup(ctx context.Context, id string) (*Group, error) {
	g := &Group{}
	var enabled int
	var created, updated, scheddNames string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, description, job_constraint, match_expr, enabled,
		        schedd_mode, schedd_expression, schedd_names,
		        created_at, updated_at
		   FROM groups WHERE id = ?`, id).
		Scan(&g.ID, &g.Name, &g.Description, &g.JobConstraint, &g.MatchExpr, &enabled,
			&g.ScheddMode, &g.ScheddExpression, &scheddNames,
			&created, &updated)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("groups: get group: %w", err)
	}
	g.Enabled = enabled != 0
	g.ScheddMode = normalizeScheddMode(g.ScheddMode)
	g.ScheddNames = parseScheddNames(scheddNames)
	g.CreatedAt = parseT(created)
	g.UpdatedAt = parseT(updated)
	if g.Factories, err = s.factoriesForGroup(ctx, g.ID); err != nil {
		return nil, err
	}
	return g, nil
}

func (s *Store) ListGroups(ctx context.Context) ([]*Group, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, description, job_constraint, match_expr, enabled,
		        schedd_mode, schedd_expression, schedd_names,
		        created_at, updated_at
		   FROM groups ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("groups: list: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*Group
	for rows.Next() {
		g := &Group{}
		var enabled int
		var created, updated, scheddNames string
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, &g.JobConstraint, &g.MatchExpr, &enabled,
			&g.ScheddMode, &g.ScheddExpression, &scheddNames,
			&created, &updated); err != nil {
			return nil, err
		}
		g.Enabled = enabled != 0
		g.ScheddMode = normalizeScheddMode(g.ScheddMode)
		g.ScheddNames = parseScheddNames(scheddNames)
		g.CreatedAt = parseT(created)
		g.UpdatedAt = parseT(updated)
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Factories still come from join tables (factories are explicit
	// objects, unlike schedds which we discover at query time).
	for _, g := range out {
		if g.Factories, err = s.factoriesForGroup(ctx, g.ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ---- Schedds ------------------------------------------------------------

func (s *Store) UpsertSchedd(ctx context.Context, sc *Schedd) error {
	if sc.ID == "" {
		sc.ID = auth.NewUUID()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO schedds (id, name, address, pool) VALUES (?, ?, ?, ?)
		 ON CONFLICT(name, pool) DO UPDATE SET address = excluded.address`,
		sc.ID, sc.Name, sc.Address, sc.Pool)
	if err != nil {
		return fmt.Errorf("groups: upsert schedd: %w", err)
	}
	// On conflict the existing id is kept; refetch to ensure sc.ID is canonical.
	row := s.db.QueryRowContext(ctx,
		`SELECT id, address FROM schedds WHERE name = ? AND pool = ?`, sc.Name, sc.Pool)
	if err := row.Scan(&sc.ID, &sc.Address); err != nil {
		return fmt.Errorf("groups: re-read schedd: %w", err)
	}
	return nil
}

func (s *Store) ListSchedds(ctx context.Context) ([]Schedd, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, address, pool FROM schedds ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("groups: list schedds: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Schedd
	for rows.Next() {
		var sc Schedd
		if err := rows.Scan(&sc.ID, &sc.Name, &sc.Address, &sc.Pool); err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

func (s *Store) LinkScheddToGroup(ctx context.Context, groupID, scheddID string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO group_schedds (group_id, schedd_id) VALUES (?, ?)`,
		groupID, scheddID)
	if err != nil {
		return fmt.Errorf("groups: link schedd: %w", err)
	}
	return nil
}

func (s *Store) UnlinkScheddFromGroup(ctx context.Context, groupID, scheddID string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM group_schedds WHERE group_id = ? AND schedd_id = ?`,
		groupID, scheddID)
	return err
}

func (s *Store) scheddsForGroup(ctx context.Context, groupID string) ([]Schedd, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT s.id, s.name, s.address, s.pool
		   FROM schedds s
		   JOIN group_schedds gs ON gs.schedd_id = s.id
		  WHERE gs.group_id = ? ORDER BY s.name`, groupID)
	if err != nil {
		return nil, fmt.Errorf("groups: schedds for group: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Schedd
	for rows.Next() {
		var sc Schedd
		if err := rows.Scan(&sc.ID, &sc.Name, &sc.Address, &sc.Pool); err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

// ---- Factories ----------------------------------------------------------

func (s *Store) CreateFactory(ctx context.Context, f *Factory) error {
	if f.ID == "" {
		f.ID = auth.NewUUID()
	}
	if f.Kind == "" {
		f.Kind = FactoryKindAgent
	}
	n := now()
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO factories (id, name, description, endpoint, kind, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		f.ID, f.Name, f.Description, f.Endpoint, string(f.Kind), n, n)
	if err != nil {
		return fmt.Errorf("groups: create factory: %w", err)
	}
	return nil
}

func (s *Store) ListFactories(ctx context.Context) ([]Factory, error) {
	// LEFT JOIN against glidein_credentials so the list page can
	// show "X credentials" without a per-row probe. COALESCE keeps
	// the count column at 0 when no rows match.
	rows, err := s.db.QueryContext(ctx,
		`SELECT f.id, f.name, f.description, f.endpoint, f.kind,
		        COALESCE(COUNT(c.id), 0) AS credential_count
		   FROM factories f
		   LEFT JOIN glidein_credentials c ON c.factory_id = f.id
		  GROUP BY f.id
		  ORDER BY f.name`)
	if err != nil {
		return nil, fmt.Errorf("groups: list factories: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Factory
	for rows.Next() {
		var f Factory
		var kind string
		if err := rows.Scan(&f.ID, &f.Name, &f.Description, &f.Endpoint, &kind, &f.CredentialCount); err != nil {
			return nil, err
		}
		f.Kind = FactoryKind(kind)
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		entries, err := s.entriesForFactory(ctx, out[i].ID)
		if err != nil {
			return nil, err
		}
		out[i].Entries = entries
	}
	return out, nil
}

func (s *Store) UpsertFactoryEntry(ctx context.Context, e *FactoryEntry) error {
	if e.ID == "" {
		e.ID = auth.NewUUID()
	}
	if e.Arch == "" {
		e.Arch = "X86_64"
	}
	if e.OpSys == "" {
		e.OpSys = "LINUX"
	}
	if e.CPUs == 0 {
		e.CPUs = 1
	}
	if e.MemoryMB == 0 {
		e.MemoryMB = 2048
	}
	if e.DiskMB == 0 {
		e.DiskMB = 10240
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO factory_entries
			(id, factory_id, name, site, cpus, memory_mb, disk_mb, arch, opsys, extra_classad, enabled)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(factory_id, name) DO UPDATE SET
			 site = excluded.site, cpus = excluded.cpus, memory_mb = excluded.memory_mb,
			 disk_mb = excluded.disk_mb, arch = excluded.arch, opsys = excluded.opsys,
			 extra_classad = excluded.extra_classad, enabled = excluded.enabled`,
		e.ID, e.FactoryID, e.Name, e.Site, e.CPUs, e.MemoryMB, e.DiskMB, e.Arch, e.OpSys,
		e.ExtraClassAd, boolToInt(e.Enabled))
	if err != nil {
		return fmt.Errorf("groups: upsert entry: %w", err)
	}
	return nil
}

func (s *Store) LinkFactoryToGroup(ctx context.Context, groupID, factoryID string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO group_factories (group_id, factory_id) VALUES (?, ?)`,
		groupID, factoryID)
	return err
}

func (s *Store) UnlinkFactoryFromGroup(ctx context.Context, groupID, factoryID string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM group_factories WHERE group_id = ? AND factory_id = ?`,
		groupID, factoryID)
	return err
}

func (s *Store) factoriesForGroup(ctx context.Context, groupID string) ([]Factory, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT f.id, f.name, f.description, f.endpoint, f.kind
		   FROM factories f
		   JOIN group_factories gf ON gf.factory_id = f.id
		  WHERE gf.group_id = ? ORDER BY f.name`, groupID)
	if err != nil {
		return nil, fmt.Errorf("groups: factories for group: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Factory
	for rows.Next() {
		var f Factory
		var kind string
		if err := rows.Scan(&f.ID, &f.Name, &f.Description, &f.Endpoint, &kind); err != nil {
			return nil, err
		}
		f.Kind = FactoryKind(kind)
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		entries, err := s.entriesForFactory(ctx, out[i].ID)
		if err != nil {
			return nil, err
		}
		out[i].Entries = entries
	}
	return out, nil
}

func (s *Store) entriesForFactory(ctx context.Context, factoryID string) ([]FactoryEntry, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, factory_id, name, site, cpus, memory_mb, disk_mb, arch, opsys, extra_classad, enabled
		   FROM factory_entries WHERE factory_id = ? ORDER BY name`, factoryID)
	if err != nil {
		return nil, fmt.Errorf("groups: entries for factory: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []FactoryEntry
	for rows.Next() {
		var e FactoryEntry
		var enabled int
		if err := rows.Scan(&e.ID, &e.FactoryID, &e.Name, &e.Site, &e.CPUs, &e.MemoryMB, &e.DiskMB, &e.Arch, &e.OpSys, &e.ExtraClassAd, &enabled); err != nil {
			return nil, err
		}
		e.Enabled = enabled != 0
		out = append(out, e)
	}
	return out, rows.Err()
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
