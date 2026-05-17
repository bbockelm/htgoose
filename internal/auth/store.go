package auth

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"time"
)

// Store wraps the user/identity/session DB access. All methods take a
// context so the daemon can bound them on shutdown.
type Store struct {
	db *sql.DB
}

func NewStore(db *sql.DB) *Store { return &Store{db: db} }

// ErrNotFound is returned by lookups that don't match a row.
var ErrNotFound = errors.New("auth: not found")

func nowUTC() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
}

func parseTime(s string) time.Time {
	for _, layout := range []string{"2006-01-02T15:04:05.000Z", time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func parseTimePtr(ns sql.NullString) *time.Time {
	if !ns.Valid || ns.String == "" {
		return nil
	}
	t := parseTime(ns.String)
	if t.IsZero() {
		return nil
	}
	return &t
}

// CreateUser inserts a new user, populating the ID with a v4-ish UUID
// if blank. Returns the populated User.
//
// Callers should set Username before calling; an empty Username is
// permitted (the legacy / dev-bootstrap path) but operators won't
// be able to reference the user by username until it's backfilled.
// Use DeriveUsername to compute one from OIDC claims.
func (s *Store) CreateUser(ctx context.Context, u *User) error {
	if u.ID == "" {
		u.ID = NewUUID()
	}
	if u.Status == "" {
		u.Status = "active"
	}
	now := nowUTC()
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO users (id, username, display_name, email, status, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.Username, u.DisplayName, u.Email, u.Status, now, now,
	)
	if err != nil {
		return fmt.Errorf("auth: insert user: %w", err)
	}
	u.CreatedAt = parseTime(now)
	u.UpdatedAt = u.CreatedAt
	return nil
}

func (s *Store) GetUser(ctx context.Context, id string) (*User, error) {
	return s.scanUserOne(ctx, "id = ? AND deleted_at IS NULL", id)
}

// GetUserIncludingDeleted is the back-door variant for admin
// tooling that wants to render a tombstoned user (audit log
// rendering, "user not found" diagnostics). Default code paths
// must stick to GetUser.
func (s *Store) GetUserIncludingDeleted(ctx context.Context, id string) (*User, error) {
	return s.scanUserOne(ctx, "id = ?", id)
}

// SoftDeleteUser stamps deleted_at on the user. Subsequent
// GetUser / ListUsers / VisibleUsers calls filter it out;
// foreign-key references (group memberships, owned groups,
// activity rows) survive so audit trails stay readable.
//
// Refuses to soft-delete a user who owns at least one live group.
// Callers should reassign ownership first — quieter than letting
// a group end up orphaned.
func (s *Store) SoftDeleteUser(ctx context.Context, id string) error {
	var owns int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM user_groups
		   WHERE owner_id = ? AND deleted_at IS NULL`,
		id).Scan(&owns); err != nil {
		return fmt.Errorf("auth: check ownership: %w", err)
	}
	if owns > 0 {
		return fmt.Errorf("auth: SoftDeleteUser: user owns %d live group(s); transfer ownership first", owns)
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET deleted_at = ?, updated_at = ?
		   WHERE id = ? AND deleted_at IS NULL`,
		nowUTC(), nowUTC(), id)
	if err != nil {
		return fmt.Errorf("auth: soft-delete user: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrNotFound
	}
	return nil
}

// RestoreUser clears deleted_at. Used by admin tooling to undo
// an accidental soft-delete.
func (s *Store) RestoreUser(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET deleted_at = NULL, updated_at = ?
		   WHERE id = ? AND deleted_at IS NOT NULL`,
		nowUTC(), id)
	if err != nil {
		return fmt.Errorf("auth: restore user: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrNotFound
	}
	return nil
}

// GetUserByUsername resolves the username slug to a user. Used by
// REST handlers that take a /users/{username} path (operator-
// friendlier than UUIDs). Filters out soft-deleted users so a
// tombstoned username doesn't shadow a fresh user re-claiming it
// later via an admin rename.
func (s *Store) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	if username == "" {
		return nil, ErrNotFound
	}
	return s.scanUserOne(ctx, "username = ? AND deleted_at IS NULL", username)
}

// SetUsername backfills a username on a user that didn't have one.
// Refuses to overwrite an existing username — once set, the
// regular (self-set / OIDC-backfill) path treats it as immutable.
// Admins use AdminSetUsername to rename a user.
//
// Returns ErrNotFound on missing user, and a wrapped uniqueness
// error when another user already owns the requested name.
func (s *Store) SetUsername(ctx context.Context, userID, username string) error {
	if username == "" {
		return fmt.Errorf("auth: SetUsername: username is empty")
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET username = ?, updated_at = ?
		   WHERE id = ? AND (username = '' OR username IS NULL)`,
		username, nowUTC(), userID)
	if err != nil {
		return fmt.Errorf("auth: set username: %w", err)
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		// Either the user doesn't exist, or it already has a
		// username. Distinguish so the caller can react.
		u, gerr := s.GetUser(ctx, userID)
		if gerr != nil {
			return gerr
		}
		if u.Username != "" {
			return fmt.Errorf("auth: SetUsername: user already has username %q", u.Username)
		}
	}
	return nil
}

// AdminSetUsername is the rename path — distinct from SetUsername
// so the API layer can require the caller to be an admin (or
// user_admin) before invoking it. The user's UUID stays immutable;
// only the human-readable handle moves.
//
// Refuses an empty new username and refuses a collision (another
// user already has that username). Bumps updated_at.
func (s *Store) AdminSetUsername(ctx context.Context, userID, newUsername string) error {
	if newUsername == "" {
		return fmt.Errorf("auth: AdminSetUsername: new username is empty")
	}
	// Quick pre-check so the DB error is the rare race rather than
	// the common collision case; gives a friendlier message.
	if other, err := s.GetUserByUsername(ctx, newUsername); err == nil && other.ID != userID {
		return fmt.Errorf("auth: AdminSetUsername: %q already taken by user %s",
			newUsername, other.ID)
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET username = ?, updated_at = ?
		   WHERE id = ? AND deleted_at IS NULL`,
		newUsername, nowUTC(), userID)
	if err != nil {
		return fmt.Errorf("auth: admin set username: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrNotFound
	}
	return nil
}

// scanUserOne is the shared SELECT body used by GetUser and
// GetUserByUsername.
func (s *Store) scanUserOne(ctx context.Context, where string, args ...any) (*User, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, username, display_name, email, status, last_login, created_at, updated_at
		   FROM users WHERE `+where, args...)
	u := &User{}
	var lastLogin sql.NullString
	var created, updated string
	if err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.Status,
		&lastLogin, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("auth: scan user: %w", err)
	}
	u.LastLogin = parseTimePtr(lastLogin)
	u.CreatedAt = parseTime(created)
	u.UpdatedAt = parseTime(updated)
	return u, nil
}

// ListUsers returns every live user, ordered by username (then id
// for users without a username yet). Used by admin views and by
// the visibility helpers in permissions.go. Soft-deleted users
// are filtered out — use ListUsersIncludingDeleted for the
// tombstone view.
func (s *Store) ListUsers(ctx context.Context) ([]*User, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, username, display_name, email, status, last_login, created_at, updated_at
		   FROM users WHERE deleted_at IS NULL
		   ORDER BY username COLLATE NOCASE, id`)
	if err != nil {
		return nil, fmt.Errorf("auth: list users: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*User
	for rows.Next() {
		u := &User{}
		var lastLogin sql.NullString
		var created, updated string
		if err := rows.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.Status,
			&lastLogin, &created, &updated); err != nil {
			return nil, err
		}
		u.LastLogin = parseTimePtr(lastLogin)
		u.CreatedAt = parseTime(created)
		u.UpdatedAt = parseTime(updated)
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) TouchLogin(ctx context.Context, userID string) error {
	now := nowUTC()
	_, err := s.db.ExecContext(ctx,
		`UPDATE users SET last_login = ?, updated_at = ? WHERE id = ?`,
		now, now, userID)
	if err != nil {
		return fmt.Errorf("auth: touch login: %w", err)
	}
	return nil
}

func (s *Store) CreateIdentity(ctx context.Context, i *Identity) error {
	if i.ID == "" {
		i.ID = NewUUID()
	}
	now := nowUTC()
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO user_identities
			(id, user_id, issuer, subject, email, display_name, idp_name, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		i.ID, i.UserID, i.Issuer, i.Subject, i.Email, i.DisplayName, i.IDPName, now, now,
	)
	if err != nil {
		return fmt.Errorf("auth: insert identity: %w", err)
	}
	return nil
}

// ListIdentitiesForUser returns every OIDC identity linked to
// userID. Used by the profile page to render "Logged in via …".
// We deliberately don't surface the access/refresh tokens — only
// the subject and IdP-name fields.
func (s *Store) ListIdentitiesForUser(ctx context.Context, userID string) ([]*Identity, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, user_id, issuer, subject, email, display_name, idp_name,
		        created_at, updated_at
		   FROM user_identities WHERE user_id = ?
		   ORDER BY issuer, subject`, userID)
	if err != nil {
		return nil, fmt.Errorf("auth: list identities: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*Identity
	for rows.Next() {
		i := &Identity{}
		var created, updated string
		if err := rows.Scan(&i.ID, &i.UserID, &i.Issuer, &i.Subject,
			&i.Email, &i.DisplayName, &i.IDPName, &created, &updated); err != nil {
			return nil, err
		}
		i.CreatedAt = parseTime(created)
		i.UpdatedAt = parseTime(updated)
		out = append(out, i)
	}
	return out, rows.Err()
}

func (s *Store) FindIdentity(ctx context.Context, issuer, subject string) (*Identity, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, user_id, issuer, subject, email, display_name, idp_name, created_at, updated_at
		   FROM user_identities WHERE issuer = ? AND subject = ?`, issuer, subject)
	i := &Identity{}
	var created, updated string
	if err := row.Scan(&i.ID, &i.UserID, &i.Issuer, &i.Subject, &i.Email, &i.DisplayName, &i.IDPName, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("auth: find identity: %w", err)
	}
	i.CreatedAt = parseTime(created)
	i.UpdatedAt = parseTime(updated)
	return i, nil
}

func (s *Store) AddRole(ctx context.Context, userID, role string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO user_roles (user_id, role) VALUES (?, ?)`, userID, role)
	if err != nil {
		return fmt.Errorf("auth: add role: %w", err)
	}
	return nil
}

// RemoveRole drops a direct role grant. Idempotent — removing a
// role the user never had is a no-op rather than an error.
// Group-attached roles are NOT touched by this method; use
// RemoveUserGroupRole to detach those.
func (s *Store) RemoveRole(ctx context.Context, userID, role string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM user_roles WHERE user_id = ? AND role = ?`, userID, role)
	if err != nil {
		return fmt.Errorf("auth: remove role: %w", err)
	}
	return nil
}

func (s *Store) HasRole(ctx context.Context, userID, role string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM user_roles WHERE user_id = ? AND role = ?`,
		userID, role).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("auth: has role: %w", err)
	}
	return n > 0, nil
}

// KnownRoles returns the union of the built-in role names
// (admin, user_admin, user) and every role string that has ever
// been granted — either directly via user_roles or attached to a
// group via user_group_roles. Sorted, deduplicated. Powers the
// admin UI's role picker so operators don't have to free-type
// well-known role names.
func (s *Store) KnownRoles(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT role FROM user_roles
		UNION
		SELECT role FROM user_group_roles
	`)
	if err != nil {
		return nil, fmt.Errorf("auth: known roles: %w", err)
	}
	defer func() { _ = rows.Close() }()
	seen := map[string]bool{
		RoleAdmin: true, RoleUserAdmin: true, RoleUser: true,
	}
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			return nil, err
		}
		if r != "" {
			seen[r] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(seen))
	for r := range seen {
		out = append(out, r)
	}
	sort.Strings(out)
	return out, nil
}

func (s *Store) Roles(ctx context.Context, userID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT role FROM user_roles WHERE user_id = ? ORDER BY role`, userID)
	if err != nil {
		return nil, fmt.Errorf("auth: roles: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// hashToken returns the lowercase hex SHA-256 of a session token. The
// raw token never touches the DB.
func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// CreateSession mints a fresh session for userID. Returns the raw
// token (to set in the cookie); the DB only stores its hash.
func (s *Store) CreateSession(ctx context.Context, userID string, ttl time.Duration) (string, error) {
	token := randURLToken()
	expires := time.Now().Add(ttl).UTC().Format("2006-01-02T15:04:05.000Z")
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)`,
		hashToken(token), userID, expires)
	if err != nil {
		return "", fmt.Errorf("auth: create session: %w", err)
	}
	return token, nil
}

func (s *Store) LookupSession(ctx context.Context, rawToken string) (*Session, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT token_hash, user_id, created_at, expires_at FROM sessions WHERE token_hash = ?`,
		hashToken(rawToken))
	se := &Session{}
	var created, expires string
	if err := row.Scan(&se.TokenHash, &se.UserID, &created, &expires); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("auth: lookup session: %w", err)
	}
	se.CreatedAt = parseTime(created)
	se.ExpiresAt = parseTime(expires)
	if time.Now().After(se.ExpiresAt) {
		return nil, ErrNotFound
	}
	return se, nil
}

func (s *Store) DeleteSession(ctx context.Context, rawToken string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM sessions WHERE token_hash = ?`, hashToken(rawToken))
	if err != nil {
		return fmt.Errorf("auth: delete session: %w", err)
	}
	return nil
}

// PurgeExpired deletes sessions whose expires_at is in the past.
func (s *Store) PurgeExpired(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM sessions WHERE expires_at < ?`, nowUTC())
	return err
}
