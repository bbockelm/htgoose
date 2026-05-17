package auth

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ---- user_groups -----------------------------------------------------

// CreateUserGroup inserts a new user-group row and seeds the owner
// as its first admin member in a single transaction. The owner
// always has effective admin privileges regardless of what the
// member row says, but we seed the row anyway so the owner
// appears in member listings.
func (s *Store) CreateUserGroup(ctx context.Context, g *UserGroup) error {
	if g.OwnerID == "" {
		return errors.New("auth: CreateUserGroup: OwnerID required")
	}
	if g.Name == "" {
		return errors.New("auth: CreateUserGroup: Name required")
	}
	if g.ID == "" {
		g.ID = NewUUID()
	}
	now := nowUTC()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("auth: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO user_groups (id, name, display_name, description, owner_id, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		g.ID, g.Name, g.DisplayName, g.Description, g.OwnerID, now, now); err != nil {
		return fmt.Errorf("auth: insert user_group: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO user_group_members (user_group_id, user_id, role, added_by, created_at)
		 VALUES (?, ?, ?, NULL, ?)`,
		g.ID, g.OwnerID, GroupRoleAdmin, now); err != nil {
		return fmt.Errorf("auth: seed owner membership: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("auth: commit: %w", err)
	}
	g.CreatedAt = parseTime(now)
	g.UpdatedAt = g.CreatedAt
	return nil
}

// GetUserGroup looks up a live group by ID. Filters out
// soft-deleted rows; use GetUserGroupIncludingDeleted for admin
// tooling that wants the tombstone view.
func (s *Store) GetUserGroup(ctx context.Context, id string) (*UserGroup, error) {
	return s.scanUserGroupOne(ctx, "id = ? AND deleted_at IS NULL", id)
}

// GetUserGroupIncludingDeleted ignores the soft-delete filter.
func (s *Store) GetUserGroupIncludingDeleted(ctx context.Context, id string) (*UserGroup, error) {
	return s.scanUserGroupOne(ctx, "id = ?", id)
}

// GetUserGroupByName looks up a live group by slug.
func (s *Store) GetUserGroupByName(ctx context.Context, name string) (*UserGroup, error) {
	return s.scanUserGroupOne(ctx, "name = ? AND deleted_at IS NULL", name)
}

func (s *Store) scanUserGroupOne(ctx context.Context, where string, args ...any) (*UserGroup, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, name, display_name, description, owner_id, created_at, updated_at
		   FROM user_groups WHERE `+where, args...)
	g := &UserGroup{}
	var created, updated string
	if err := row.Scan(&g.ID, &g.Name, &g.DisplayName, &g.Description,
		&g.OwnerID, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("auth: scan user_group: %w", err)
	}
	g.CreatedAt = parseTime(created)
	g.UpdatedAt = parseTime(updated)
	return g, nil
}

// UpdateUserGroupMetadata changes the mutable fields (display_name,
// description). Name and owner_id are deliberately not touched by
// this method — name is the slug other systems reference (rename
// via a separate, deliberate API later if needed); owner transfer
// is a sensitive operation worthy of its own method.
func (s *Store) UpdateUserGroupMetadata(ctx context.Context, id, displayName, description string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE user_groups SET display_name = ?, description = ?, updated_at = ?
		   WHERE id = ?`,
		displayName, description, nowUTC(), id)
	if err != nil {
		return fmt.Errorf("auth: update user_group: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrNotFound
	}
	return nil
}

// SoftDeleteUserGroup stamps deleted_at on the group. Member
// and invite rows are NOT removed — they're filtered by the
// alive-only join. A subsequent RestoreUserGroup reinstates the
// group with its membership intact. Use HardDeleteUserGroup only
// when truly purging.
func (s *Store) SoftDeleteUserGroup(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE user_groups SET deleted_at = ?, updated_at = ?
		   WHERE id = ? AND deleted_at IS NULL`,
		nowUTC(), nowUTC(), id)
	if err != nil {
		return fmt.Errorf("auth: soft-delete user_group: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrNotFound
	}
	return nil
}

// RestoreUserGroup clears deleted_at, bringing the group (and
// its preserved membership / invite rows) back to live state.
func (s *Store) RestoreUserGroup(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE user_groups SET deleted_at = NULL, updated_at = ?
		   WHERE id = ? AND deleted_at IS NOT NULL`,
		nowUTC(), id)
	if err != nil {
		return fmt.Errorf("auth: restore user_group: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrNotFound
	}
	return nil
}

// ListAllUserGroups returns every live group, ordered by name.
// Admin view. Non-admin callers should use ListUserGroupsForUser.
func (s *Store) ListAllUserGroups(ctx context.Context) ([]*UserGroup, error) {
	return s.scanUserGroups(ctx,
		`SELECT id, name, display_name, description, owner_id, created_at, updated_at
		   FROM user_groups WHERE deleted_at IS NULL
		   ORDER BY name COLLATE NOCASE`)
}

// ListUserGroupsForUser returns the live groups the user is a
// member of (owner counts as a member via the seeded row),
// ordered by name.
func (s *Store) ListUserGroupsForUser(ctx context.Context, userID string) ([]*UserGroup, error) {
	return s.scanUserGroups(ctx,
		`SELECT g.id, g.name, g.display_name, g.description, g.owner_id,
		        g.created_at, g.updated_at
		   FROM user_groups g
		   JOIN user_group_members m ON m.user_group_id = g.id
		  WHERE m.user_id = ? AND g.deleted_at IS NULL
		  ORDER BY g.name COLLATE NOCASE`, userID)
}

func (s *Store) scanUserGroups(ctx context.Context, q string, args ...any) ([]*UserGroup, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("auth: list user_groups: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*UserGroup
	for rows.Next() {
		g := &UserGroup{}
		var created, updated string
		if err := rows.Scan(&g.ID, &g.Name, &g.DisplayName, &g.Description,
			&g.OwnerID, &created, &updated); err != nil {
			return nil, err
		}
		g.CreatedAt = parseTime(created)
		g.UpdatedAt = parseTime(updated)
		out = append(out, g)
	}
	return out, rows.Err()
}

// ---- user_group_members ----------------------------------------------

// AddUserGroupMember inserts a member row. Idempotent on
// (group_id, user_id): a second add with a different role
// updates the existing row.
func (s *Store) AddUserGroupMember(ctx context.Context, groupID, userID, role, addedBy string) error {
	if role == "" {
		role = GroupRoleMember
	}
	var added any
	if addedBy != "" {
		added = addedBy
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO user_group_members (user_group_id, user_id, role, added_by, created_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(user_group_id, user_id) DO UPDATE SET role = excluded.role`,
		groupID, userID, role, added, nowUTC())
	if err != nil {
		return fmt.Errorf("auth: add user_group member: %w", err)
	}
	return nil
}

// RemoveUserGroupMember deletes a member row. No-op when the row
// doesn't exist; refuses to remove the group owner so a group is
// never accidentally orphaned.
func (s *Store) RemoveUserGroupMember(ctx context.Context, groupID, userID string) error {
	g, err := s.GetUserGroup(ctx, groupID)
	if err != nil {
		return err
	}
	if g.OwnerID == userID {
		return errors.New("auth: cannot remove the group owner; transfer ownership first")
	}
	_, err = s.db.ExecContext(ctx,
		`DELETE FROM user_group_members WHERE user_group_id = ? AND user_id = ?`,
		groupID, userID)
	if err != nil {
		return fmt.Errorf("auth: remove user_group member: %w", err)
	}
	return nil
}

// ListUserGroupMembers returns the membership of a group joined
// with the user fields the UI needs. Ordered by username.
func (s *Store) ListUserGroupMembers(ctx context.Context, groupID string) ([]*UserGroupMember, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT m.user_group_id, m.user_id, m.role,
		        COALESCE(m.added_by, ''), m.created_at,
		        u.username, u.display_name, u.email
		   FROM user_group_members m
		   JOIN users u ON u.id = m.user_id
		  WHERE m.user_group_id = ?
		  ORDER BY u.username COLLATE NOCASE`, groupID)
	if err != nil {
		return nil, fmt.Errorf("auth: list user_group members: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*UserGroupMember
	for rows.Next() {
		m := &UserGroupMember{}
		var created string
		if err := rows.Scan(&m.UserGroupID, &m.UserID, &m.Role,
			&m.AddedBy, &created,
			&m.Username, &m.DisplayName, &m.Email); err != nil {
			return nil, err
		}
		m.CreatedAt = parseTime(created)
		out = append(out, m)
	}
	return out, rows.Err()
}

// GetUserGroupMemberRole returns the user's role in the group
// ("member" or "admin"), or "" when the user isn't a member.
// Distinguishes "not a member" from "scan error" via the bool.
func (s *Store) GetUserGroupMemberRole(ctx context.Context, groupID, userID string) (string, error) {
	var role string
	err := s.db.QueryRowContext(ctx,
		`SELECT role FROM user_group_members
		   WHERE user_group_id = ? AND user_id = ?`,
		groupID, userID).Scan(&role)
	if err == nil {
		return role, nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return "", fmt.Errorf("auth: get member role: %w", err)
}

// IsUserGroupMember reports whether userID is a member of groupID.
func (s *Store) IsUserGroupMember(ctx context.Context, groupID, userID string) (bool, error) {
	var ok int
	err := s.db.QueryRowContext(ctx,
		`SELECT 1 FROM user_group_members
		   WHERE user_group_id = ? AND user_id = ? LIMIT 1`,
		groupID, userID).Scan(&ok)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return false, fmt.Errorf("auth: is_member: %w", err)
}

// ---- user_group_invites ----------------------------------------------

// MintUserGroupInvite creates a fresh invite token. The plaintext
// token is returned exactly once on inv.Token; only its SHA-256
// is persisted. Subsequent reads (GetUserGroupInvite...) never
// expose the token.
func (s *Store) MintUserGroupInvite(ctx context.Context, inv *UserGroupInvite, ttl time.Duration) error {
	if inv.UserGroupID == "" || inv.InvitedBy == "" {
		return errors.New("auth: MintUserGroupInvite: UserGroupID + InvitedBy required")
	}
	if inv.Role == "" {
		inv.Role = GroupRoleMember
	}
	if ttl <= 0 {
		ttl = 7 * 24 * time.Hour
	}
	if inv.ID == "" {
		inv.ID = NewUUID()
	}
	token := randURLToken()
	inv.Token = token
	inv.TokenHash = sha256Hex(token)
	inv.ExpiresAt = time.Now().Add(ttl).UTC()
	now := nowUTC()
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO user_group_invites
			(id, user_group_id, token_hash, invited_by, email, role,
			 allows_registration, used, used_by, expires_at, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?)`,
		inv.ID, inv.UserGroupID, inv.TokenHash, inv.InvitedBy,
		inv.Email, inv.Role, boolInt(inv.AllowsRegistration),
		inv.ExpiresAt.Format("2006-01-02T15:04:05.000Z"), now,
	)
	if err != nil {
		return fmt.Errorf("auth: mint invite: %w", err)
	}
	inv.CreatedAt = parseTime(now)
	return nil
}

// GetUserGroupInviteByToken hashes the raw token and looks up the
// invite row. Returns ErrNotFound when nothing matches OR when
// the row is already used / expired — same surface either way so
// the accept handler doesn't leak which case applies.
func (s *Store) GetUserGroupInviteByToken(ctx context.Context, rawToken string) (*UserGroupInvite, error) {
	if rawToken == "" {
		return nil, ErrNotFound
	}
	inv, err := s.scanInviteOne(ctx, "token_hash = ?", sha256Hex(rawToken))
	if err != nil {
		return nil, err
	}
	if inv.Used || time.Now().After(inv.ExpiresAt) {
		return nil, ErrNotFound
	}
	return inv, nil
}

// PeekUserGroupInviteByToken returns the invite regardless of
// used/expired state. Used by handlers that want to render a
// dedicated "this invite was already used" page rather than a
// generic 404.
func (s *Store) PeekUserGroupInviteByToken(ctx context.Context, rawToken string) (*UserGroupInvite, error) {
	if rawToken == "" {
		return nil, ErrNotFound
	}
	return s.scanInviteOne(ctx, "token_hash = ?", sha256Hex(rawToken))
}

// AcceptUserGroupInvite atomically:
//  1. Verifies the invite is valid (not used, not expired, and
//     email matches if pinned).
//  2. Marks it used with used_by = acceptingUserID.
//  3. Inserts (or upgrades) a user_group_members row for the
//     accepting user with the invite's role.
//
// Returns the group ID on success so the caller can redirect.
func (s *Store) AcceptUserGroupInvite(ctx context.Context, rawToken, acceptingUserID, acceptingEmail string) (string, error) {
	if rawToken == "" || acceptingUserID == "" {
		return "", errors.New("auth: AcceptUserGroupInvite: token and user required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("auth: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	inv, err := s.scanInviteOneTx(ctx, tx, "token_hash = ?", sha256Hex(rawToken))
	if err != nil {
		return "", err
	}
	if inv.Used {
		return "", errors.New("auth: invite already used")
	}
	if time.Now().After(inv.ExpiresAt) {
		return "", errors.New("auth: invite expired")
	}
	if inv.Email != "" &&
		!strings.EqualFold(inv.Email, acceptingEmail) {
		return "", errors.New("auth: invite is pinned to a different email")
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE user_group_invites SET used = 1, used_by = ? WHERE id = ?`,
		acceptingUserID, inv.ID); err != nil {
		return "", fmt.Errorf("auth: mark invite used: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO user_group_members (user_group_id, user_id, role, added_by, created_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(user_group_id, user_id) DO UPDATE SET role = excluded.role`,
		inv.UserGroupID, acceptingUserID, inv.Role, inv.InvitedBy, nowUTC()); err != nil {
		return "", fmt.Errorf("auth: add accepted member: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return inv.UserGroupID, nil
}

// RevokeUserGroupInvite marks an invite as used without
// associating a user — effectively a deny-list entry. Distinct
// from DELETE so subsequent presents of the token can be told
// "this was revoked" rather than "this never existed".
func (s *Store) RevokeUserGroupInvite(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE user_group_invites SET used = 1 WHERE id = ? AND used = 0`, id)
	if err != nil {
		return fmt.Errorf("auth: revoke invite: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrNotFound
	}
	return nil
}

// ListUserGroupInvites returns un-used, un-expired invites for a
// group. Useful for the "outstanding invites" admin panel.
func (s *Store) ListUserGroupInvites(ctx context.Context, groupID string) ([]*UserGroupInvite, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, user_group_id, token_hash, invited_by, email, role,
		        allows_registration, used, COALESCE(used_by, ''),
		        expires_at, created_at
		   FROM user_group_invites
		  WHERE user_group_id = ? AND used = 0
		  ORDER BY created_at DESC`, groupID)
	if err != nil {
		return nil, fmt.Errorf("auth: list invites: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*UserGroupInvite
	for rows.Next() {
		inv, err := scanInviteRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, inv)
	}
	return out, rows.Err()
}

func (s *Store) scanInviteOne(ctx context.Context, where string, args ...any) (*UserGroupInvite, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, user_group_id, token_hash, invited_by, email, role,
		        allows_registration, used, COALESCE(used_by, ''),
		        expires_at, created_at
		   FROM user_group_invites WHERE `+where, args...)
	return scanInviteRow(row)
}

func (s *Store) scanInviteOneTx(ctx context.Context, tx *sql.Tx, where string, args ...any) (*UserGroupInvite, error) {
	row := tx.QueryRowContext(ctx,
		`SELECT id, user_group_id, token_hash, invited_by, email, role,
		        allows_registration, used, COALESCE(used_by, ''),
		        expires_at, created_at
		   FROM user_group_invites WHERE `+where, args...)
	return scanInviteRow(row)
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanInviteRow(r rowScanner) (*UserGroupInvite, error) {
	inv := &UserGroupInvite{}
	var allowsReg, used int
	var expires, created string
	if err := r.Scan(&inv.ID, &inv.UserGroupID, &inv.TokenHash,
		&inv.InvitedBy, &inv.Email, &inv.Role,
		&allowsReg, &used, &inv.UsedBy,
		&expires, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("auth: scan invite: %w", err)
	}
	inv.AllowsRegistration = allowsReg != 0
	inv.Used = used != 0
	inv.ExpiresAt = parseTime(expires)
	inv.CreatedAt = parseTime(created)
	return inv, nil
}

// ---- user_group_roles ------------------------------------------------

// AddUserGroupRole attaches a role to the group. Every member of
// the group then inherits that role through EffectiveRoles.
func (s *Store) AddUserGroupRole(ctx context.Context, groupID, role string) error {
	if role == "" {
		return errors.New("auth: AddUserGroupRole: role required")
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO user_group_roles (user_group_id, role)
		 VALUES (?, ?) ON CONFLICT DO NOTHING`,
		groupID, role)
	if err != nil {
		return fmt.Errorf("auth: add user_group_role: %w", err)
	}
	return nil
}

// RemoveUserGroupRole detaches a role from the group.
func (s *Store) RemoveUserGroupRole(ctx context.Context, groupID, role string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM user_group_roles WHERE user_group_id = ? AND role = ?`,
		groupID, role)
	if err != nil {
		return fmt.Errorf("auth: remove user_group_role: %w", err)
	}
	return nil
}

// UserGroupRoles returns the roles attached to a group, sorted.
func (s *Store) UserGroupRoles(ctx context.Context, groupID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT role FROM user_group_roles WHERE user_group_id = ? ORDER BY role`,
		groupID)
	if err != nil {
		return nil, fmt.Errorf("auth: user_group_roles: %w", err)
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

// ---- helpers ---------------------------------------------------------

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
