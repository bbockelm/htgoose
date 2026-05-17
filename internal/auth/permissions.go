package auth

import (
	"context"
	"fmt"
	"sort"
)

// EffectiveRoles returns the union of:
//
//   1. user_roles for userID (direct role grants), and
//   2. user_group_roles for every group userID is a member of
//      (roles inherited via group membership).
//
// Sorted and deduplicated. The combination is what permission
// checks should consult — never user_roles alone — otherwise an
// admin who attaches a role to a team is surprised to find
// individual members don't inherit it.
//
// Returns an empty slice for an unknown user (not an error): the
// permission layer treats "no roles" as the safe default.
func (s *Store) EffectiveRoles(ctx context.Context, userID string) ([]string, error) {
	if userID == "" {
		return nil, nil
	}
	// One query rather than two so we don't pay an extra round-trip
	// per permission check. UNION naturally dedupes.
	rows, err := s.db.QueryContext(ctx, `
		SELECT role FROM user_roles WHERE user_id = ?
		UNION
		SELECT gr.role
		  FROM user_group_roles gr
		  JOIN user_group_members m ON m.user_group_id = gr.user_group_id
		 WHERE m.user_id = ?
	`, userID, userID)
	if err != nil {
		return nil, fmt.Errorf("auth: effective_roles: %w", err)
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
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}

// HasEffectiveRole is the single-role shortcut over EffectiveRoles.
// Optimised to a COUNT(*)-style query so we don't materialise the
// full role list when the caller just wants a yes/no.
func (s *Store) HasEffectiveRole(ctx context.Context, userID, role string) (bool, error) {
	if userID == "" || role == "" {
		return false, nil
	}
	var n int
	err := s.db.QueryRowContext(ctx, `
		SELECT 1 WHERE EXISTS (
		    SELECT 1 FROM user_roles WHERE user_id = ? AND role = ?
		  UNION
		    SELECT 1 FROM user_group_roles gr
		      JOIN user_group_members m ON m.user_group_id = gr.user_group_id
		     WHERE m.user_id = ? AND gr.role = ?
		)
	`, userID, role, userID, role).Scan(&n)
	if err != nil {
		// sql.ErrNoRows is the "not found" case for this shape;
		// treat it as a clean false.
		if err.Error() == "sql: no rows in result set" {
			return false, nil
		}
		return false, fmt.Errorf("auth: has_effective_role: %w", err)
	}
	return n == 1, nil
}

// IsAdmin is the very common case of HasEffectiveRole(userID, RoleAdmin).
func (s *Store) IsAdmin(ctx context.Context, userID string) (bool, error) {
	return s.HasEffectiveRole(ctx, userID, RoleAdmin)
}

// ---- visibility ------------------------------------------------------
//
// Spec from the user:
//   - Admins see all groups and users.
//   - Non-admins see only members of groups they are in, and the
//     groups they are in.
//
// The functions below are the primitives the REST layer will sit
// on top of when we wire permissions next.

// CanSeeUser reports whether viewerID may see targetID's profile.
// Admins see everyone; otherwise viewer must share at least one
// user_group with target. A user can always see themselves.
func (s *Store) CanSeeUser(ctx context.Context, viewerID, targetID string) (bool, error) {
	if viewerID == "" {
		return false, nil
	}
	if viewerID == targetID {
		return true, nil
	}
	adm, err := s.IsAdmin(ctx, viewerID)
	if err != nil {
		return false, err
	}
	if adm {
		return true, nil
	}
	// Shared-membership check: any user_group whose members include
	// both viewer and target. EXISTS short-circuits, sub-query is
	// cheap with the (user_id) index on user_group_members.
	var n int
	err = s.db.QueryRowContext(ctx, `
		SELECT 1 WHERE EXISTS (
		  SELECT 1
		    FROM user_group_members vm
		    JOIN user_group_members tm
		      ON tm.user_group_id = vm.user_group_id
		   WHERE vm.user_id = ? AND tm.user_id = ?
		)
	`, viewerID, targetID).Scan(&n)
	if err != nil {
		if err.Error() == "sql: no rows in result set" {
			return false, nil
		}
		return false, fmt.Errorf("auth: can_see_user: %w", err)
	}
	return n == 1, nil
}

// CanSeeGroup reports whether viewerID may see groupID. Admins
// see all groups; other users see only groups they're a member
// of (which, by construction, includes groups they own).
func (s *Store) CanSeeGroup(ctx context.Context, viewerID, groupID string) (bool, error) {
	if viewerID == "" {
		return false, nil
	}
	adm, err := s.IsAdmin(ctx, viewerID)
	if err != nil {
		return false, err
	}
	if adm {
		return true, nil
	}
	return s.IsUserGroupMember(ctx, groupID, viewerID)
}

// UserIsGroupAdmin reports whether viewerID can administer
// groupID — manage members, invites, attached roles. True when
// any of:
//
//   - viewer has the global RoleAdmin (admins administer any group);
//   - viewer is the group's owner;
//   - viewer is a member with role == admin.
//
// Used both by REST handlers (later) and by the invite-mint /
// member-add flows in this store.
func (s *Store) UserIsGroupAdmin(ctx context.Context, viewerID, groupID string) (bool, error) {
	if viewerID == "" {
		return false, nil
	}
	adm, err := s.IsAdmin(ctx, viewerID)
	if err != nil {
		return false, err
	}
	if adm {
		return true, nil
	}
	g, err := s.GetUserGroup(ctx, groupID)
	if err != nil {
		return false, err
	}
	if g.OwnerID == viewerID {
		return true, nil
	}
	var role string
	err = s.db.QueryRowContext(ctx,
		`SELECT role FROM user_group_members
		   WHERE user_group_id = ? AND user_id = ?`,
		groupID, viewerID).Scan(&role)
	if err != nil {
		if err.Error() == "sql: no rows in result set" {
			return false, nil
		}
		return false, fmt.Errorf("auth: user_is_group_admin: %w", err)
	}
	return role == GroupRoleAdmin, nil
}

// VisibleUsers returns the users the viewer may see. For admins
// that's everyone; for non-admins it's themselves plus the union
// of all members across the viewer's groups. Sorted by username.
//
// This is the natural shape for the "users" list endpoint we'll
// build later. Doing the filter in SQL keeps non-admin pages
// from materialising the full users table just to filter most of
// it out client-side.
func (s *Store) VisibleUsers(ctx context.Context, viewerID string) ([]*User, error) {
	if viewerID == "" {
		return nil, nil
	}
	// RoleUserAdmin sees every live user too — they need the full
	// list to do their job (rename, manage memberships, soft-delete).
	ok, err := s.CanManageUsers(ctx, viewerID)
	if err != nil {
		return nil, err
	}
	if ok {
		return s.ListUsers(ctx)
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT u.id, u.username, u.display_name, u.email, u.status,
		                u.last_login, u.created_at, u.updated_at
		  FROM users u
		  JOIN user_group_members m ON m.user_id = u.id
		 WHERE u.deleted_at IS NULL
		   AND ( m.user_group_id IN (
		           SELECT user_group_id FROM user_group_members WHERE user_id = ?
		         )
		         OR u.id = ?
		       )
		 ORDER BY u.username COLLATE NOCASE, u.id
	`, viewerID, viewerID)
	if err != nil {
		return nil, fmt.Errorf("auth: visible_users: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*User
	for rows.Next() {
		u := &User{}
		if err := scanUserCore(rows, u); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CanManageUsers reports whether the caller may rename users,
// soft-delete users, view the admin user list, etc. True for
// RoleAdmin and RoleUserAdmin.
func (s *Store) CanManageUsers(ctx context.Context, callerID string) (bool, error) {
	if callerID == "" {
		return false, nil
	}
	roles, err := s.EffectiveRoles(ctx, callerID)
	if err != nil {
		return false, err
	}
	for _, r := range roles {
		if r == RoleAdmin || r == RoleUserAdmin {
			return true, nil
		}
	}
	return false, nil
}

// CanGrantRole reports whether the caller may grant `targetRole`
// to someone. Rules:
//
//   - RoleAdmin can grant any role, including itself.
//   - RoleUserAdmin can grant any role *except* RoleAdmin —
//     deputised admins must not be able to promote themselves
//     or arbitrary users to full site admin.
//   - Anyone else can grant nothing.
//
// Callers should consult this before invoking AddRole or
// AddUserGroupRole on a target user / group respectively.
func (s *Store) CanGrantRole(ctx context.Context, callerID, targetRole string) (bool, error) {
	if callerID == "" || targetRole == "" {
		return false, nil
	}
	roles, err := s.EffectiveRoles(ctx, callerID)
	if err != nil {
		return false, err
	}
	isAdmin := false
	isUserAdmin := false
	for _, r := range roles {
		switch r {
		case RoleAdmin:
			isAdmin = true
		case RoleUserAdmin:
			isUserAdmin = true
		}
	}
	if isAdmin {
		return true, nil
	}
	if isUserAdmin {
		// Bar the elevation path: user_admins cannot mint admins.
		return targetRole != RoleAdmin, nil
	}
	return false, nil
}

// CanManageGroup reports whether the caller may touch the
// membership / attached-roles / metadata of groupID. Rules:
//
//   - RoleAdmin: yes, always.
//   - The group's owner: yes, on their own group.
//   - A user_group_members row with role=admin on the target
//     group: yes (group-scoped admin).
//   - RoleUserAdmin: yes, *unless* the target group is
//     "protected" — i.e. carries RoleAdmin via user_group_roles.
//     This stops a user_admin from kicking a protected group's
//     members and severing admin access by side channel.
//   - Anyone else: no.
//
// Used by REST handlers managing /admin/groups/{id}/* endpoints
// and by AddUserGroupMember / RemoveUserGroupMember when we wire
// the route guards (later).
func (s *Store) CanManageGroup(ctx context.Context, callerID, groupID string) (bool, error) {
	if callerID == "" {
		return false, nil
	}
	// Site admin shortcut.
	if adm, err := s.IsAdmin(ctx, callerID); err != nil {
		return false, err
	} else if adm {
		return true, nil
	}
	// Owner / group-admin row check.
	g, err := s.GetUserGroup(ctx, groupID)
	if err != nil {
		return false, err
	}
	if g.OwnerID == callerID {
		return true, nil
	}
	var memberRole string
	if err := s.db.QueryRowContext(ctx,
		`SELECT role FROM user_group_members
		   WHERE user_group_id = ? AND user_id = ?`,
		groupID, callerID).Scan(&memberRole); err == nil &&
		memberRole == GroupRoleAdmin {
		return true, nil
	}
	// RoleUserAdmin with the protected-group caveat.
	hasUserAdmin, err := s.HasEffectiveRole(ctx, callerID, RoleUserAdmin)
	if err != nil {
		return false, err
	}
	if !hasUserAdmin {
		return false, nil
	}
	protected, err := s.UserGroupIsProtected(ctx, groupID)
	if err != nil {
		return false, err
	}
	return !protected, nil
}

// UserGroupIsProtected reports whether the group carries the
// RoleAdmin role as a group-attached role — meaning every
// member of the group inherits admin via EffectiveRoles. We
// surface protected status as its own predicate so REST handlers
// and the UI can flag these groups distinctly ("this group
// carries the admin role; only a full admin can touch it").
func (s *Store) UserGroupIsProtected(ctx context.Context, groupID string) (bool, error) {
	var ok int
	err := s.db.QueryRowContext(ctx,
		`SELECT 1 FROM user_group_roles
		   WHERE user_group_id = ? AND role = ? LIMIT 1`,
		groupID, RoleAdmin).Scan(&ok)
	if err == nil {
		return true, nil
	}
	if err.Error() == "sql: no rows in result set" {
		return false, nil
	}
	return false, fmt.Errorf("auth: user_group_is_protected: %w", err)
}

// VisibleUserGroups returns the groups the viewer may see.
// RoleAdmin and RoleUserAdmin both see every live group;
// regular users see only the groups they're a member of.
func (s *Store) VisibleUserGroups(ctx context.Context, viewerID string) ([]*UserGroup, error) {
	if viewerID == "" {
		return nil, nil
	}
	ok, err := s.CanManageUsers(ctx, viewerID)
	if err != nil {
		return nil, err
	}
	if ok {
		return s.ListAllUserGroups(ctx)
	}
	return s.ListUserGroupsForUser(ctx, viewerID)
}

// scanUserCore is shared between the User-row scanners; consumes
// the column order both this file and store.go produce.
func scanUserCore(r rowScanner, u *User) error {
	var (
		lastLogin       interface{}
		created, updated string
	)
	if err := r.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.Status,
		&lastLogin, &created, &updated); err != nil {
		return err
	}
	if s, ok := lastLogin.(string); ok && s != "" {
		t := parseTime(s)
		u.LastLogin = &t
	}
	u.CreatedAt = parseTime(created)
	u.UpdatedAt = parseTime(updated)
	return nil
}
