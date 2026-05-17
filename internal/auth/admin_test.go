package auth_test

// Tests for the admin-oriented bits of the user/group system:
//   - AdminSetUsername (rename, collision refusal, immutability of the UUID)
//   - Soft-delete plumbing on users and user_groups (visibility filter
//     through every public read path)
//   - Permission helpers added with the user_admin role: CanGrantRole,
//     CanManageGroup (including the "protected group" caveat),
//     UserGroupIsProtected, VisibleUsers for user_admin
//
// The store-level pieces of the auth package are exercised here.
// HTTP handler coverage for /me + /admin/* lives in
// internal/httpserver/api/me_admin_test.go.

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/bbockelm/htgoose/internal/auth"
)

// --- AdminSetUsername -------------------------------------------------

func TestAdminSetUsername_RenamesAndBumpsUpdatedAt(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	id := mkUser(t, s, "old-name", "x@y")
	before, _ := s.GetUser(ctx, id)

	if err := s.AdminSetUsername(ctx, id, "new-name"); err != nil {
		t.Fatalf("AdminSetUsername: %v", err)
	}
	got, err := s.GetUser(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Username != "new-name" {
		t.Errorf("username = %q; want new-name", got.Username)
	}
	if got.ID != before.ID {
		t.Errorf("UUID changed across rename: %q -> %q", before.ID, got.ID)
	}
	if !got.UpdatedAt.After(before.UpdatedAt) && !got.UpdatedAt.Equal(before.UpdatedAt) {
		t.Errorf("updated_at went backwards: %v -> %v", before.UpdatedAt, got.UpdatedAt)
	}
}

func TestAdminSetUsername_RefusesCollision(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	_ = mkUser(t, s, "taken", "a@b")
	other := mkUser(t, s, "free", "c@d")
	err := s.AdminSetUsername(ctx, other, "taken")
	if err == nil {
		t.Fatalf("expected collision error; got nil")
	}
	if !strings.Contains(err.Error(), "taken") {
		t.Errorf("error should call out the taken name; got %v", err)
	}
}

func TestAdminSetUsername_RefusesEmpty(t *testing.T) {
	s := newStore(t)
	id := mkUser(t, s, "ok", "o@k")
	if err := s.AdminSetUsername(context.Background(), id, ""); err == nil {
		t.Errorf("empty username should be refused")
	}
}

func TestAdminSetUsername_NotFoundOnDeletedUser(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	id := mkUser(t, s, "ghost", "g@x")
	if err := s.SoftDeleteUser(ctx, id); err != nil {
		t.Fatalf("SoftDeleteUser: %v", err)
	}
	// Soft-deleted users are tombstoned for rename — the row exists
	// but the rename path skips it via WHERE deleted_at IS NULL.
	if err := s.AdminSetUsername(ctx, id, "spook"); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("want ErrNotFound for deleted user; got %v", err)
	}
}

// --- Soft-delete: users -----------------------------------------------

func TestSoftDeleteUser_HidesFromVisibilityQueries(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	live := mkUser(t, s, "alive", "a@x")
	gone := mkUser(t, s, "dead", "d@x")
	if err := s.SoftDeleteUser(ctx, gone); err != nil {
		t.Fatalf("SoftDeleteUser: %v", err)
	}

	if _, err := s.GetUser(ctx, gone); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("GetUser should hide deleted users; got %v", err)
	}
	if _, err := s.GetUserByUsername(ctx, "dead"); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("GetUserByUsername should hide deleted users; got %v", err)
	}
	users, _ := s.ListUsers(ctx)
	for _, u := range users {
		if u.ID == gone {
			t.Errorf("ListUsers should not include deleted user %s", gone)
		}
	}
	// And the back-door variant still finds them so audit tooling works.
	if _, err := s.GetUserIncludingDeleted(ctx, gone); err != nil {
		t.Errorf("GetUserIncludingDeleted should still find tombstones; got %v", err)
	}
	_ = live
}

func TestSoftDeleteUser_RefusesIfOwnsLiveGroup(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	owner := mkUser(t, s, "boss", "b@x")
	g := &auth.UserGroup{Name: "team", OwnerID: owner}
	if err := s.CreateUserGroup(ctx, g); err != nil {
		t.Fatal(err)
	}
	if err := s.SoftDeleteUser(ctx, owner); err == nil {
		t.Errorf("deleting an owner of a live group should fail")
	}
	// After the group is soft-deleted, the owner can go too.
	if err := s.SoftDeleteUserGroup(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.SoftDeleteUser(ctx, owner); err != nil {
		t.Errorf("after group soft-delete, owner-delete should succeed; got %v", err)
	}
}

func TestRestoreUser_RoundTrip(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	id := mkUser(t, s, "back", "b@x")
	if err := s.SoftDeleteUser(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := s.RestoreUser(ctx, id); err != nil {
		t.Fatalf("RestoreUser: %v", err)
	}
	if _, err := s.GetUser(ctx, id); err != nil {
		t.Errorf("restored user should be visible again; got %v", err)
	}
	// Restoring a never-deleted user is a no-op error.
	if err := s.RestoreUser(ctx, id); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("double-restore should return ErrNotFound; got %v", err)
	}
}

// --- Soft-delete: user_groups -----------------------------------------

func TestSoftDeleteUserGroup_HidesFromVisibilityQueries(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	owner := mkUser(t, s, "ownr", "o@x")
	live := &auth.UserGroup{Name: "live", OwnerID: owner}
	gone := &auth.UserGroup{Name: "gone", OwnerID: owner}
	_ = s.CreateUserGroup(ctx, live)
	_ = s.CreateUserGroup(ctx, gone)
	if err := s.SoftDeleteUserGroup(ctx, gone.ID); err != nil {
		t.Fatal(err)
	}

	if _, err := s.GetUserGroup(ctx, gone.ID); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("GetUserGroup should hide deleted groups; got %v", err)
	}
	if _, err := s.GetUserGroupByName(ctx, "gone"); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("GetUserGroupByName should hide deleted groups; got %v", err)
	}
	all, _ := s.ListAllUserGroups(ctx)
	for _, g := range all {
		if g.ID == gone.ID {
			t.Errorf("ListAllUserGroups should not include deleted %s", gone.ID)
		}
	}
	mine, _ := s.ListUserGroupsForUser(ctx, owner)
	for _, g := range mine {
		if g.ID == gone.ID {
			t.Errorf("ListUserGroupsForUser should not include deleted %s", gone.ID)
		}
	}
}

func TestRestoreUserGroup_RoundTrip(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	owner := mkUser(t, s, "rev", "r@x")
	g := &auth.UserGroup{Name: "round", OwnerID: owner}
	_ = s.CreateUserGroup(ctx, g)
	_ = s.SoftDeleteUserGroup(ctx, g.ID)
	if err := s.RestoreUserGroup(ctx, g.ID); err != nil {
		t.Fatalf("RestoreUserGroup: %v", err)
	}
	if _, err := s.GetUserGroup(ctx, g.ID); err != nil {
		t.Errorf("restored group should be visible; got %v", err)
	}
}

// --- CanGrantRole -----------------------------------------------------

func TestCanGrantRole_AdminGrantsAnything(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	a := mkUser(t, s, "rooty", "r@x")
	_ = s.AddRole(ctx, a, auth.RoleAdmin)

	for _, role := range []string{auth.RoleAdmin, auth.RoleUserAdmin, auth.RoleUser, "submitter"} {
		yes, err := s.CanGrantRole(ctx, a, role)
		if err != nil {
			t.Fatalf("CanGrantRole(%q): %v", role, err)
		}
		if !yes {
			t.Errorf("admin should be able to grant %q", role)
		}
	}
}

func TestCanGrantRole_UserAdminBarredFromAdmin(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	ua := mkUser(t, s, "deputy", "d@x")
	_ = s.AddRole(ctx, ua, auth.RoleUserAdmin)

	// user_admin can grant anything that isn't admin.
	for _, role := range []string{auth.RoleUserAdmin, auth.RoleUser, "submitter"} {
		yes, _ := s.CanGrantRole(ctx, ua, role)
		if !yes {
			t.Errorf("user_admin should be able to grant %q", role)
		}
	}
	// But not admin — that is the elevation path we close off.
	yes, _ := s.CanGrantRole(ctx, ua, auth.RoleAdmin)
	if yes {
		t.Errorf("user_admin must NOT be able to grant admin")
	}
}

func TestCanGrantRole_RegularUserGrantsNothing(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	u := mkUser(t, s, "rando", "r@x")
	for _, role := range []string{auth.RoleAdmin, auth.RoleUserAdmin, auth.RoleUser} {
		yes, _ := s.CanGrantRole(ctx, u, role)
		if yes {
			t.Errorf("regular user should NOT be able to grant %q", role)
		}
	}
}

// --- CanManageGroup + UserGroupIsProtected ----------------------------

func TestCanManageGroup_AdminAndOwnerAndGroupAdmin(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	admin := mkUser(t, s, "adm", "a@x")
	_ = s.AddRole(ctx, admin, auth.RoleAdmin)
	owner := mkUser(t, s, "ownr2", "o@x")
	gAdm := mkUser(t, s, "gadm", "g@x")
	plain := mkUser(t, s, "plain2", "p@x")

	g := &auth.UserGroup{Name: "tri", OwnerID: owner}
	_ = s.CreateUserGroup(ctx, g)
	_ = s.AddUserGroupMember(ctx, g.ID, gAdm, auth.GroupRoleAdmin, owner)
	_ = s.AddUserGroupMember(ctx, g.ID, plain, auth.GroupRoleMember, owner)

	cases := []struct {
		who  string
		want bool
		name string
	}{
		{admin, true, "site admin"},
		{owner, true, "owner"},
		{gAdm, true, "group-admin row"},
		{plain, false, "plain member"},
	}
	for _, c := range cases {
		got, err := s.CanManageGroup(ctx, c.who, g.ID)
		if err != nil {
			t.Fatalf("CanManageGroup(%s): %v", c.name, err)
		}
		if got != c.want {
			t.Errorf("CanManageGroup(%s) = %v; want %v", c.name, got, c.want)
		}
	}
}

func TestCanManageGroup_UserAdminBlockedByProtectedGroup(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	deputy := mkUser(t, s, "ua", "u@x")
	_ = s.AddRole(ctx, deputy, auth.RoleUserAdmin)
	owner := mkUser(t, s, "ownr3", "o@x")

	plain := &auth.UserGroup{Name: "plain", OwnerID: owner}
	prot := &auth.UserGroup{Name: "protected", OwnerID: owner}
	_ = s.CreateUserGroup(ctx, plain)
	_ = s.CreateUserGroup(ctx, prot)
	if err := s.AddUserGroupRole(ctx, prot.ID, auth.RoleAdmin); err != nil {
		t.Fatalf("AddUserGroupRole: %v", err)
	}

	isProt, _ := s.UserGroupIsProtected(ctx, prot.ID)
	if !isProt {
		t.Errorf("group carrying RoleAdmin should be protected")
	}
	isProt, _ = s.UserGroupIsProtected(ctx, plain.ID)
	if isProt {
		t.Errorf("group without RoleAdmin should not be protected")
	}

	// user_admin manages plain groups...
	can, _ := s.CanManageGroup(ctx, deputy, plain.ID)
	if !can {
		t.Errorf("user_admin should be able to manage non-protected groups")
	}
	// ...but not protected ones.
	can, _ = s.CanManageGroup(ctx, deputy, prot.ID)
	if can {
		t.Errorf("user_admin must NOT be able to manage a protected group")
	}
}

func TestCanManageGroup_SiteAdminBypassesProtection(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	admin := mkUser(t, s, "sysadm", "a@x")
	_ = s.AddRole(ctx, admin, auth.RoleAdmin)
	owner := mkUser(t, s, "ownr4", "o@x")
	prot := &auth.UserGroup{Name: "prot2", OwnerID: owner}
	_ = s.CreateUserGroup(ctx, prot)
	_ = s.AddUserGroupRole(ctx, prot.ID, auth.RoleAdmin)

	can, _ := s.CanManageGroup(ctx, admin, prot.ID)
	if !can {
		t.Errorf("site admin should always manage protected groups")
	}
}

// --- VisibleUsers / VisibleUserGroups for user_admin ------------------

func TestVisibleUsers_UserAdminSeesEveryone(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	deputy := mkUser(t, s, "deputy2", "d@x")
	_ = s.AddRole(ctx, deputy, auth.RoleUserAdmin)
	_ = mkUser(t, s, "stranger", "s@x")
	gone := mkUser(t, s, "tombstone", "t@x")
	_ = s.SoftDeleteUser(ctx, gone)

	got, err := s.VisibleUsers(ctx, deputy)
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, u := range got {
		have[u.Username] = true
	}
	if !have["stranger"] {
		t.Errorf("user_admin should see strangers; got %v", have)
	}
	if have["tombstone"] {
		t.Errorf("user_admin should NOT see soft-deleted users; got %v", have)
	}
}

func TestVisibleUserGroups_UserAdminSeesAll(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	deputy := mkUser(t, s, "deputy3", "d@x")
	_ = s.AddRole(ctx, deputy, auth.RoleUserAdmin)
	owner := mkUser(t, s, "ownr5", "o@x")
	g1 := &auth.UserGroup{Name: "ua-g1", OwnerID: owner}
	g2 := &auth.UserGroup{Name: "ua-g2", OwnerID: owner}
	_ = s.CreateUserGroup(ctx, g1)
	_ = s.CreateUserGroup(ctx, g2)

	got, err := s.VisibleUserGroups(ctx, deputy)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) < 2 {
		t.Errorf("user_admin should see all groups; got %d", len(got))
	}
}
