package auth_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/bbockelm/htgoose/internal/auth"
	"github.com/bbockelm/htgoose/internal/db"
)

// newStore brings up a SQLite-backed auth store with the full
// migration set applied. Every test gets its own DB file so state
// is hermetic.
func newStore(t *testing.T) *auth.Store {
	t.Helper()
	s, _ := newStoreWithDB(t)
	return s
}

// newStoreWithDB is the variant that also returns the underlying
// *sql.DB so tests can fabricate states the public store API
// won't produce — see TestInvite_Expired for the only consumer
// today.
func newStoreWithDB(t *testing.T) (*auth.Store, *sql.DB) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test.sqlite")
	sqlDB, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := db.Migrate(context.Background(), sqlDB); err != nil {
		t.Fatalf("db.Migrate: %v", err)
	}
	return auth.NewStore(sqlDB), sqlDB
}

// mkUser is a one-line helper for tests that don't care about the
// extra fields. Returns the created user's ID.
func mkUser(t *testing.T, s *auth.Store, username, email string) string {
	t.Helper()
	u := &auth.User{Username: username, DisplayName: username,
		Email: email, Status: "active"}
	if err := s.CreateUser(context.Background(), u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	return u.ID
}

// --- Username derivation --------------------------------------------

func TestDeriveUsername_PrefersPreferredUsername(t *testing.T) {
	s := newStore(t)
	got, err := s.DeriveUsername(context.Background(), auth.DeriveUsernameInputs{
		PreferredUsername: "Alice.Smith",
		Email:             "alice@example.org",
		Fallback:          "abcdef",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got != "alice.smith" {
		t.Errorf("got %q; want alice.smith", got)
	}
}

func TestDeriveUsername_FallsBackToEmailLocalPart(t *testing.T) {
	s := newStore(t)
	got, _ := s.DeriveUsername(context.Background(), auth.DeriveUsernameInputs{
		Email:    "Bob+Filter@university.edu",
		Fallback: "xyz",
	})
	// '+' is not in [a-z0-9._-], collapses to '-'.
	if got != "bob-filter" {
		t.Errorf("got %q; want bob-filter", got)
	}
}

func TestDeriveUsername_LastResortFallback(t *testing.T) {
	s := newStore(t)
	got, _ := s.DeriveUsername(context.Background(), auth.DeriveUsernameInputs{
		Fallback: "abc12345",
	})
	if got != "abc12345" {
		t.Errorf("got %q; want abc12345", got)
	}
	// And when ALL inputs are blank, we still produce something.
	got, _ = s.DeriveUsername(context.Background(), auth.DeriveUsernameInputs{})
	if got != "user" {
		t.Errorf("empty-input fallback = %q; want user", got)
	}
}

func TestDeriveUsername_CollisionAppendsSuffix(t *testing.T) {
	s := newStore(t)
	mkUser(t, s, "carol", "carol@example.org")
	mkUser(t, s, "carol-2", "carol2@example.org")
	got, _ := s.DeriveUsername(context.Background(), auth.DeriveUsernameInputs{
		PreferredUsername: "carol",
	})
	if got != "carol-3" {
		t.Errorf("got %q; want carol-3", got)
	}
}

func TestDeriveUsername_TrimsUnusableChars(t *testing.T) {
	s := newStore(t)
	cases := map[string]string{
		"  Dave!@#  ":  "dave",
		"...":          "user", // becomes empty → final fallback
		"AVERY-LONG-NAME-THAT-EXCEEDS-THE-THIRTYTWO-CHAR-CAP": "avery-long-name-that-exceeds-the",
	}
	for in, want := range cases {
		got, err := s.DeriveUsername(context.Background(),
			auth.DeriveUsernameInputs{PreferredUsername: in})
		if err != nil {
			t.Fatalf("DeriveUsername(%q): %v", in, err)
		}
		if got != want {
			t.Errorf("DeriveUsername(%q) = %q; want %q", in, got, want)
		}
		// Backfill so the next iteration sees the slot as taken
		// — we want each case to start from a clean state.
		mkUser(t, s, got, got+"@x")
	}
}

func TestSetUsername_RefusesOverwrite(t *testing.T) {
	s := newStore(t)
	id := mkUser(t, s, "ed", "ed@x")
	// Setting again with the same value still hits "user already
	// has username" because the WHERE clause demands an empty one.
	if err := s.SetUsername(context.Background(), id, "ed-2"); err == nil {
		t.Errorf("SetUsername on user with existing name should fail")
	}
}

func TestBackfillUsernames_PopulatesLegacyRows(t *testing.T) {
	s := newStore(t)
	// Create a user the legacy way (bypassing username) by
	// inserting directly. We can't use CreateUser without
	// a username field, but we can pass empty and trust the
	// schema's default.
	u := &auth.User{DisplayName: "Legacy", Email: "legacy@x"}
	if err := s.CreateUser(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	if u.Username != "" {
		t.Fatalf("setup: expected empty username, got %q", u.Username)
	}
	if err := s.BackfillUsernames(context.Background()); err != nil {
		t.Fatalf("BackfillUsernames: %v", err)
	}
	got, err := s.GetUser(context.Background(), u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Username != "legacy" {
		t.Errorf("backfilled username = %q; want legacy", got.Username)
	}
}

// --- User group lifecycle -------------------------------------------

func TestCreateUserGroup_SeedsOwnerAsAdminMember(t *testing.T) {
	s := newStore(t)
	owner := mkUser(t, s, "frank", "frank@x")
	g := &auth.UserGroup{Name: "platform", DisplayName: "Platform",
		OwnerID: owner}
	if err := s.CreateUserGroup(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	mem, _ := s.ListUserGroupMembers(context.Background(), g.ID)
	if len(mem) != 1 || mem[0].UserID != owner || mem[0].Role != auth.GroupRoleAdmin {
		t.Errorf("owner not seeded as admin: %+v", mem)
	}
}

func TestUserGroup_AddRemoveMember(t *testing.T) {
	s := newStore(t)
	owner := mkUser(t, s, "grace", "g@x")
	hank := mkUser(t, s, "hank", "h@x")
	g := &auth.UserGroup{Name: "team", OwnerID: owner}
	_ = s.CreateUserGroup(context.Background(), g)

	if err := s.AddUserGroupMember(context.Background(),
		g.ID, hank, "", owner); err != nil {
		t.Fatal(err)
	}
	yes, _ := s.IsUserGroupMember(context.Background(), g.ID, hank)
	if !yes {
		t.Errorf("hank should be a member")
	}

	if err := s.RemoveUserGroupMember(context.Background(),
		g.ID, hank); err != nil {
		t.Fatal(err)
	}
	yes, _ = s.IsUserGroupMember(context.Background(), g.ID, hank)
	if yes {
		t.Errorf("hank should have been removed")
	}
}

func TestUserGroup_RemoveOwner_Refused(t *testing.T) {
	s := newStore(t)
	owner := mkUser(t, s, "ivy", "i@x")
	g := &auth.UserGroup{Name: "core", OwnerID: owner}
	_ = s.CreateUserGroup(context.Background(), g)
	if err := s.RemoveUserGroupMember(context.Background(),
		g.ID, owner); err == nil {
		t.Errorf("removing the owner should error")
	}
}

func TestUserGroup_ListForUser(t *testing.T) {
	s := newStore(t)
	a := mkUser(t, s, "ada", "a@x")
	b := mkUser(t, s, "bea", "b@x")

	g1 := &auth.UserGroup{Name: "g1", OwnerID: a}
	g2 := &auth.UserGroup{Name: "g2", OwnerID: a}
	g3 := &auth.UserGroup{Name: "g3", OwnerID: b}
	_ = s.CreateUserGroup(context.Background(), g1)
	_ = s.CreateUserGroup(context.Background(), g2)
	_ = s.CreateUserGroup(context.Background(), g3)
	_ = s.AddUserGroupMember(context.Background(), g2.ID, b, "", a)

	got, _ := s.ListUserGroupsForUser(context.Background(), b)
	names := make([]string, len(got))
	for i, g := range got {
		names[i] = g.Name
	}
	sort.Strings(names)
	want := []string{"g2", "g3"}
	if !equalSlices(names, want) {
		t.Errorf("got groups %v; want %v", names, want)
	}
}

// --- Invite lifecycle -----------------------------------------------

func TestInvite_MintAcceptRoundTrip(t *testing.T) {
	s := newStore(t)
	owner := mkUser(t, s, "owner", "o@x")
	invitee := mkUser(t, s, "joiner", "j@x")
	g := &auth.UserGroup{Name: "ops", OwnerID: owner}
	_ = s.CreateUserGroup(context.Background(), g)

	inv := &auth.UserGroupInvite{UserGroupID: g.ID, InvitedBy: owner,
		Role: auth.GroupRoleMember, AllowsRegistration: false}
	if err := s.MintUserGroupInvite(context.Background(), inv,
		24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if inv.Token == "" {
		t.Fatal("Token should be returned exactly once on mint")
	}
	rawToken := inv.Token

	// Look up by token returns the row (without exposing the
	// token a second time).
	got, err := s.GetUserGroupInviteByToken(context.Background(),
		rawToken)
	if err != nil {
		t.Fatalf("GetUserGroupInviteByToken: %v", err)
	}
	if got.Token != "" {
		t.Errorf("Token should not leak on subsequent reads; got %q",
			got.Token)
	}

	gid, err := s.AcceptUserGroupInvite(context.Background(),
		rawToken, invitee, "j@x")
	if err != nil {
		t.Fatalf("AcceptUserGroupInvite: %v", err)
	}
	if gid != g.ID {
		t.Errorf("accepted into %q; want %q", gid, g.ID)
	}
	yes, _ := s.IsUserGroupMember(context.Background(), g.ID, invitee)
	if !yes {
		t.Errorf("invitee should now be a member")
	}

	// Replay: same token must fail.
	if _, err := s.AcceptUserGroupInvite(context.Background(),
		rawToken, invitee, "j@x"); err == nil {
		t.Errorf("second accept of the same token should fail")
	}
}

func TestInvite_EmailPin_Mismatch(t *testing.T) {
	s := newStore(t)
	owner := mkUser(t, s, "ko", "k@x")
	g := &auth.UserGroup{Name: "pinned", OwnerID: owner}
	_ = s.CreateUserGroup(context.Background(), g)
	target := mkUser(t, s, "leo", "leo@example.org")

	inv := &auth.UserGroupInvite{UserGroupID: g.ID, InvitedBy: owner,
		Email: "leo@example.org"}
	_ = s.MintUserGroupInvite(context.Background(), inv, time.Hour)

	_, err := s.AcceptUserGroupInvite(context.Background(),
		inv.Token, target, "someone-else@x")
	if err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Errorf("expected pinned-email error; got %v", err)
	}
}

func TestInvite_Expired(t *testing.T) {
	s, raw := newStoreWithDB(t)
	owner := mkUser(t, s, "mar", "m@x")
	g := &auth.UserGroup{Name: "stale", OwnerID: owner}
	_ = s.CreateUserGroup(context.Background(), g)

	inv := &auth.UserGroupInvite{UserGroupID: g.ID, InvitedBy: owner}
	_ = s.MintUserGroupInvite(context.Background(), inv, time.Hour)
	// Backdate directly. MintUserGroupInvite clamps non-positive
	// TTLs to the default (sensible production behaviour); the
	// hermetic way to create an expired row in a test is to reach
	// past the public API rather than introduce a production
	// "age this out" mutator that has no business existing.
	past := time.Now().Add(-time.Hour).UTC().Format("2006-01-02T15:04:05.000Z")
	if _, err := raw.ExecContext(context.Background(),
		`UPDATE user_group_invites SET expires_at = ? WHERE id = ?`,
		past, inv.ID); err != nil {
		t.Fatalf("backdate: %v", err)
	}
	if _, err := s.GetUserGroupInviteByToken(context.Background(),
		inv.Token); err == nil {
		t.Errorf("expired invite should be reported as not found")
	}
}

func TestInvite_Revoke(t *testing.T) {
	s := newStore(t)
	owner := mkUser(t, s, "nia", "n@x")
	g := &auth.UserGroup{Name: "revoked", OwnerID: owner}
	_ = s.CreateUserGroup(context.Background(), g)
	inv := &auth.UserGroupInvite{UserGroupID: g.ID, InvitedBy: owner}
	_ = s.MintUserGroupInvite(context.Background(), inv, time.Hour)
	if err := s.RevokeUserGroupInvite(context.Background(), inv.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetUserGroupInviteByToken(context.Background(),
		inv.Token); err == nil {
		t.Errorf("revoked invite should not be usable")
	}
}

// --- Effective roles ------------------------------------------------

func TestEffectiveRoles_UnionsUserAndGroupRoles(t *testing.T) {
	s := newStore(t)
	owner := mkUser(t, s, "oscar", "o@x")
	priya := mkUser(t, s, "priya", "p@x")

	// Direct role on priya.
	_ = s.AddRole(context.Background(), priya, auth.RoleUser)

	// Group-attached role: "submitter" on the team group, and
	// priya is a member.
	g := &auth.UserGroup{Name: "submitters", OwnerID: owner}
	_ = s.CreateUserGroup(context.Background(), g)
	_ = s.AddUserGroupMember(context.Background(), g.ID, priya, "", owner)
	_ = s.AddUserGroupRole(context.Background(), g.ID, "submitter")
	// And a role just on the owner via the group.
	_ = s.AddUserGroupRole(context.Background(), g.ID, "auditor")

	got, _ := s.EffectiveRoles(context.Background(), priya)
	want := []string{"auditor", "submitter", auth.RoleUser}
	if !equalSlices(got, want) {
		t.Errorf("EffectiveRoles(priya)=%v; want %v", got, want)
	}

	// Owner inherits both group roles too (they're a member by seed).
	got, _ = s.EffectiveRoles(context.Background(), owner)
	if !contains(got, "submitter") || !contains(got, "auditor") {
		t.Errorf("owner should inherit group roles; got %v", got)
	}
}

func TestHasEffectiveRole(t *testing.T) {
	s := newStore(t)
	owner := mkUser(t, s, "quinn", "q@x")
	g := &auth.UserGroup{Name: "release", OwnerID: owner}
	_ = s.CreateUserGroup(context.Background(), g)
	_ = s.AddUserGroupRole(context.Background(), g.ID, "releaser")

	yes, _ := s.HasEffectiveRole(context.Background(), owner, "releaser")
	if !yes {
		t.Errorf("owner should have group role releaser")
	}
	yes, _ = s.HasEffectiveRole(context.Background(), owner, "nope")
	if yes {
		t.Errorf("HasEffectiveRole returned true for nonexistent role")
	}
}

func TestIsAdmin(t *testing.T) {
	s := newStore(t)
	admin := mkUser(t, s, "root", "r@x")
	plain := mkUser(t, s, "plain", "p@x")
	_ = s.AddRole(context.Background(), admin, auth.RoleAdmin)

	yes, _ := s.IsAdmin(context.Background(), admin)
	if !yes {
		t.Errorf("explicit admin role not detected")
	}
	yes, _ = s.IsAdmin(context.Background(), plain)
	if yes {
		t.Errorf("non-admin reported as admin")
	}
}

// --- Visibility -----------------------------------------------------

func TestCanSeeUser_AdminSeesEveryone(t *testing.T) {
	s := newStore(t)
	admin := mkUser(t, s, "adm", "a@x")
	someone := mkUser(t, s, "sue", "s@x")
	_ = s.AddRole(context.Background(), admin, auth.RoleAdmin)

	yes, _ := s.CanSeeUser(context.Background(), admin, someone)
	if !yes {
		t.Errorf("admin should see any user")
	}
}

func TestCanSeeUser_NonAdminNeedsSharedGroup(t *testing.T) {
	s := newStore(t)
	owner := mkUser(t, s, "tom", "t@x")
	mate := mkUser(t, s, "ula", "u@x")
	stranger := mkUser(t, s, "viv", "v@x")
	g := &auth.UserGroup{Name: "shared", OwnerID: owner}
	_ = s.CreateUserGroup(context.Background(), g)
	_ = s.AddUserGroupMember(context.Background(), g.ID, mate, "", owner)

	yes, _ := s.CanSeeUser(context.Background(), owner, mate)
	if !yes {
		t.Errorf("owner should see co-member")
	}
	yes, _ = s.CanSeeUser(context.Background(), owner, stranger)
	if yes {
		t.Errorf("owner should NOT see stranger")
	}
	// Self-view always works.
	yes, _ = s.CanSeeUser(context.Background(), stranger, stranger)
	if !yes {
		t.Errorf("user should always see themselves")
	}
}

func TestCanSeeGroup_NonAdminSeesOnlyOwnGroups(t *testing.T) {
	s := newStore(t)
	owner := mkUser(t, s, "wes", "w@x")
	outsider := mkUser(t, s, "xan", "x@x")
	g := &auth.UserGroup{Name: "private", OwnerID: owner}
	_ = s.CreateUserGroup(context.Background(), g)

	yes, _ := s.CanSeeGroup(context.Background(), owner, g.ID)
	if !yes {
		t.Errorf("owner should see their own group")
	}
	yes, _ = s.CanSeeGroup(context.Background(), outsider, g.ID)
	if yes {
		t.Errorf("outsider should NOT see private group")
	}
}

func TestUserIsGroupAdmin(t *testing.T) {
	s := newStore(t)
	owner := mkUser(t, s, "yas", "y@x")
	manager := mkUser(t, s, "zev", "z@x")
	member := mkUser(t, s, "amy", "am@x")
	g := &auth.UserGroup{Name: "tiered", OwnerID: owner}
	_ = s.CreateUserGroup(context.Background(), g)
	_ = s.AddUserGroupMember(context.Background(), g.ID,
		manager, auth.GroupRoleAdmin, owner)
	_ = s.AddUserGroupMember(context.Background(), g.ID,
		member, auth.GroupRoleMember, owner)

	if yes, _ := s.UserIsGroupAdmin(context.Background(), owner, g.ID); !yes {
		t.Errorf("owner is always group admin")
	}
	if yes, _ := s.UserIsGroupAdmin(context.Background(), manager, g.ID); !yes {
		t.Errorf("admin-role member is group admin")
	}
	if yes, _ := s.UserIsGroupAdmin(context.Background(), member, g.ID); yes {
		t.Errorf("member-role user is NOT a group admin")
	}
}

func TestVisibleUsers_ScopedToCoMembership(t *testing.T) {
	s := newStore(t)
	owner := mkUser(t, s, "ben", "b@x")
	mate := mkUser(t, s, "cam", "c@x")
	// "dot" is created but never joined to any group; the
	// expectation under non-admin VisibleUsers is that "dot" does
	// NOT show up in the result.
	_ = mkUser(t, s, "dot", "d@x")
	g := &auth.UserGroup{Name: "viz", OwnerID: owner}
	_ = s.CreateUserGroup(context.Background(), g)
	_ = s.AddUserGroupMember(context.Background(), g.ID, mate, "", owner)

	got, _ := s.VisibleUsers(context.Background(), owner)
	have := map[string]bool{}
	for _, u := range got {
		have[u.Username] = true
	}
	if !have["ben"] || !have["cam"] {
		t.Errorf("owner should see themselves and co-member; got %v", have)
	}
	if have["dot"] {
		t.Errorf("owner should NOT see stranger via VisibleUsers; got %v", have)
	}
}

func TestVisibleUserGroups_AdminVsMember(t *testing.T) {
	s := newStore(t)
	adminUser := mkUser(t, s, "rad", "r@x")
	plain := mkUser(t, s, "sam", "s@x")
	_ = s.AddRole(context.Background(), adminUser, auth.RoleAdmin)

	// Create two groups owned by different users; admin should see
	// both, plain user sees only their own.
	g1 := &auth.UserGroup{Name: "g1", OwnerID: adminUser}
	g2 := &auth.UserGroup{Name: "g2", OwnerID: plain}
	_ = s.CreateUserGroup(context.Background(), g1)
	_ = s.CreateUserGroup(context.Background(), g2)

	got, _ := s.VisibleUserGroups(context.Background(), adminUser)
	if len(got) != 2 {
		t.Errorf("admin should see all 2 groups; got %d", len(got))
	}
	got, _ = s.VisibleUserGroups(context.Background(), plain)
	if len(got) != 1 || got[0].Name != "g2" {
		t.Errorf("plain user should see only their own group; got %+v", got)
	}
}

// --- helpers --------------------------------------------------------

func equalSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func contains(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}
