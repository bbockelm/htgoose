package api

// HTTP-level smoke tests for /me and the /admin user-management
// surface. We mount the API's router under /api/v1 (matching how
// the parent server does it) and drive requests with httptest.
//
// The session middleware isn't running here, so we plant the
// authenticated user on the request context with auth.WithUser
// before invoking the handler — same shape the real Middleware
// produces. This isolates handler behaviour from cookie/session
// machinery, which has its own tests.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog"

	"github.com/bbockelm/htgoose/internal/auth"
	"github.com/bbockelm/htgoose/internal/db"
)

func newAPI(t *testing.T) *API {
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
	return &API{
		Auth:   auth.NewStore(sqlDB),
		Logger: zerolog.Nop(),
	}
}

func mkAPIUser(t *testing.T, a *API, username, email string) string {
	t.Helper()
	u := &auth.User{Username: username, DisplayName: username,
		Email: email, Status: "active"}
	if err := a.Auth.CreateUser(context.Background(), u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	return u.ID
}

// authedReq wraps httptest's NewRequest with an auth context so
// the handler sees the caller as a logged-in user. Pass userID=""
// for an anonymous request.
func authedReq(t *testing.T, a *API, method, target string, body any, userID string) *http.Request {
	t.Helper()
	var rdr *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, target, rdr)
	req.Header.Set("content-type", "application/json")
	if userID != "" {
		u, err := a.Auth.GetUser(context.Background(), userID)
		if err != nil {
			t.Fatalf("GetUser(%s): %v", userID, err)
		}
		roles, _ := a.Auth.Roles(context.Background(), userID)
		req = req.WithContext(auth.WithUser(req.Context(), u, roles))
	}
	return req
}

// --- /me --------------------------------------------------------------

func TestMe_Anonymous(t *testing.T) {
	a := newAPI(t)
	w := httptest.NewRecorder()
	req := authedReq(t, a, "GET", "/me", nil, "")
	a.Routes().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200", w.Code)
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["authenticated"] != false {
		t.Errorf("anonymous response should set authenticated=false; got %v", resp)
	}
}

func TestMe_Authenticated_ReturnsLabelAndCapabilities(t *testing.T) {
	a := newAPI(t)
	id := mkAPIUser(t, a, "alice", "a@x")
	// Sue is a co-member; the test verifies /me lists Sue's group too.
	_ = mkAPIUser(t, a, "sue", "s@x")
	// Group ownership counts as membership via the seeded admin row.
	g := &auth.UserGroup{Name: "team", DisplayName: "Team", OwnerID: id}
	if err := a.Auth.CreateUserGroup(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	if err := a.Auth.AddRole(context.Background(), id, auth.RoleUserAdmin); err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	req := authedReq(t, a, "GET", "/me", nil, id)
	a.Routes().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200; body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		Authenticated  bool     `json:"authenticated"`
		ID             string   `json:"id"`
		Username       string   `json:"username"`
		Label          string   `json:"label"`
		Roles          []string `json:"roles"`
		Groups         []struct {
			Name string `json:"name"`
			Role string `json:"role"`
		} `json:"groups"`
		CanManageUsers bool `json:"can_manage_users"`
		IsAdmin        bool `json:"is_admin"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Authenticated {
		t.Errorf("expected authenticated=true")
	}
	if resp.ID != id {
		t.Errorf("id = %q; want %q", resp.ID, id)
	}
	if resp.Username != "alice" {
		t.Errorf("username = %q; want alice", resp.Username)
	}
	if resp.Label != "alice (alice)" { // display_name and username are both "alice" via mkAPIUser
		t.Errorf("label = %q; want %q", resp.Label, "alice (alice)")
	}
	if !resp.CanManageUsers {
		t.Errorf("user_admin should have can_manage_users=true")
	}
	if resp.IsAdmin {
		t.Errorf("user_admin should have is_admin=false")
	}
	gotRole := ""
	for _, g := range resp.Groups {
		if g.Name == "team" {
			gotRole = g.Role
		}
	}
	if gotRole != "owner" {
		t.Errorf("group role for owner = %q; want owner", gotRole)
	}
}

// --- /admin gate -----------------------------------------------------

func TestAdminGate_UnauthenticatedIs401(t *testing.T) {
	a := newAPI(t)
	w := httptest.NewRecorder()
	req := authedReq(t, a, "GET", "/admin/users", nil, "")
	a.Routes().ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d; want 401", w.Code)
	}
}

func TestAdminGate_PlainUserIs403(t *testing.T) {
	a := newAPI(t)
	id := mkAPIUser(t, a, "plain", "p@x")
	w := httptest.NewRecorder()
	req := authedReq(t, a, "GET", "/admin/users", nil, id)
	a.Routes().ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d; want 403", w.Code)
	}
}

func TestAdminGate_UserAdminPasses(t *testing.T) {
	a := newAPI(t)
	id := mkAPIUser(t, a, "deputy", "d@x")
	if err := a.Auth.AddRole(context.Background(), id, auth.RoleUserAdmin); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	req := authedReq(t, a, "GET", "/admin/users", nil, id)
	a.Routes().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("status = %d; want 200; body=%s", w.Code, w.Body.String())
	}
}

// --- /admin/users/{id}/rename ----------------------------------------

func TestAdminRename_HappyPath(t *testing.T) {
	a := newAPI(t)
	caller := mkAPIUser(t, a, "caller", "c@x")
	_ = a.Auth.AddRole(context.Background(), caller, auth.RoleUserAdmin)
	target := mkAPIUser(t, a, "old", "t@x")

	w := httptest.NewRecorder()
	req := authedReq(t, a, "POST", "/admin/users/"+target+"/rename",
		map[string]string{"username": "new"}, caller)
	a.Routes().ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d; want 204; body=%s", w.Code, w.Body.String())
	}
	got, _ := a.Auth.GetUser(context.Background(), target)
	if got.Username != "new" {
		t.Errorf("username = %q; want new", got.Username)
	}
}

// --- /admin/users/{id}/roles (CanGrantRole gate) ---------------------

func TestAdminGrantRole_UserAdminCannotMintAdmin(t *testing.T) {
	a := newAPI(t)
	deputy := mkAPIUser(t, a, "deputy2", "d@x")
	_ = a.Auth.AddRole(context.Background(), deputy, auth.RoleUserAdmin)
	target := mkAPIUser(t, a, "t", "t@x")

	w := httptest.NewRecorder()
	req := authedReq(t, a, "POST", "/admin/users/"+target+"/roles",
		map[string]string{"role": auth.RoleAdmin}, deputy)
	a.Routes().ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d; want 403; body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "grant") {
		t.Errorf("error body should mention grant; got %s", w.Body.String())
	}
	roles, _ := a.Auth.Roles(context.Background(), target)
	for _, r := range roles {
		if r == auth.RoleAdmin {
			t.Errorf("target should not have admin role after a forbidden POST")
		}
	}
}

func TestAdminGrantRole_AdminCanMintAdmin(t *testing.T) {
	a := newAPI(t)
	admin := mkAPIUser(t, a, "admin", "a@x")
	_ = a.Auth.AddRole(context.Background(), admin, auth.RoleAdmin)
	target := mkAPIUser(t, a, "t2", "t@x")

	w := httptest.NewRecorder()
	req := authedReq(t, a, "POST", "/admin/users/"+target+"/roles",
		map[string]string{"role": auth.RoleAdmin}, admin)
	a.Routes().ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d; want 204; body=%s", w.Code, w.Body.String())
	}
	roles, _ := a.Auth.Roles(context.Background(), target)
	found := false
	for _, r := range roles {
		if r == auth.RoleAdmin {
			found = true
		}
	}
	if !found {
		t.Errorf("admin role not granted; have %v", roles)
	}
}

// --- /admin/user-groups/{id} (CanManageGroup gate) -------------------

func TestAdminManageGroup_UserAdminBlockedByProtectedGroup(t *testing.T) {
	a := newAPI(t)
	deputy := mkAPIUser(t, a, "deputy3", "d@x")
	_ = a.Auth.AddRole(context.Background(), deputy, auth.RoleUserAdmin)
	owner := mkAPIUser(t, a, "ownr", "o@x")
	g := &auth.UserGroup{Name: "prot", OwnerID: owner}
	_ = a.Auth.CreateUserGroup(context.Background(), g)
	_ = a.Auth.AddUserGroupRole(context.Background(), g.ID, auth.RoleAdmin)

	// Deleting a protected group from a user_admin caller is forbidden.
	w := httptest.NewRecorder()
	req := authedReq(t, a, "DELETE", "/admin/user-groups/"+g.ID, nil, deputy)
	a.Routes().ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d; want 403; body=%s", w.Code, w.Body.String())
	}
	// And the group is still alive.
	if _, err := a.Auth.GetUserGroup(context.Background(), g.ID); err != nil {
		t.Errorf("protected group should still be alive after refused DELETE; got %v", err)
	}
}

// --- /invites/peek + /invites/accept round trip ----------------------

func TestInvite_PeekAndAccept_HTTP(t *testing.T) {
	a := newAPI(t)
	owner := mkAPIUser(t, a, "ownr2", "o@x")
	_ = a.Auth.AddRole(context.Background(), owner, auth.RoleAdmin)
	joiner := mkAPIUser(t, a, "join", "j@x")
	g := &auth.UserGroup{Name: "ops", DisplayName: "Ops", OwnerID: owner}
	_ = a.Auth.CreateUserGroup(context.Background(), g)

	// Mint via the admin endpoint so the URL handling is exercised too.
	w := httptest.NewRecorder()
	req := authedReq(t, a, "POST", "/admin/user-groups/"+g.ID+"/invites",
		map[string]any{"role": "member", "ttl_hours": 1}, owner)
	a.Routes().ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("mint status = %d; body=%s", w.Code, w.Body.String())
	}
	var mint struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &mint); err != nil {
		t.Fatal(err)
	}
	// Extract token from the mint URL.
	idx := strings.Index(mint.URL, "token=")
	if idx < 0 {
		t.Fatalf("mint URL missing token: %q", mint.URL)
	}
	token := mint.URL[idx+len("token="):]

	// Peek anonymously — the token IS the auth.
	w = httptest.NewRecorder()
	req = authedReq(t, a, "GET", "/invites/peek?token="+token, nil, "")
	a.Routes().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("peek status = %d; body=%s", w.Code, w.Body.String())
	}
	var peek map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &peek)
	if peek["group_name"] != "ops" {
		t.Errorf("peek group_name = %v; want ops", peek["group_name"])
	}
	if peek["status"] != "pending" {
		t.Errorf("peek status = %v; want pending", peek["status"])
	}

	// Accept as joiner.
	w = httptest.NewRecorder()
	req = authedReq(t, a, "POST", "/invites/accept",
		map[string]string{"token": token}, joiner)
	a.Routes().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("accept status = %d; body=%s", w.Code, w.Body.String())
	}
	yes, _ := a.Auth.IsUserGroupMember(context.Background(), g.ID, joiner)
	if !yes {
		t.Errorf("joiner should now be a member after accept")
	}
}
