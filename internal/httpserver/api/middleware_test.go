package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/rs/zerolog"

	"github.com/bbockelm/htgoose/internal/auth"
	"github.com/bbockelm/htgoose/internal/db"
	"github.com/bbockelm/htgoose/internal/groups"
	"github.com/bbockelm/htgoose/internal/settings"
)

// newAuthAPI builds an API with the real Groups + Settings + Auth
// stores wired so the gated routes have something to call into
// once the middleware lets them through. Lets us drive a real
// request all the way to a handler rather than just to the
// middleware boundary — the gate-vs-handler distinction is what
// future regressions are likely to mix up.
//
// Separate from newAPI so the existing /me /admin tests aren't
// rebuilt against three more stores they don't need.
func newAuthAPI(t *testing.T) *API {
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
		Auth:     auth.NewStore(sqlDB),
		Groups:   groups.NewStore(sqlDB),
		Settings: settings.NewStore(sqlDB),
		Logger:   zerolog.Nop(),
	}
}

// asRole assigns role to userID via the Auth store. Helper because
// "give this synthetic user RoleAdmin" is the most common setup
// step in this file.
func asRole(t *testing.T, a *API, userID, role string) {
	t.Helper()
	if err := a.Auth.AddRole(context.Background(), userID, role); err != nil {
		t.Fatalf("AddRole(%s, %s): %v", userID, role, err)
	}
}

// TestRequireAuthenticated_Read drives a representative read
// endpoint (GET /groups). Anonymous → 401; authenticated
// (no admin role) → 200.
func TestRequireAuthenticated_Read(t *testing.T) {
	a := newAuthAPI(t)
	uid := mkAPIUser(t, a, "viewer", "viewer@example.org")

	// Anonymous.
	w := httptest.NewRecorder()
	req := authedReq(t, a, "GET", "/groups", nil, "")
	a.Routes().ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("anonymous GET /groups = %d; want 401", w.Code)
	}

	// Authenticated, no admin role: still allowed (read-class).
	w = httptest.NewRecorder()
	req = authedReq(t, a, "GET", "/groups", nil, uid)
	a.Routes().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("authenticated GET /groups = %d (%s); want 200",
			w.Code, w.Body.String())
	}
}

// TestRequireAdmin_Write covers the gate on a representative
// write endpoint (POST /groups). Anonymous → 401; authenticated
// non-admin → 403; admin → 201 (or at least not 401/403).
func TestRequireAdmin_Write(t *testing.T) {
	a := newAuthAPI(t)
	viewer := mkAPIUser(t, a, "viewer", "viewer@example.org")
	admin := mkAPIUser(t, a, "boss", "boss@example.org")
	asRole(t, a, admin, auth.RoleAdmin)

	body := map[string]string{"name": "g-test"}

	// Anonymous.
	w := httptest.NewRecorder()
	req := authedReq(t, a, "POST", "/groups", body, "")
	a.Routes().ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("anonymous POST /groups = %d; want 401", w.Code)
	}

	// Authenticated, non-admin.
	w = httptest.NewRecorder()
	req = authedReq(t, a, "POST", "/groups", body, viewer)
	a.Routes().ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("non-admin POST /groups = %d; want 403", w.Code)
	}

	// Admin.
	w = httptest.NewRecorder()
	req = authedReq(t, a, "POST", "/groups", body, admin)
	a.Routes().ServeHTTP(w, req)
	if w.Code == http.StatusUnauthorized || w.Code == http.StatusForbidden {
		t.Errorf("admin POST /groups = %d; gate rejected admin (body: %s)",
			w.Code, w.Body.String())
	}
}

// TestRequireAdmin_RejectsUserAdmin checks that RoleUserAdmin
// does NOT cross over into site-admin territory. The user-admin
// role is a delegation for /admin/users only — write endpoints
// like /settings or /user-pool must require the un-delegated
// RoleAdmin.
func TestRequireAdmin_RejectsUserAdmin(t *testing.T) {
	a := newAuthAPI(t)
	uaUser := mkAPIUser(t, a, "useradmin", "ua@example.org")
	asRole(t, a, uaUser, auth.RoleUserAdmin)

	w := httptest.NewRecorder()
	req := authedReq(t, a, "PUT", "/settings",
		map[string]string{"target_pool": "x"}, uaUser)
	a.Routes().ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("user_admin PUT /settings = %d; want 403 (only RoleAdmin should pass)",
			w.Code)
	}
}

// TestPublicRoutes_StillOpen confirms the public endpoints (/me,
// /health) keep working without any session. Regression catch
// against accidentally widening the auth gate.
func TestPublicRoutes_StillOpen(t *testing.T) {
	a := newAuthAPI(t)
	for _, target := range []string{"/health", "/me", "/whoami", "/features"} {
		w := httptest.NewRecorder()
		req := authedReq(t, a, "GET", target, nil, "")
		a.Routes().ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Errorf("anonymous GET %s = %d (%s); want 200",
				target, w.Code, w.Body.String())
		}
	}
}
