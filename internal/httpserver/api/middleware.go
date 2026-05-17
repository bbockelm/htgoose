package api

import (
	"net/http"

	"github.com/bbockelm/htgoose/internal/auth"
)

// requireAuthenticated 401s on anonymous requests. Use it on
// every read endpoint that should reveal config to the operator
// but not to drive-by visitors. Read endpoints that are
// intentionally public (/health, /me, /whoami, /features,
// /invites/peek) skip this gate.
//
// Note we don't reuse auth.RequireUser here because it writes
// "authentication required" as plain text; the API surface uses
// JSON error bodies consistently (writeError), and a single text
// response in a sea of JSON breaks the UI's fetcher.
func (a *API) requireAuthenticated(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, _ := auth.UserFrom(r.Context()); u == nil {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireAdmin gates a route on RoleAdmin specifically — *not*
// the deputised RoleUserAdmin, which only covers user/group
// management. Site-wide configuration changes (settings, the
// user-pool signing key, group/factory CRUD) require the
// undelegated admin role.
//
// User-administrator surface stays on requireUserAdmin (see
// me_admin.go) so an operator can delegate user lifecycle to a
// helper without handing them the keys to the rest of the
// system.
func (a *API) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, roles := auth.UserFrom(r.Context())
		if u == nil {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		for _, role := range roles {
			if role == auth.RoleAdmin {
				next.ServeHTTP(w, r)
				return
			}
		}
		writeError(w, http.StatusForbidden, "admin role required")
	})
}
