package auth

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// DefaultSessionTTL is how long a new session lasts when the caller
// doesn't override.
const DefaultSessionTTL = 12 * time.Hour

// ctxKey distinguishes our context values from anyone else's.
type ctxKey int

const (
	ctxKeyUser ctxKey = iota
	ctxKeyRoles
)

// WithUser stashes the authenticated user on ctx; helpers read it back.
func WithUser(ctx context.Context, u *User, roles []string) context.Context {
	ctx = context.WithValue(ctx, ctxKeyUser, u)
	ctx = context.WithValue(ctx, ctxKeyRoles, roles)
	return ctx
}

// UserFrom returns the user (or nil) and roles attached to ctx.
func UserFrom(ctx context.Context) (*User, []string) {
	u, _ := ctx.Value(ctxKeyUser).(*User)
	r, _ := ctx.Value(ctxKeyRoles).([]string)
	return u, r
}

// SetSessionCookie writes the session cookie with secure attributes.
// secure should be true when the request came in over HTTPS (TLS != nil
// or the X-Forwarded-Proto header trusted via condor_shared_port).
func SetSessionCookie(w http.ResponseWriter, token string, ttl time.Duration, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  time.Now().Add(ttl),
		MaxAge:   int(ttl / time.Second),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearSessionCookie expires the cookie immediately.
func ClearSessionCookie(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// Middleware reads the session cookie, looks up the user, and stashes
// it on the request context. On no/invalid session it leaves ctx alone
// (so handlers can decide whether anonymous access is OK).
func (s *Store) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(SessionCookieName)
		if err != nil || c.Value == "" {
			next.ServeHTTP(w, r)
			return
		}
		sess, err := s.LookupSession(r.Context(), c.Value)
		if err != nil {
			if !errors.Is(err, ErrNotFound) {
				// log via response? we have no logger here — just continue anon.
			}
			next.ServeHTTP(w, r)
			return
		}
		u, err := s.GetUser(r.Context(), sess.UserID)
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		roles, _ := s.Roles(r.Context(), u.ID)
		next.ServeHTTP(w, r.WithContext(WithUser(r.Context(), u, roles)))
	})
}

// RequireUser is a middleware that 401s when no user is on context.
func RequireUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, _ := UserFrom(r.Context())
		if u == nil {
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireAdmin is a middleware that 403s when the user lacks the
// admin role. Composes after RequireUser.
func RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, roles := UserFrom(r.Context())
		for _, role := range roles {
			if role == RoleAdmin {
				next.ServeHTTP(w, r)
				return
			}
		}
		http.Error(w, "admin role required", http.StatusForbidden)
	})
}
