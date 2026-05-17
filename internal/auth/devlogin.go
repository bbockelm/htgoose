package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/rs/zerolog"
)

// DevLoginTTL is how long the one-time admin URL stays valid.
const DevLoginTTL = 24 * time.Hour

// DevLogin manages the demo-mode admin login token: a single random
// token generated at startup, printed once to stderr, redeemed on
// first GET to /api/v1/auth/dev-login. Redemption mints a session for
// the well-known dev/dev-admin admin user.
type DevLogin struct {
	mu        sync.Mutex
	token     string
	expiresAt time.Time

	store  *Store
	logger zerolog.Logger
}

func NewDevLogin(store *Store, logger zerolog.Logger) *DevLogin {
	return &DevLogin{store: store, logger: logger}
}

// Bootstrap ensures the dev/dev-admin user + identity exist (creating
// them if not) and returns the user ID. Always called at demo-mode
// startup before the link is printed.
func (d *DevLogin) Bootstrap(ctx context.Context) (string, error) {
	const issuer, subject = "dev", "dev-admin"
	if id, err := d.store.FindIdentity(ctx, issuer, subject); err == nil {
		return id.UserID, nil
	} else if !errors.Is(err, ErrNotFound) {
		return "", err
	}
	// "admin" as the dev user's immutable username — short, stable,
	// matches operator expectation. DeriveUsername would have
	// landed on the same value, but pinning it explicitly here
	// keeps demo-mode reproducible across schemas (no risk of
	// "admin" being taken by an earlier OIDC user in a non-clean
	// environment).
	u := &User{
		Username:    "admin",
		DisplayName: "Administrator",
		Email:       "admin@localhost",
		Status:      "active",
	}
	if err := d.store.CreateUser(ctx, u); err != nil {
		return "", err
	}
	if err := d.store.CreateIdentity(ctx, &Identity{
		UserID: u.ID, Issuer: issuer, Subject: subject,
		Email: u.Email, DisplayName: u.DisplayName, IDPName: "dev",
	}); err != nil {
		return "", err
	}
	if err := d.store.AddRole(ctx, u.ID, RoleAdmin); err != nil {
		return "", err
	}
	return u.ID, nil
}

// GenerateAndPrint generates a fresh single-use token and prints the
// resulting URL to stderr. Safe to call multiple times — each call
// replaces the previous token.
func (d *DevLogin) GenerateAndPrint(ctx context.Context, baseURL string) error {
	if _, err := d.Bootstrap(ctx); err != nil {
		return fmt.Errorf("dev login bootstrap: %w", err)
	}
	tok := randURLToken()
	d.mu.Lock()
	d.token = tok
	d.expiresAt = time.Now().Add(DevLoginTTL)
	d.mu.Unlock()

	url := fmt.Sprintf("%s/api/v1/auth/dev-login?token=%s", baseURL, tok)
	d.logger.Info().Str("url", url).Dur("ttl", DevLoginTTL).Msg("demo-mode admin login URL")
	fmt.Fprintf(os.Stderr, "\n  ➜  Demo admin login URL (single use, valid %s):\n     %s\n\n", DevLoginTTL, url)
	return nil
}

// Handler returns an http.HandlerFunc that consumes the token. On
// match it mints a session for the dev admin and 302-redirects to /.
func (d *DevLogin) Handler(sessTTL time.Duration) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		want := r.URL.Query().Get("token")
		if want == "" {
			http.Error(w, "missing token", http.StatusBadRequest)
			return
		}

		d.mu.Lock()
		valid := d.token != "" && d.token == want && time.Now().Before(d.expiresAt)
		if valid {
			d.token = "" // single-use
		}
		d.mu.Unlock()

		if !valid {
			http.Error(w, "invalid or expired token", http.StatusUnauthorized)
			return
		}

		ctx := r.Context()
		ident, err := d.store.FindIdentity(ctx, "dev", "dev-admin")
		if err != nil {
			d.logger.Error().Err(err).Msg("dev-admin identity missing on redemption")
			http.Error(w, "dev admin identity missing", http.StatusInternalServerError)
			return
		}
		tok, err := d.store.CreateSession(ctx, ident.UserID, sessTTL)
		if err != nil {
			d.logger.Error().Err(err).Msg("create session for dev admin")
			http.Error(w, "session create failed", http.StatusInternalServerError)
			return
		}
		_ = d.store.TouchLogin(ctx, ident.UserID)
		SetSessionCookie(w, tok, sessTTL, r.TLS != nil)
		http.Redirect(w, r, "/", http.StatusFound)
	}
}
