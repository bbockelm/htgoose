// Package settings owns htgoose's operator-facing global defaults —
// the values the UI's /settings/ page reads and writes. This is a
// thin key/value layer on top of SQLite; callers should funnel reads
// through the typed accessors (TargetPool, TrustDomain, …) so a
// future move to typed columns doesn't ripple through the codebase.
package settings

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
)

// Reserved keys recognised by the UI. Anything else is allowed (the
// PUT endpoint passes values through) but only the documented keys
// affect daemon behaviour today.
const (
	KeyTargetPool         = "target_pool"
	KeyTrustDomain        = "trust_domain"
	KeyPressureRefreshSec = "pressure_refresh_s"
	// KeyFrontendName is the identity htgoose advertises in the
	// `FrontendName` field of every glideclient ad. Must match
	// the `<frontend name=...>` entry in the legacy factory's
	// frontend.descript or findGroupWork drops the ad. One value
	// per htgoose instance (per the glideinwms model: one
	// frontend per peer; many groups within it).
	KeyFrontendName = "frontend_name"
)

// Store wraps the SQLite settings table.
type Store struct {
	db *sql.DB
}

func NewStore(db *sql.DB) *Store { return &Store{db: db} }

// Get returns the value for a key, or ("", false) when absent.
func (s *Store) Get(ctx context.Context, key string) (string, bool, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("settings: get %q: %w", key, err)
	}
	return v, true, nil
}

// Set upserts a key/value pair. Empty values are stored as-is (used
// to clear a setting back to its compiled-in default).
func (s *Store) Set(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO settings (key, value)
		 VALUES (?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value,
		   updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')`,
		key, value)
	if err != nil {
		return fmt.Errorf("settings: set %q: %w", key, err)
	}
	return nil
}

// All returns every setting as a map. Caller treats absent keys as
// unset / use-the-default.
func (s *Store) All(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT key, value FROM settings ORDER BY key`)
	if err != nil {
		return nil, fmt.Errorf("settings: all: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// PressureRefreshSeconds returns the configured refresh interval or
// the default (30s) when unset/invalid.
func (s *Store) PressureRefreshSeconds(ctx context.Context) int {
	v, ok, err := s.Get(ctx, KeyPressureRefreshSec)
	if err != nil || !ok || v == "" {
		return 30
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return 30
	}
	return n
}

// FrontendName returns the operator-set frontend identity htgoose
// advertises to legacy glideinwms factories. Empty when unset —
// callers that need this (e.g. GlideClientResolvers) treat empty
// as "glideinwms routing not configured" and refuse to advertise.
func (s *Store) FrontendName(ctx context.Context) string {
	v, ok, err := s.Get(ctx, KeyFrontendName)
	if err != nil || !ok {
		return ""
	}
	return v
}

// TargetPool returns the user pool collector address htgoose
// queries for idle jobs. Empty when unset — the matcher will
// log + skip rather than dial a blank address.
func (s *Store) TargetPool(ctx context.Context) string {
	v, ok, err := s.Get(ctx, KeyTargetPool)
	if err != nil || !ok {
		return ""
	}
	return v
}
