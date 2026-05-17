// Package auth implements htgoose's authentication: persistent users
// with one or more linked OIDC identities (the swamp model adapted to
// SQLite), browser sessions, role assignments, the one-time-use
// admin URL printed in demo mode, and an OIDC/OAuth2 login flow
// configurable to any issuer (defaults to CILogon).
package auth

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"time"
)

// Role values stored in user_roles.role (or user_group_roles.role).
//
// Hierarchy:
//
//   - RoleAdmin grants everything: full site admin, can touch any
//     user/group, can grant any role including admin itself.
//   - RoleUserAdmin is a *deputised* admin for the user/group
//     subsystem only. Can rename users, manage memberships, soft-
//     delete, grant arbitrary roles to users — *except* it cannot
//     grant RoleAdmin, and it cannot manipulate groups that carry
//     RoleAdmin via group-attached roles (a "protected" group).
//     CanGrantRole and CanManageGroup encode these rules.
//   - RoleUser is the default new-user grant.
const (
	RoleAdmin     = "admin"
	RoleUserAdmin = "user_admin"
	RoleUser      = "user"
)

// Session cookie name. Same value as the chi middleware's CookieName.
const SessionCookieName = "htgoose_session"

// User is the durable account; identities link it to external SSO.
//
// ID is an immutable UUID. Username is also immutable once
// derived from the user's first OIDC credential (preferred_username
// → email local-part → fallback), and it's what other operators
// reference. DisplayName is the changeable label shown in UIs.
type User struct {
	ID          string
	Username    string
	DisplayName string
	Email       string
	Status      string
	LastLogin   *time.Time
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// Identity is one OIDC subject linked to a user.
type Identity struct {
	ID             string
	UserID         string
	Issuer         string
	Subject        string
	Email          string
	DisplayName    string
	IDPName        string
	AccessToken    *string
	RefreshToken   *string
	TokenExpiresAt *time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// Session is one active browser session.
type Session struct {
	TokenHash string
	UserID    string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// NewUUID returns a random 128-bit ID encoded as a hex string. Avoids
// pulling in a UUID library for the one place we need v4-ish IDs.
func NewUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// rand.Read failure is fatal for any auth flow; surface loudly.
		panic("auth: crypto/rand failed: " + err.Error())
	}
	// RFC 4122 v4 fixed bits, not strictly required but harmless.
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return hex.EncodeToString(b[:])
}

// randURLToken returns a URL-safe random token (256 bits of entropy).
func randURLToken() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("auth: crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}
