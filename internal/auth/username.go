package auth

import (
	"context"
	"strings"
)

// DeriveUsernameInputs are the OIDC-claim values the store
// considers when picking a username for a brand-new user. Pulled
// out as a struct so the caller can mix preferred_username, CILogon
// scoped identifiers, the email local-part, and a fallback like
// the issuer-scoped sub.
//
// Priority order (highest first):
//
//   1. PreferredUsername — generic OIDC claim; strongest signal
//      when the operator's IdP supplies one.
//   2. SubjectID — CILogon's `subject_id` claim. The newer canonical
//      "<id>@<scope>" form. Sanitisation turns it into "id-scope".
//   3. EPPN — CILogon's `eppn` claim. Legacy equivalent of subject_id.
//   4. Email local-part — the bit before '@'. Cheap, often readable,
//      but more prone to collisions across institutions.
//   5. Fallback — typically a short slice of the OIDC `sub` so we
//      can always produce something deterministic per IdP user.
type DeriveUsernameInputs struct {
	PreferredUsername string
	SubjectID         string
	EPPN              string
	Email             string
	Fallback          string
}

// DeriveUsername returns a sanitised, unique username for a fresh
// user account based on inputs. Resolution order:
//
//  1. PreferredUsername (sanitised)
//  2. local-part of Email (sanitised)
//  3. Fallback (sanitised)
//  4. "user" + the random suffix the uniqueness loop appends
//
// Sanitisation lowercases, strips characters outside [a-z0-9._-],
// and trims leading/trailing separators. The result is at most 32
// chars before any suffix.
//
// Uniqueness: if the candidate collides with an existing user, we
// append "-2", "-3", ... until we find a free slot. The DB has a
// partial UNIQUE index on username, so the loop is the right
// shape — bounded by the (tiny) number of operators in any one
// installation.
func (s *Store) DeriveUsername(ctx context.Context, in DeriveUsernameInputs) (string, error) {
	candidates := []string{
		sanitiseUsername(in.PreferredUsername),
		sanitiseUsername(in.SubjectID),
		sanitiseUsername(in.EPPN),
		sanitiseUsername(localPart(in.Email)),
		sanitiseUsername(in.Fallback),
	}
	base := ""
	for _, c := range candidates {
		if c != "" {
			base = c
			break
		}
	}
	if base == "" {
		base = "user"
	}
	// Try the bare candidate first.
	if free, err := s.usernameFree(ctx, base); err != nil {
		return "", err
	} else if free {
		return base, nil
	}
	// Then base-2, base-3, … capped at a million. The cap is
	// paranoid; an installation would have to enumerate the first
	// million collisions to hit it, which doesn't happen in HPC
	// operator-count populations.
	for i := 2; i < 1_000_000; i++ {
		candidate := base + "-" + itoa(i)
		if free, err := s.usernameFree(ctx, candidate); err != nil {
			return "", err
		} else if free {
			return candidate, nil
		}
	}
	return "", errMaxUsernameCollisions
}

var errMaxUsernameCollisions = errString("auth: DeriveUsername: exhausted suffix range")

type errString string

func (e errString) Error() string { return string(e) }

func (s *Store) usernameFree(ctx context.Context, candidate string) (bool, error) {
	if candidate == "" {
		return false, nil
	}
	_, err := s.GetUserByUsername(ctx, candidate)
	if err == nil {
		return false, nil
	}
	if err == ErrNotFound {
		return true, nil
	}
	return false, err
}

// BackfillUsernames walks every user whose username is still empty
// (legacy rows from before migration 0013) and assigns one derived
// from their stored email / display name. Safe to call repeatedly:
// users that already have a username are skipped.
//
// Designed to be called once at daemon startup, after migrations.
// On a fresh DB this loop terminates immediately; on an upgraded
// DB it converges in a single pass.
func (s *Store) BackfillUsernames(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, display_name, email FROM users
		   WHERE username = '' OR username IS NULL`)
	if err != nil {
		return err
	}
	type row struct{ id, name, email string }
	var pending []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.name, &r.email); err != nil {
			_ = rows.Close()
			return err
		}
		pending = append(pending, r)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, r := range pending {
		username, err := s.DeriveUsername(ctx, DeriveUsernameInputs{
			Email:    r.email,
			Fallback: r.id, // sub isn't available here; use the UUID as the seed.
		})
		if err != nil {
			return err
		}
		if err := s.SetUsername(ctx, r.id, username); err != nil {
			return err
		}
	}
	return nil
}

// sanitiseUsername lowercases, drops characters outside
// [a-z0-9._-], and trims leading/trailing separators. Capped at
// 32 chars. The result is empty when the input contains no
// valid characters.
func sanitiseUsername(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			out = append(out, c)
		case c >= '0' && c <= '9':
			out = append(out, c)
		case c == '_' || c == '.' || c == '-':
			out = append(out, c)
		// Treat any other char as a separator boundary; collapse
		// runs of them to a single dash.
		default:
			if len(out) > 0 && out[len(out)-1] != '-' {
				out = append(out, '-')
			}
		}
	}
	// Trim leading/trailing dashes/dots/underscores.
	start := 0
	for start < len(out) && isSep(out[start]) {
		start++
	}
	end := len(out)
	for end > start && isSep(out[end-1]) {
		end--
	}
	out = out[start:end]
	if len(out) > 32 {
		out = out[:32]
		// Re-trim trailing separators in case the cap landed on one.
		for len(out) > 0 && isSep(out[len(out)-1]) {
			out = out[:len(out)-1]
		}
	}
	return string(out)
}

func isSep(c byte) bool {
	return c == '-' || c == '.' || c == '_'
}

// localPart returns the substring of email before '@'. Returns
// the whole input when no '@' is present (already a bare handle).
func localPart(email string) string {
	if i := strings.IndexByte(email, '@'); i >= 0 {
		return email[:i]
	}
	return email
}

// itoa is a small helper to avoid the strconv import for one
// thing. Positive ints only.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
