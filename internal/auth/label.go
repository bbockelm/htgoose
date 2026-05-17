package auth

import "strings"

// FormatUserLabel renders a user for display in operator-facing
// UIs. The shape is always "Display Name (username)" so a screen
// listing users with the same first name (or a deliberately
// misleading display_name) still surfaces the unique handle the
// authorization decisions are about.
//
// Falls back gracefully for ill-populated rows:
//
//   - both set         → "Alice Smith (alice)"
//   - only display     → "Alice Smith"
//   - only username    → "alice"
//   - both empty       → "(unknown user)"
//
// The frontend has a sibling helper in TypeScript so the same
// rule applies before and after JSON serialisation.
func FormatUserLabel(u *User) string {
	if u == nil {
		return "(unknown user)"
	}
	display := strings.TrimSpace(u.DisplayName)
	uname := strings.TrimSpace(u.Username)
	switch {
	case display != "" && uname != "":
		return display + " (" + uname + ")"
	case display != "":
		return display
	case uname != "":
		return uname
	default:
		return "(unknown user)"
	}
}

// FormatUserLabelFields is the bare-fields form used by JSON
// shapes (admin endpoints serialise users into ad-hoc shapes;
// rather than always thread a *User, we let callers pass the
// pieces directly).
func FormatUserLabelFields(displayName, username string) string {
	return FormatUserLabel(&User{
		DisplayName: displayName,
		Username:    username,
	})
}
