package auth

import "time"

// UserGroup is the access-control / membership concept. NOT to be
// confused with the GlideinWMS-frontend "groups" table in
// internal/groups (those bundle schedds + factories for
// pressure→glidein matching). User groups are about who-can-see
// and who-shares-roles-with-whom.
//
// The owner always has effective admin rights on the group,
// regardless of what user_group_members.role says for their row.
// Permissions code consults UserIsGroupAdmin which treats owner
// + admin-role member identically.
type UserGroup struct {
	ID          string
	Name        string // URL-safe slug, unique
	DisplayName string
	Description string
	OwnerID     string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// UserGroupMember links a user to a user group. Role is "member"
// (default — visibility only) or "admin" (can invite, manage
// members, attach group-level roles).
type UserGroupMember struct {
	UserGroupID string
	UserID      string
	Role        string
	// AddedBy is the inviting user. Empty for the owner's own
	// initial seed row (the store inserts it without an inviter).
	AddedBy   string
	CreatedAt time.Time
	// Display fields populated by the list/get queries when the
	// user table is joined. Not persisted on the member row itself.
	Username    string
	DisplayName string
	Email       string
}

// UserGroupMemberRole values.
const (
	GroupRoleMember = "member"
	GroupRoleAdmin  = "admin"
)

// UserGroupInvite is a one-time-use URL token that lets the
// inviter share access to a group. The raw token never lives at
// rest — only its SHA-256. The inviter sees the token exactly
// once at mint time, embedded in a URL.
//
// Set AllowsRegistration=true to let a brand-new operator follow
// the link, complete OIDC signup, and land in the group on first
// login. Set it false to require the invitee to already have an
// account.
type UserGroupInvite struct {
	ID                 string
	UserGroupID        string
	TokenHash          string
	InvitedBy          string
	Email              string // optional — empty means any invitee may accept
	Role               string
	AllowsRegistration bool
	Used               bool
	UsedBy             string // empty until accepted
	ExpiresAt          time.Time
	CreatedAt          time.Time

	// Token is populated only at mint time; never returned from
	// reads. Surfaces the raw token to the inviter so they can
	// build the invite URL.
	Token string
}
