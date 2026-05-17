package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/bbockelm/htgoose/internal/auth"
)

// ---- /me ------------------------------------------------------------

// meResponse is the JSON the SPA's profile page consumes. Includes
// identity (UUID + immutable username + mutable display name),
// linked OIDC subjects (for "I'm logged in via …" rendering),
// effective roles (the union of direct and group-inherited),
// and group memberships (so the profile page can render
// "Member of: …").
type meResponse struct {
	Authenticated bool                  `json:"authenticated"`
	ID            string                `json:"id,omitempty"`
	Username      string                `json:"username,omitempty"`
	DisplayName   string                `json:"display_name,omitempty"`
	Label         string                `json:"label,omitempty"` // "Display Name (username)"
	Email         string                `json:"email,omitempty"`
	Status        string                `json:"status,omitempty"`
	LastLogin     *time.Time            `json:"last_login,omitempty"`
	CreatedAt     time.Time             `json:"created_at,omitempty"`
	UpdatedAt     time.Time             `json:"updated_at,omitempty"`
	Roles         []string              `json:"roles,omitempty"`
	Identities    []meIdentity          `json:"identities,omitempty"`
	Groups        []meGroupMembership   `json:"groups,omitempty"`
	// Capability flags — pre-computed so the SPA can hide/show
	// admin nav items without a second round-trip.
	CanManageUsers bool `json:"can_manage_users"`
	IsAdmin        bool `json:"is_admin"`
}

type meIdentity struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
	IDPName string `json:"idp_name,omitempty"`
}

type meGroupMembership struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"display_name,omitempty"`
	Role        string `json:"role"`
}

// handleMe is the canonical "who am I" endpoint, replacing the
// stripped-down /whoami that's been around since day one. SPAs
// should call this on bootstrap.
func (a *API) handleMe(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u, _ := auth.UserFrom(ctx)
	if u == nil || a.Auth == nil {
		writeJSON(w, http.StatusOK, meResponse{Authenticated: false})
		return
	}
	// Re-read the user so we get the canonical fields (the ctx
	// copy may have been built before a rename).
	full, err := a.Auth.GetUser(ctx, u.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load user: "+err.Error())
		return
	}
	roles, err := a.Auth.EffectiveRoles(ctx, u.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load roles: "+err.Error())
		return
	}
	idents, err := a.Auth.ListIdentitiesForUser(ctx, u.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load identities: "+err.Error())
		return
	}
	groups, err := a.Auth.ListUserGroupsForUser(ctx, u.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load groups: "+err.Error())
		return
	}
	canManage, _ := a.Auth.CanManageUsers(ctx, u.ID)
	isAdmin, _ := a.Auth.IsAdmin(ctx, u.ID)

	resp := meResponse{
		Authenticated:  true,
		ID:             full.ID,
		Username:       full.Username,
		DisplayName:    full.DisplayName,
		Label:          auth.FormatUserLabel(full),
		Email:          full.Email,
		Status:         full.Status,
		LastLogin:      full.LastLogin,
		CreatedAt:      full.CreatedAt,
		UpdatedAt:      full.UpdatedAt,
		Roles:          roles,
		CanManageUsers: canManage,
		IsAdmin:        isAdmin,
	}
	for _, id := range idents {
		resp.Identities = append(resp.Identities, meIdentity{
			Issuer: id.Issuer, Subject: id.Subject, IDPName: id.IDPName,
		})
	}
	for _, g := range groups {
		role := auth.GroupRoleMember
		if g.OwnerID == u.ID {
			role = "owner"
		} else if mr, err := a.Auth.GetUserGroupMemberRole(ctx, g.ID, u.ID); err == nil && mr != "" {
			role = mr
		}
		resp.Groups = append(resp.Groups, meGroupMembership{
			ID: g.ID, Name: g.Name, DisplayName: g.DisplayName, Role: role,
		})
	}
	writeJSON(w, http.StatusOK, resp)
}

// ---- /admin/* gate ---------------------------------------------------

// requireUserAdmin is the chi middleware for the admin user/group
// surface. Lets RoleAdmin and RoleUserAdmin through; 403s otherwise.
// Authentication itself is handled by the parent server's session
// middleware — we only check effective roles here.
func (a *API) requireUserAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, _ := auth.UserFrom(r.Context())
		if u == nil {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		ok, err := a.Auth.CanManageUsers(r.Context(), u.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !ok {
			writeError(w, http.StatusForbidden, "user_admin or admin role required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---- /admin/users ----------------------------------------------------

type adminUserResponse struct {
	ID          string     `json:"id"`
	Username    string     `json:"username"`
	DisplayName string     `json:"display_name"`
	Label       string     `json:"label"`
	Email       string     `json:"email"`
	Status      string     `json:"status"`
	LastLogin   *time.Time `json:"last_login,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	Roles       []string   `json:"roles"`
}

func userToAdminResp(u *auth.User, roles []string) adminUserResponse {
	return adminUserResponse{
		ID: u.ID, Username: u.Username,
		DisplayName: u.DisplayName,
		Label:       auth.FormatUserLabel(u),
		Email:       u.Email, Status: u.Status,
		LastLogin: u.LastLogin,
		CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt,
		Roles: roles,
	}
}

// handleAdminListRoles returns the role universe — built-in roles
// plus any custom role already in use. Feeds the admin pane's role
// picker so operators choose from a list rather than free-typing.
func (a *API) handleAdminListRoles(w http.ResponseWriter, r *http.Request) {
	roles, err := a.Auth.KnownRoles(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"roles": roles})
}

func (a *API) handleAdminListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := a.Auth.ListUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]adminUserResponse, 0, len(users))
	for _, u := range users {
		roles, _ := a.Auth.EffectiveRoles(r.Context(), u.ID)
		out = append(out, userToAdminResp(u, roles))
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

type renameBody struct {
	Username string `json:"username"`
}

func (a *API) handleAdminRenameUser(w http.ResponseWriter, r *http.Request) {
	var body renameBody
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	if body.Username == "" {
		writeError(w, http.StatusBadRequest, "username required")
		return
	}
	if err := a.Auth.AdminSetUsername(r.Context(),
		chi.URLParam(r, "id"), body.Username); err != nil {
		if errors.Is(err, auth.ErrNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request) {
	if err := a.Auth.SoftDeleteUser(r.Context(),
		chi.URLParam(r, "id")); err != nil {
		if errors.Is(err, auth.ErrNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type roleBody struct {
	Role string `json:"role"`
}

// handleAdminGrantRole adds a role to a user. Enforces the
// user_admin restriction: only RoleAdmin can grant RoleAdmin.
func (a *API) handleAdminGrantRole(w http.ResponseWriter, r *http.Request) {
	var body roleBody
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	if body.Role == "" {
		writeError(w, http.StatusBadRequest, "role required")
		return
	}
	caller, _ := auth.UserFrom(r.Context())
	ok, err := a.Auth.CanGrantRole(r.Context(), caller.ID, body.Role)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusForbidden,
			"you cannot grant the "+body.Role+" role")
		return
	}
	if err := a.Auth.AddRole(r.Context(),
		chi.URLParam(r, "id"), body.Role); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) handleAdminRevokeRole(w http.ResponseWriter, r *http.Request) {
	role := chi.URLParam(r, "role")
	// Revoking RoleAdmin should require RoleAdmin too — same
	// asymmetry as grant. Without this a user_admin could demote
	// the only admin and lock the system.
	caller, _ := auth.UserFrom(r.Context())
	if ok, err := a.Auth.CanGrantRole(r.Context(), caller.ID, role); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	} else if !ok {
		writeError(w, http.StatusForbidden,
			"you cannot revoke the "+role+" role")
		return
	}
	if err := a.Auth.RemoveRole(r.Context(),
		chi.URLParam(r, "id"), role); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- /admin/user-groups ---------------------------------------------

type adminGroupResponse struct {
	ID          string                  `json:"id"`
	Name        string                  `json:"name"`
	DisplayName string                  `json:"display_name"`
	Description string                  `json:"description"`
	OwnerID     string                  `json:"owner_id"`
	OwnerLabel  string                  `json:"owner_label,omitempty"`
	CreatedAt   time.Time               `json:"created_at"`
	UpdatedAt   time.Time               `json:"updated_at"`
	Protected   bool                    `json:"protected"`
	Roles       []string                `json:"roles"`
	Members     []adminGroupMemberEntry `json:"members,omitempty"`
}

type adminGroupMemberEntry struct {
	UserID      string `json:"user_id"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	Label       string `json:"label"`
	Role        string `json:"role"`
}

func (a *API) handleAdminListGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := a.Auth.ListAllUserGroups(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]adminGroupResponse, 0, len(groups))
	for _, g := range groups {
		entry, err := a.buildAdminGroupResp(r, g, false)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		out = append(out, entry)
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": out})
}

func (a *API) handleAdminGetGroup(w http.ResponseWriter, r *http.Request) {
	g, err := a.Auth.GetUserGroup(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		if errors.Is(err, auth.ErrNotFound) {
			writeError(w, http.StatusNotFound, "group not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	entry, err := a.buildAdminGroupResp(r, g, true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, entry)
}

func (a *API) buildAdminGroupResp(r *http.Request, g *auth.UserGroup, withMembers bool) (adminGroupResponse, error) {
	resp := adminGroupResponse{
		ID: g.ID, Name: g.Name,
		DisplayName: g.DisplayName, Description: g.Description,
		OwnerID:   g.OwnerID,
		CreatedAt: g.CreatedAt, UpdatedAt: g.UpdatedAt,
	}
	if owner, err := a.Auth.GetUser(r.Context(), g.OwnerID); err == nil {
		resp.OwnerLabel = auth.FormatUserLabel(owner)
	}
	roles, _ := a.Auth.UserGroupRoles(r.Context(), g.ID)
	resp.Roles = roles
	if prot, err := a.Auth.UserGroupIsProtected(r.Context(), g.ID); err == nil {
		resp.Protected = prot
	}
	if withMembers {
		members, err := a.Auth.ListUserGroupMembers(r.Context(), g.ID)
		if err != nil {
			return resp, err
		}
		for _, m := range members {
			resp.Members = append(resp.Members, adminGroupMemberEntry{
				UserID: m.UserID, Username: m.Username,
				DisplayName: m.DisplayName,
				Label:       auth.FormatUserLabelFields(m.DisplayName, m.Username),
				Role:        m.Role,
			})
		}
	}
	return resp, nil
}

type createGroupBody struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Description string `json:"description"`
}

func (a *API) handleAdminCreateGroup(w http.ResponseWriter, r *http.Request) {
	var body createGroupBody
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		writeError(w, http.StatusBadRequest, "name required")
		return
	}
	caller, _ := auth.UserFrom(r.Context())
	g := &auth.UserGroup{
		Name: body.Name, DisplayName: body.DisplayName,
		Description: body.Description, OwnerID: caller.ID,
	}
	if err := a.Auth.CreateUserGroup(r.Context(), g); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	entry, _ := a.buildAdminGroupResp(r, g, true)
	writeJSON(w, http.StatusCreated, entry)
}

func (a *API) handleAdminDeleteGroup(w http.ResponseWriter, r *http.Request) {
	gid := chi.URLParam(r, "id")
	if err := a.requireGroupManage(r, gid); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	if err := a.Auth.SoftDeleteUserGroup(r.Context(), gid); err != nil {
		if errors.Is(err, auth.ErrNotFound) {
			writeError(w, http.StatusNotFound, "group not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// requireGroupManage is the per-route guard for endpoints that
// mutate a specific group. Returns nil when the caller may
// manage the group, an error message otherwise (the caller
// converts to a 403). Encapsulates the user_admin "protected
// group" restriction.
func (a *API) requireGroupManage(r *http.Request, groupID string) error {
	caller, _ := auth.UserFrom(r.Context())
	if caller == nil {
		return errors.New("authentication required")
	}
	ok, err := a.Auth.CanManageGroup(r.Context(), caller.ID, groupID)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("you cannot manage this group (it carries the admin role; only a full admin may touch it)")
	}
	return nil
}

type addMemberBody struct {
	UserID string `json:"user_id"`
	Role   string `json:"role"` // "member" or "admin"
}

func (a *API) handleAdminAddMember(w http.ResponseWriter, r *http.Request) {
	gid := chi.URLParam(r, "id")
	if err := a.requireGroupManage(r, gid); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	var body addMemberBody
	if err := readJSON(r, &body); err != nil || body.UserID == "" {
		writeError(w, http.StatusBadRequest, "user_id required")
		return
	}
	caller, _ := auth.UserFrom(r.Context())
	if err := a.Auth.AddUserGroupMember(r.Context(),
		gid, body.UserID, body.Role, caller.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) handleAdminRemoveMember(w http.ResponseWriter, r *http.Request) {
	gid := chi.URLParam(r, "id")
	if err := a.requireGroupManage(r, gid); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	if err := a.Auth.RemoveUserGroupMember(r.Context(),
		gid, chi.URLParam(r, "userID")); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) handleAdminAttachGroupRole(w http.ResponseWriter, r *http.Request) {
	gid := chi.URLParam(r, "id")
	if err := a.requireGroupManage(r, gid); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	var body roleBody
	if err := readJSON(r, &body); err != nil || body.Role == "" {
		writeError(w, http.StatusBadRequest, "role required")
		return
	}
	caller, _ := auth.UserFrom(r.Context())
	if ok, err := a.Auth.CanGrantRole(r.Context(), caller.ID, body.Role); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	} else if !ok {
		writeError(w, http.StatusForbidden,
			"you cannot grant the "+body.Role+" role")
		return
	}
	if err := a.Auth.AddUserGroupRole(r.Context(), gid, body.Role); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) handleAdminDetachGroupRole(w http.ResponseWriter, r *http.Request) {
	gid := chi.URLParam(r, "id")
	role := chi.URLParam(r, "role")
	if err := a.requireGroupManage(r, gid); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	caller, _ := auth.UserFrom(r.Context())
	if ok, err := a.Auth.CanGrantRole(r.Context(), caller.ID, role); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	} else if !ok {
		writeError(w, http.StatusForbidden,
			"you cannot detach the "+role+" role")
		return
	}
	if err := a.Auth.RemoveUserGroupRole(r.Context(), gid, role); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type mintInviteBody struct {
	Email              string `json:"email"`
	Role               string `json:"role"`
	AllowsRegistration bool   `json:"allows_registration"`
	TTLHours           int    `json:"ttl_hours"`
}

type mintInviteResponse struct {
	ID        string    `json:"id"`
	URL       string    `json:"url"` // returned exactly once
	Role      string    `json:"role"`
	Email     string    `json:"email,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (a *API) handleAdminMintInvite(w http.ResponseWriter, r *http.Request) {
	gid := chi.URLParam(r, "id")
	if err := a.requireGroupManage(r, gid); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	var body mintInviteBody
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	caller, _ := auth.UserFrom(r.Context())
	inv := &auth.UserGroupInvite{
		UserGroupID:        gid,
		InvitedBy:          caller.ID,
		Email:              body.Email,
		Role:               body.Role,
		AllowsRegistration: body.AllowsRegistration,
	}
	ttl := time.Duration(body.TTLHours) * time.Hour
	if err := a.Auth.MintUserGroupInvite(r.Context(), inv, ttl); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// The /invite-accept page consumes the token and POSTs to
	// /invites/accept; we hand the caller the URL ready to share.
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	url := scheme + "://" + r.Host + "/invite/accept?token=" + inv.Token
	writeJSON(w, http.StatusCreated, mintInviteResponse{
		ID: inv.ID, URL: url, Role: inv.Role,
		Email: inv.Email, ExpiresAt: inv.ExpiresAt,
	})
}

type acceptInviteBody struct {
	Token string `json:"token"`
}

// handleAcceptInvite is the public-but-authenticated endpoint
// the SPA hits when an operator follows an invite link and is
// already logged in. NOT mounted under /admin; lives at
// /invites/accept so any logged-in user can claim an invite
// addressed to them.
func (a *API) handleAcceptInvite(w http.ResponseWriter, r *http.Request) {
	u, _ := auth.UserFrom(r.Context())
	if u == nil {
		writeError(w, http.StatusUnauthorized, "sign in to accept an invite")
		return
	}
	var body acceptInviteBody
	if err := readJSON(r, &body); err != nil || body.Token == "" {
		writeError(w, http.StatusBadRequest, "token required")
		return
	}
	gid, err := a.Auth.AcceptUserGroupInvite(r.Context(), body.Token, u.ID, u.Email)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"group_id": gid})
}

// handlePeekInvite returns the invite's group metadata (without
// the token) so the SPA's accept page can render "Join the
// 'Platform' team?" before the operator confirms.
func (a *API) handlePeekInvite(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if token == "" {
		writeError(w, http.StatusBadRequest, "token required")
		return
	}
	inv, err := a.Auth.PeekUserGroupInviteByToken(r.Context(), token)
	if err != nil {
		writeError(w, http.StatusNotFound, "invite not found")
		return
	}
	g, err := a.Auth.GetUserGroup(r.Context(), inv.UserGroupID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	status := "pending"
	switch {
	case inv.Used:
		status = "used"
	case time.Now().After(inv.ExpiresAt):
		status = "expired"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":       status,
		"group_id":     g.ID,
		"group_name":   g.Name,
		"display_name": g.DisplayName,
		"role":         inv.Role,
		"email_pin":    inv.Email,
		"expires_at":   inv.ExpiresAt,
	})
}
