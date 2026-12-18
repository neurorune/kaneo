package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/neurorune/kaneo/internal/httpx"
)

// defaultRolePayloads mirrors packages/permissions defaultRolePayloads.
var defaultRolePayloads = map[string]map[string][]string{
	"viewer": {
		"organization": {},
		"member":       {},
		"invitation":   {},
		"team":         {},
		"ac":           {"read"},
		"project":      {"read"},
		"task":         {"read"},
		"label":        {"read"},
		"workspace":    {"read"},
	},
	"member": {
		"organization": {},
		"member":       {},
		"invitation":   {},
		"team":         {},
		"ac":           {"read"},
		"project":      {"create", "read"},
		"task":         {"create", "read", "update"},
		"label":        {"create", "read", "update", "delete"},
		"workspace":    {"read"},
	},
	"admin": {
		"organization": {"update"},
		"member":       {"create", "update", "delete"},
		"invitation":   {"create", "cancel"},
		"team":         {"create", "update", "delete"},
		"ac":           {"create", "read", "update", "delete"},
		"project":      {"create", "read", "update", "delete", "share"},
		"task":         {"create", "read", "update", "delete", "assign"},
		"label":        {"create", "read", "update", "delete"},
		"workspace":    {"read", "update", "manage_settings"},
	},
}

func (s *Server) seedWorkspaceRoles(ctx context.Context, workspaceID string) {
	for _, name := range []string{"viewer", "member", "admin"} {
		payload, _ := json.Marshal(defaultRolePayloads[name])
		_, _ = s.Pool.Exec(ctx, `insert into workspace_role (id, workspace_id, role, permission, created_at, updated_at)
			values($1,$2,$3,$4,now(),now()) on conflict (id) do nothing`, newID(), workspaceID, name, string(payload))
	}
}

// SeedDefaultRoles backfills role rows for workspaces created before the
// dynamic access-control switch, and ensures the instance settings row exists.
func (s *Server) SeedDefaults(ctx context.Context) error {
	rows, err := s.query(ctx, `select w.id from workspace w
		left join workspace_role r on r.workspace_id=w.id and r.role='member'
		where r.id is null`)
	if err != nil {
		return err
	}
	for _, row := range rows {
		s.seedWorkspaceRoles(ctx, str(row, "id"))
	}
	_, err = s.Pool.Exec(ctx, `insert into instance_settings (id) values('instance') on conflict (id) do nothing`)
	return err
}

func (s *Server) storedInstanceSettings(ctx context.Context) (map[string]any, error) {
	return s.queryOne(ctx, `select * from instance_settings where id='instance'`)
}

// instanceSettings returns the stored settings with environment overrides
// applied, mirroring upstream resolveInstanceSettings: a DISABLE_* variable
// set to true wins over the database.
func (s *Server) instanceSettings(ctx context.Context) map[string]any {
	row, err := s.storedInstanceSettings(ctx)
	if err != nil {
		row = map[string]any{
			"instanceName":                nil,
			"registrationEnabled":         true,
			"passwordRegistrationEnabled": true,
			"requireEmailVerification":    false,
			"workspaceCreationRestricted": false,
			"defaultRoleId":               nil,
			"disabledIntegrations":        "[]",
		}
	}
	if s.Cfg.DisableRegistration {
		row["registrationEnabled"] = false
	}
	if s.Cfg.DisablePasswordRegistration {
		row["passwordRegistrationEnabled"] = false
	}
	if s.Cfg.DisableWorkspaceCreation {
		row["workspaceCreationRestricted"] = true
	}
	return row
}

// lockedByEnv lists the admin settings an environment variable forces.
func (s *Server) lockedByEnv() []string {
	locked := []string{}
	if s.Cfg.DisableRegistration {
		locked = append(locked, "registrationEnabled")
	}
	if s.Cfg.DisablePasswordRegistration {
		locked = append(locked, "passwordRegistrationEnabled")
	}
	if s.Cfg.DisableWorkspaceCreation {
		locked = append(locked, "workspaceCreationRestricted")
	}
	return locked
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	st := s.instanceSettings(r.Context())
	name := str(st, "instanceName")
	if name == "" {
		name = "Kaneo"
	}
	registration := boolean(st, "registrationEnabled")
	passwordRegistration := boolean(st, "passwordRegistrationEnabled")
	workspaceCreationRestricted := boolean(st, "workspaceCreationRestricted")
	disabled := stringSlice(st, "disabledIntegrations")
	httpx.WriteJSON(w, 200, map[string]any{
		"isCloud":                         s.Cfg.IsCloud,
		"instanceName":                    name,
		"disableRegistration":             !registration,
		"disablePasswordRegistration":     !passwordRegistration,
		"disableEmailOtpSignIn":           !s.Cfg.HasSMTP() || s.Cfg.DisableEmailOTPSignIn,
		"disableWorkspaceCreation":        workspaceCreationRestricted,
		"disabledIntegrations":            disabled,
		"isDemoMode":                      s.Cfg.DemoMode,
		"hasSmtp":                         s.Cfg.HasSMTP(),
		"hasImageUploads":                 true,
		"hasGithubSignIn":                 s.Cfg.GithubOAuthClientID != "",
		"hasGoogleSignIn":                 s.Cfg.GoogleClientID != "" && s.Cfg.GoogleClientSecret != "",
		"hasDiscordSignIn":                s.Cfg.DiscordClientID != "" && s.Cfg.DiscordClientSecret != "",
		"hasCustomOAuth":                  false,
		"hasGuestAccess":                  !s.Cfg.DisableGuestAccess && !s.Cfg.DisableLoginForm && registration && passwordRegistration,
		"disableLoginForm":                s.Cfg.DisableLoginForm,
		"customOAuthName":                 nil,
		"customOAuthAutoLogin":            false,
		"customOAuthLogoutUrl":            nil,
		"customOAuthManagedProfileFields": []string{},
		"customOAuthAccountUrl":           nil,
		"billingEnabled":                  false,
	})
}

func (s *Server) handleListWorkspaces(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	rows, err := s.query(r.Context(), `select w.*, m.role from workspace w
		join workspace_member m on m.workspace_id=w.id
		where m.user_id=$1 and w.archived_at is null order by w.name`, u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, workspaceJSON(row))
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleGetWorkspace(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	wsID := param(r, "workspaceId")
	role, ws, err := s.requireWorkspaceMembership(r.Context(), wsID, u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if ws["archivedAt"] != nil && !strings.Contains(role, "owner") && !strings.Contains(role, "admin") {
		httpx.WriteJSON(w, 403, httpx.NewError(403, "Workspace is archived").WithCode("WORKSPACE_ARCHIVED"))
		return
	}
	ws["role"] = role
	httpx.WriteJSON(w, 200, workspaceJSON(ws))
}

var capabilityBundles = map[string]map[string][]string{
	"manageProjects":  {"project": {"create", "update", "delete"}},
	"createProjects":  {"project": {"create"}},
	"updateProjects":  {"project": {"update"}},
	"shareProjects":   {"project": {"share"}},
	"deleteProjects":  {"project": {"delete"}},
	"updateTasks":     {"task": {"update"}},
	"createTasks":     {"task": {"create"}},
	"deleteTasks":     {"task": {"delete"}},
	"assignTasks":     {"task": {"assign"}},
	"createLabels":    {"label": {"create"}},
	"updateLabels":    {"label": {"update"}},
	"deleteLabels":    {"label": {"delete"}},
	"manageWorkspace": {"workspace": {"update", "manage_settings"}},
	"manageSettings":  {"workspace": {"manage_settings"}},
	"deleteWorkspace": {"workspace": {"delete"}},
	"inviteUsers":     {"invitation": {"create"}},
	"manageTeam":      {"member": {"update", "delete"}},
	"updateMembers":   {"member": {"update"}},
	"removeMembers":   {"member": {"delete"}},
}

func (s *Server) handleCapabilities(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	wsID := param(r, "workspaceId")
	if _, _, err := s.requireWorkspaceMembership(r.Context(), wsID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := map[string]bool{}
	for name, bundle := range capabilityBundles {
		ok := true
		for resource, actions := range bundle {
			for _, action := range actions {
				if !s.hasPermission(r.Context(), wsID, u.ID, resource, action) {
					ok = false
				}
			}
		}
		out[name] = ok
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleWorkspaceMembers(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	wsID := param(r, "workspaceId")
	if _, _, err := s.requireWorkspaceMembership(r.Context(), wsID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	projectID := r.URL.Query().Get("projectId")
	query := `select u.id, u.name, u.email, u.image, m.role from workspace_member m
		join "user" u on u.id=m.user_id where m.workspace_id=$1`
	args := []any{wsID}
	if projectID != "" {
		query += ` and (m.user_id in (select user_id from workspace_member_access where workspace_id=$1 and project_access='all')
			or not exists (select 1 from workspace_member_access a where a.workspace_id=$1 and a.user_id=m.user_id)
			or m.user_id in (select user_id from workspace_member_project where workspace_id=$1 and project_id=$2))`
		args = append(args, projectID)
	}
	query += ` order by u.name`
	rows, err := s.query(r.Context(), query, args...)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, 200, obj(rows))
}

// memberProjectAccess reads a member's effective project access rule.
func (s *Server) memberProjectAccess(ctx context.Context, wsID, userID string) (string, []string) {
	ids := []string{}
	row, err := s.queryOne(ctx, `select project_access from workspace_member_access where workspace_id=$1 and user_id=$2`, wsID, userID)
	if err != nil || str(row, "projectAccess") != "selected" {
		return "all", ids
	}
	rows, _ := s.query(ctx, `select project_id from workspace_member_project where workspace_id=$1 and user_id=$2`, wsID, userID)
	for _, r := range rows {
		ids = append(ids, str(r, "projectId"))
	}
	return "selected", uniqueStrings(ids)
}

// projectAccessRestricted reports whether userID is actually limited to
// selected projects. Owners and instance admins always see every project.
func (s *Server) projectAccessRestricted(ctx context.Context, wsID, userID string) bool {
	var role string
	_ = s.Pool.QueryRow(ctx, `select coalesce(role,'') from workspace_member where workspace_id=$1 and user_id=$2`, wsID, userID).Scan(&role)
	if roleListContains(role, "owner") || s.isInstanceAdmin(ctx, userID) {
		return false
	}
	mode, _ := s.memberProjectAccess(ctx, wsID, userID)
	return mode == "selected"
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range in {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func (s *Server) handleWorkspaceProjectAccess(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	wsID := param(r, "workspaceId")
	if _, _, err := s.requireWorkspaceMembership(r.Context(), wsID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if !s.hasPermission(r.Context(), wsID, u.ID, "member", "update") {
		httpx.WriteError(w, httpx.Forbidden("Missing permission"))
		return
	}
	rows, err := s.query(r.Context(), `select user_id, project_access from workspace_member_access
		where workspace_id=$1 and project_access='selected' order by user_id`, wsID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	viewerRestricted := s.projectAccessRestricted(r.Context(), wsID, u.ID)
	viewerMode, viewerIDs := "all", []string{}
	if viewerRestricted {
		viewerMode, viewerIDs = s.memberProjectAccess(r.Context(), wsID, u.ID)
	}
	allowed := map[string]bool{}
	for _, id := range viewerIDs {
		allowed[id] = true
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		userID := str(row, "userId")
		_, ids := s.memberProjectAccess(r.Context(), wsID, userID)
		if viewerRestricted && viewerMode == "selected" {
			filtered := []string{}
			for _, id := range ids {
				if allowed[id] {
					filtered = append(filtered, id)
				}
			}
			ids = filtered
		}
		out = append(out, map[string]any{"userId": userID, "projectAccess": "selected", "projectIds": ids})
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleMyProjectAccess(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	wsID := param(r, "workspaceId")
	if _, _, err := s.requireWorkspaceMembership(r.Context(), wsID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if !s.projectAccessRestricted(r.Context(), wsID, u.ID) {
		httpx.WriteJSON(w, 200, map[string]any{"userId": u.ID, "projectAccess": "all", "projectIds": []string{}})
		return
	}
	mode, ids := s.memberProjectAccess(r.Context(), wsID, u.ID)
	httpx.WriteJSON(w, 200, map[string]any{"userId": u.ID, "projectAccess": mode, "projectIds": ids})
}

func (s *Server) handleUpdateMemberProjectAccess(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	wsID := param(r, "workspaceId")
	target := param(r, "userId")
	if _, _, err := s.requireWorkspaceMembership(r.Context(), wsID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if !s.hasPermission(r.Context(), wsID, u.ID, "member", "update") {
		httpx.WriteError(w, httpx.Forbidden("Missing permission"))
		return
	}
	if target == u.ID {
		httpx.WriteError(w, httpx.Forbidden("You can't change your own project access"))
		return
	}
	var body struct {
		ProjectAccess string   `json:"projectAccess"`
		ProjectIDs    []string `json:"projectIds"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if body.ProjectAccess == "" {
		body.ProjectAccess = "all"
	}
	if body.ProjectAccess != "all" && body.ProjectAccess != "selected" {
		httpx.WriteError(w, httpx.BadRequest(`Project access must be "all" or "selected"`))
		return
	}
	var targetRole string
	if err := s.Pool.QueryRow(r.Context(), `select coalesce(role,'') from workspace_member where workspace_id=$1 and user_id=$2`, wsID, target).Scan(&targetRole); err != nil {
		httpx.WriteError(w, httpx.NotFound("Member not found"))
		return
	}
	ctx := r.Context()
	if body.ProjectAccess == "selected" && roleListContains(targetRole, "owner") {
		httpx.WriteError(w, httpx.BadRequest("Owners always have access to every project"))
		return
	}
	actorRestricted := s.projectAccessRestricted(ctx, wsID, u.ID)
	if body.ProjectAccess == "all" && actorRestricted {
		httpx.WriteError(w, httpx.Forbidden("You can only give access to projects you can access yourself"))
		return
	}
	projectIDs := uniqueStrings(body.ProjectIDs)
	if body.ProjectAccess == "selected" {
		known := map[string]bool{}
		rows, _ := s.query(ctx, `select id from project where workspace_id=$1`, wsID)
		for _, row := range rows {
			known[str(row, "id")] = true
		}
		for _, id := range projectIDs {
			if !known[id] {
				httpx.WriteError(w, httpx.BadRequest("Some selected projects don't belong to this workspace"))
				return
			}
		}
		if actorRestricted {
			_, allowedIDs := s.memberProjectAccess(ctx, wsID, u.ID)
			allowed := map[string]bool{}
			for _, id := range allowedIDs {
				allowed[id] = true
			}
			for _, id := range projectIDs {
				if !allowed[id] {
					httpx.WriteError(w, httpx.Forbidden("You can only give access to projects you can access yourself"))
					return
				}
			}
		}
	}
	if body.ProjectAccess == "all" {
		_, _ = s.Pool.Exec(ctx, `delete from workspace_member_access where workspace_id=$1 and user_id=$2`, wsID, target)
		_, _ = s.Pool.Exec(ctx, `delete from workspace_member_project where workspace_id=$1 and user_id=$2`, wsID, target)
	} else {
		_, _ = s.Pool.Exec(ctx, `insert into workspace_member_access (id, workspace_id, user_id, project_access, created_at, updated_at)
			values($1,$2,$3,'selected',now(),now())
			on conflict (user_id, workspace_id) do update set project_access='selected', updated_at=now()`, newID(), wsID, target)
		_, _ = s.Pool.Exec(ctx, `delete from workspace_member_project where workspace_id=$1 and user_id=$2`, wsID, target)
		for _, pid := range projectIDs {
			_, _ = s.Pool.Exec(ctx, `insert into workspace_member_project (id, workspace_id, user_id, project_id, created_at) values($1,$2,$3,$4,now())`, newID(), wsID, target, pid)
		}
	}
	responseIDs := []string{}
	if body.ProjectAccess == "selected" {
		responseIDs = projectIDs
	}
	httpx.WriteJSON(w, 200, map[string]any{"userId": target, "projectAccess": body.ProjectAccess, "projectIds": responseIDs})
}
