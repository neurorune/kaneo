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

func (s *Server) instanceSettings(ctx context.Context) map[string]any {
	row, err := s.queryOne(ctx, `select * from instance_settings where id='instance'`)
	if err != nil {
		return map[string]any{
			"instanceName":                "Kaneo",
			"registrationEnabled":         true,
			"passwordRegistrationEnabled": true,
			"requireEmailVerification":    false,
			"workspaceCreationRestricted": false,
			"disabledIntegrations":        []string{},
		}
	}
	return row
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	st := s.instanceSettings(r.Context())
	name := str(st, "instanceName")
	if name == "" {
		name = "Kaneo"
	}
	registration := boolean(st, "registrationEnabled")
	passwordRegistration := boolean(st, "passwordRegistrationEnabled")
	disabled := []string{}
	if raw := str(st, "disabledIntegrations"); raw != "" {
		if err := json.Unmarshal([]byte(raw), &disabled); err != nil {
			disabled = strings.Fields(raw)
		}
	}
	httpx.WriteJSON(w, 200, map[string]any{
		"isCloud":                         s.Cfg.IsCloud,
		"instanceName":                    name,
		"disableRegistration":             !registration,
		"disablePasswordRegistration":     !passwordRegistration,
		"disableEmailOtpSignIn":           !s.Cfg.HasSMTP() || s.Cfg.DisableEmailOTPSignIn,
		"disableWorkspaceCreation":        boolean(st, "workspaceCreationRestricted"),
		"disabledIntegrations":            disabled,
		"isDemoMode":                      false,
		"hasSmtp":                         s.Cfg.HasSMTP(),
		"hasImageUploads":                 true,
		"hasGithubSignIn":                 s.Cfg.GithubOAuthClientID != "",
		"hasGoogleSignIn":                 s.Cfg.GoogleClientID != "" && s.Cfg.GoogleClientSecret != "",
		"hasDiscordSignIn":                s.Cfg.DiscordClientID != "" && s.Cfg.DiscordClientSecret != "",
		"hasCustomOAuth":                  false,
		"hasGuestAccess":                  !s.Cfg.DisableGuestAccess && registration && passwordRegistration,
		"disableLoginForm":                false,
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

func (s *Server) handleWorkspaceProjectAccess(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	wsID := param(r, "workspaceId")
	if _, _, err := s.requireWorkspaceMembership(r.Context(), wsID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	rows, err := s.query(r.Context(), `select a.user_id, a.project_access,
		coalesce((select json_group_array(p.project_id) from workspace_member_project p where p.workspace_id=a.workspace_id and p.user_id=a.user_id), '[]') as project_ids
		from workspace_member_access a where a.workspace_id=$1 and a.project_access='selected'`, wsID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		ids := []string{}
		if raw, ok := row["projectIds"].([]map[string]any); ok {
			_ = raw
		}
		if raw, ok := row["projectIds"].(json.RawMessage); ok {
			_ = json.Unmarshal(raw, &ids)
		}
		out = append(out, map[string]any{"userId": row["userId"], "projectAccess": row["projectAccess"], "projectIds": ids})
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleMyProjectAccess(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	wsID := param(r, "workspaceId")
	row, err := s.queryOne(r.Context(), `select project_access from workspace_member_access where workspace_id=$1 and user_id=$2`, wsID, u.ID)
	out := map[string]any{"projectAccess": "all", "projectIds": []string{}}
	if err == nil {
		out["projectAccess"] = row["projectAccess"]
		ids, _ := s.query(r.Context(), `select project_id from workspace_member_project where workspace_id=$1 and user_id=$2`, wsID, u.ID)
		list := []string{}
		for _, id := range ids {
			list = append(list, str(id, "projectId"))
		}
		out["projectIds"] = list
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleUpdateMemberProjectAccess(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	wsID := param(r, "workspaceId")
	target := param(r, "userId")
	role, _, err := s.requireWorkspaceMembership(r.Context(), wsID, u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if !strings.Contains(role, "owner") && !strings.Contains(role, "admin") {
		httpx.WriteError(w, httpx.Forbidden("Missing permission"))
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
	ctx := r.Context()
	if body.ProjectAccess == "selected" {
		_, _ = s.Pool.Exec(ctx, `insert into workspace_member_access (id, workspace_id, user_id, project_access, created_at, updated_at)
			values($1,$2,$3,'selected',now(),now())
			on conflict (user_id, workspace_id) do update set project_access='selected', updated_at=now()`, newID(), wsID, target)
		_, _ = s.Pool.Exec(ctx, `delete from workspace_member_project where workspace_id=$1 and user_id=$2`, wsID, target)
		for _, pid := range body.ProjectIDs {
			_, _ = s.Pool.Exec(ctx, `insert into workspace_member_project (id, workspace_id, user_id, project_id, created_at) values($1,$2,$3,$4,now())`, newID(), wsID, target, pid)
		}
	} else {
		_, _ = s.Pool.Exec(ctx, `delete from workspace_member_access where workspace_id=$1 and user_id=$2`, wsID, target)
		_, _ = s.Pool.Exec(ctx, `delete from workspace_member_project where workspace_id=$1 and user_id=$2`, wsID, target)
	}
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}
