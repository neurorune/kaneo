package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/neurorune/kaneo/internal/httpx"
)

// activeWorkspaceID resolves the caller's active organization to a workspace id.
func (s *Server) activeWorkspaceID(r *http.Request) string {
	sess, u := s.currentSession(r)
	if sess != nil && sess.ActiveOrganizationID != nil && *sess.ActiveOrganizationID != "" {
		return *sess.ActiveOrganizationID
	}
	if u == nil {
		return ""
	}
	var id string
	_ = s.Pool.QueryRow(r.Context(), `select workspace_id from workspace_member where user_id=$1 order by joined_at limit 1`, u.ID).Scan(&id)
	return id
}

// handleOrganizationRole reports the role of a member in an organization.
func (s *Server) handleOrganizationRole(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	orgID := r.URL.Query().Get("organizationId")
	if orgID == "" {
		orgID = s.activeWorkspaceID(r)
	}
	userID := r.URL.Query().Get("userId")
	if userID == "" {
		userID = u.ID
	}
	role, _, err := s.requireWorkspaceMembership(r.Context(), orgID, u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if userID != u.ID {
		row, err := s.queryOne(r.Context(), `select role from workspace_member where workspace_id=$1 and user_id=$2`, orgID, userID)
		if err != nil {
			httpx.WriteError(w, httpx.NotFound("Member not found"))
			return
		}
		role = str(row, "role")
	}
	httpx.WriteJSON(w, 200, map[string]any{"role": role})
}

func (s *Server) handleActiveMemberRole(w http.ResponseWriter, r *http.Request) {
	s.handleOrganizationRole(w, r)
}

func (s *Server) handleCheckOrganizationSlug(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Slug string `json:"slug"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var exists bool
	_ = s.Pool.QueryRow(r.Context(), `select exists(select 1 from workspace where slug=$1)`, strings.TrimSpace(body.Slug)).Scan(&exists)
	httpx.WriteJSON(w, 200, map[string]any{"status": !exists})
}

func (s *Server) handleLeaveOrganization(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var body struct {
		OrganizationID string `json:"organizationId"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	orgID := body.OrganizationID
	if orgID == "" {
		orgID = s.activeWorkspaceID(r)
	}
	if _, _, err := s.requireWorkspaceMembership(r.Context(), orgID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `delete from workspace_member where workspace_id=$1 and user_id=$2`, orgID, u.ID)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleListTeams(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	orgID := r.URL.Query().Get("organizationId")
	if orgID == "" {
		orgID = s.activeWorkspaceID(r)
	}
	if _, _, err := s.requireWorkspaceMembership(r.Context(), orgID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	rows, err := s.query(r.Context(), `select id, name, workspace_id, created_at, updated_at from team where workspace_id=$1 order by created_at`, orgID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, map[string]any{
			"id":             row["id"],
			"name":           row["name"],
			"organizationId": row["workspaceId"],
			"createdAt":      row["createdAt"],
			"updatedAt":      row["updatedAt"],
		})
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleListUserTeams(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	rows, err := s.query(r.Context(), `select t.id, t.name, t.workspace_id, t.created_at, t.updated_at
		from team t join team_member tm on tm.team_id=t.id where tm.user_id=$1 order by t.created_at`, u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, map[string]any{
			"id":             row["id"],
			"name":           row["name"],
			"organizationId": row["workspaceId"],
			"createdAt":      row["createdAt"],
			"updatedAt":      row["updatedAt"],
		})
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleCreateTeam(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var body struct {
		Name           string `json:"name"`
		OrganizationID string `json:"organizationId"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		httpx.WriteError(w, httpx.BadRequest("Team name is required"))
		return
	}
	orgID := body.OrganizationID
	if orgID == "" {
		orgID = s.activeWorkspaceID(r)
	}
	if _, _, err := s.requireWorkspaceMembership(r.Context(), orgID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	id := newID()
	_, err := s.Pool.Exec(r.Context(), `insert into team (id, name, workspace_id, created_at, updated_at, member_count) values($1,$2,$3,now(),now(),1)`, id, name, orgID)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not create team"))
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `insert into team_member (id, team_id, user_id, created_at) values($1,$2,$3,now())`, newID(), id, u.ID)
	httpx.WriteJSON(w, 200, map[string]any{
		"id":             id,
		"name":           name,
		"organizationId": orgID,
		"createdAt":      time.Now().UTC(),
		"updatedAt":      time.Now().UTC(),
	})
}

func (s *Server) handleUpdateTeam(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TeamID string `json:"teamId"`
		Data   struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	row, err := s.queryOne(r.Context(), `select id, name, workspace_id, created_at, updated_at from team where id=$1`, body.TeamID)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Team not found"))
		return
	}
	name := strings.TrimSpace(body.Data.Name)
	if name == "" {
		name = str(row, "name")
	}
	_, _ = s.Pool.Exec(r.Context(), `update team set name=$2, updated_at=now() where id=$1`, body.TeamID, name)
	httpx.WriteJSON(w, 200, map[string]any{
		"id":             row["id"],
		"name":           name,
		"organizationId": row["workspaceId"],
		"createdAt":      row["createdAt"],
		"updatedAt":      time.Now().UTC(),
	})
}

func (s *Server) handleRemoveTeam(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TeamID string `json:"teamId"`
	}
	_ = s.body(r, &body)
	_, _ = s.Pool.Exec(r.Context(), `delete from team_member where team_id=$1`, body.TeamID)
	_, _ = s.Pool.Exec(r.Context(), `delete from team where id=$1`, body.TeamID)
	httpx.WriteJSON(w, 200, map[string]any{"message": "Team removed successfully."})
}

func (s *Server) handleListTeamMembers(w http.ResponseWriter, r *http.Request) {
	teamID := r.URL.Query().Get("teamId")
	rows, err := s.query(r.Context(), `select id, team_id, user_id, created_at from team_member where team_id=$1 order by created_at`, teamID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, map[string]any{
			"id":        row["id"],
			"userId":    row["userId"],
			"teamId":    row["teamId"],
			"createdAt": row["createdAt"],
		})
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleAddTeamMember(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TeamID string `json:"teamId"`
		UserID string `json:"userId"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	id := newID()
	_, err := s.Pool.Exec(r.Context(), `insert into team_member (id, team_id, user_id, created_at) values($1,$2,$3,now())`, id, body.TeamID, body.UserID)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not add team member"))
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `update team set member_count=(select count(*) from team_member where team_id=$1), updated_at=now() where id=$1`, body.TeamID)
	httpx.WriteJSON(w, 200, map[string]any{"id": id, "userId": body.UserID, "teamId": body.TeamID, "createdAt": time.Now().UTC()})
}

func (s *Server) handleRemoveTeamMember(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TeamID string `json:"teamId"`
		UserID string `json:"userId"`
	}
	_ = s.body(r, &body)
	_, _ = s.Pool.Exec(r.Context(), `delete from team_member where team_id=$1 and user_id=$2`, body.TeamID, body.UserID)
	_, _ = s.Pool.Exec(r.Context(), `update team set member_count=(select count(*) from team_member where team_id=$1), updated_at=now() where id=$1`, body.TeamID)
	httpx.WriteJSON(w, 200, map[string]any{"message": "Team member removed successfully."})
}

func (s *Server) handleSetActiveTeam(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.currentSession(r)
	var body struct {
		TeamID *string `json:"teamId"`
	}
	_ = s.body(r, &body)
	if sess != nil {
		_, _ = s.Pool.Exec(r.Context(), `update session set active_team_id=$2, updated_at=now() where id=$1`, sess.ID, body.TeamID)
	}
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleDevicePage(w http.ResponseWriter, r *http.Request) {
	if strings.Contains(r.Header.Get("Accept"), "text/html") {
		target := "/device"
		if code := r.URL.Query().Get("user_code"); code != "" {
			target += "?user_code=" + code
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{
		"user_code":                 r.URL.Query().Get("user_code"),
		"device_code":               r.URL.Query().Get("device_code"),
		"verification_uri":          s.Cfg.APIURL + "/auth/device",
		"verification_uri_complete": s.Cfg.APIURL + "/auth/device?user_code=" + r.URL.Query().Get("user_code"),
		"status":                    "pending",
	})
}

func (s *Server) handleMcpRegister(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, 400, map[string]any{
		"error":             "invalid_client_metadata",
		"error_description": "Dynamic client registration is not enabled on this instance.",
	})
}

func (s *Server) handleMcpAuthorizationRequest(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, 404, map[string]any{
		"error":             "invalid_request",
		"error_description": "No pending MCP authorization request.",
	})
}

func (s *Server) handleTangledWebhook(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, 200, map[string]any{"status": "skipped"})
}

func (s *Server) handleTangledOutcome(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, 200, nil)
}

func (s *Server) handleIntegrationSyncReview(w http.ResponseWriter, r *http.Request) {
	httpx.WriteError(w, httpx.NotFound("No pending integration sync"))
}

func (s *Server) handleIntegrationSyncResume(w http.ResponseWriter, r *http.Request) {
	httpx.WriteError(w, httpx.NotFound("No pending integration sync"))
}

func (s *Server) handleImportRuns(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, 200, map[string]any{"runs": []any{}})
}

// handleWorkspaceBilling reports a disabled billing configuration so the web app
// can treat every workspace as fully entitled.
func (s *Server) handleWorkspaceBilling(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, 200, map[string]any{
		"billingEnabled":   false,
		"entitlement":      map[string]any{"active": true, "reason": "billing_disabled"},
		"foundingFree":     true,
		"trialEndsAt":      nil,
		"plan":             nil,
		"billingInterval":  nil,
		"status":           nil,
		"seats":            1,
		"currentPeriodEnd": nil,
		"canceledAt":       nil,
		"hasCustomer":      false,
	})
}

func (s *Server) handleBillingUnavailable(w http.ResponseWriter, r *http.Request) {
	httpx.WriteError(w, httpx.BadRequest("Billing is not configured on this instance"))
}
