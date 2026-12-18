package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/neurorune/kaneo/internal/dbx"
	"github.com/neurorune/kaneo/internal/httpx"
)

// activeWorkspaceID resolves the caller's active organization to a workspace id.
func (s *Server) activeWorkspaceID(r *http.Request) string {
	sess, u := s.currentSession(r)
	if sess != nil && sess.ActiveOrganizationID != nil && *sess.ActiveOrganizationID != "" && u != nil {
		// A stale active organization (member removed, workspace deleted) must
		// not make every organization endpoint fail.
		if _, _, err := s.requireWorkspaceMembership(r.Context(), *sess.ActiveOrganizationID, u.ID); err == nil {
			return *sess.ActiveOrganizationID
		}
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
	slug := strings.TrimSpace(body.Slug)
	if slug == "" {
		httpx.WriteError(w, httpx.BadRequest("Slug is required"))
		return
	}
	var exists bool
	_ = s.Pool.QueryRow(r.Context(), `select exists(select 1 from workspace where slug=$1)`, slug).Scan(&exists)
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
	role, _, err := s.requireWorkspaceMembership(r.Context(), orgID, u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if role == "owner" {
		var otherOwners int
		_ = s.Pool.QueryRow(r.Context(), `select count(*) from workspace_member where workspace_id=$1 and user_id<>$2 and role like '%owner%'`, orgID, u.ID).Scan(&otherOwners)
		if otherOwners == 0 {
			httpx.WriteError(w, httpx.BadRequest("The last owner cannot leave the workspace"))
			return
		}
	}
	tag, err := s.Pool.Exec(r.Context(), `delete from workspace_member where workspace_id=$1 and user_id=$2`, orgID, u.ID)
	if err != nil || tag.RowsAffected() == 0 {
		httpx.WriteError(w, httpx.NotFound("You are not a member of this workspace"))
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `delete from team_member where user_id=$1 and team_id in (select id from team where workspace_id=$2)`, u.ID, orgID)
	_, _ = s.Pool.Exec(r.Context(), `update team set member_count=(select count(*) from team_member where team_id=team.id) where workspace_id=$1`, orgID)
	_, _ = s.Pool.Exec(r.Context(), `update session set active_organization_id=null where user_id=$1 and active_organization_id=$2`, u.ID, orgID)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

// requireActiveWorkspace checks membership and blocks archived workspaces for
// everyone except owners and administrators, who can restore them.
func (s *Server) requireActiveWorkspace(ctx context.Context, workspaceID, userID string) error {
	role, ws, err := s.requireWorkspaceMembership(ctx, workspaceID, userID)
	if err != nil {
		return err
	}
	if ws["archivedAt"] != nil && role != "owner" && role != "admin" {
		return httpx.NewError(403, "Workspace is archived").WithCode("WORKSPACE_ARCHIVED")
	}
	return nil
}

// ---- teams -------------------------------------------------------------------

func teamJSON(row map[string]any) map[string]any {
	return map[string]any{
		"id":             row["id"],
		"name":           row["name"],
		"organizationId": row["workspaceId"],
		"createdAt":      row["createdAt"],
		"updatedAt":      row["updatedAt"],
	}
}

func (s *Server) teamWorkspace(ctx context.Context, teamID string) (string, error) {
	if strings.TrimSpace(teamID) == "" {
		return "", httpx.BadRequest("teamId is required")
	}
	var ws string
	err := s.Pool.QueryRow(ctx, `select workspace_id from team where id=$1`, teamID).Scan(&ws)
	if errors.Is(err, dbx.ErrNoRows) {
		return "", httpx.NotFound("Team not found")
	}
	if err != nil {
		return "", err
	}
	return ws, nil
}

// requireTeamPermission resolves a team's workspace, checks the caller belongs
// to it and that their role grants the requested team action.
func (s *Server) requireTeamPermission(ctx context.Context, teamID, userID, action string) (string, error) {
	ws, err := s.teamWorkspace(ctx, teamID)
	if err != nil {
		return "", err
	}
	if err := s.requireActiveWorkspace(ctx, ws, userID); err != nil {
		return "", err
	}
	if !s.hasPermission(ctx, ws, userID, "team", action) {
		return "", httpx.Forbidden("Missing team permission")
	}
	return ws, nil
}

func (s *Server) handleListTeams(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	orgID := r.URL.Query().Get("organizationId")
	if orgID == "" {
		orgID = s.activeWorkspaceID(r)
	}
	if err := s.requireActiveWorkspace(r.Context(), orgID, u.ID); err != nil {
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
		out = append(out, teamJSON(row))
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
		out = append(out, teamJSON(row))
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
	if err := s.requireActiveWorkspace(r.Context(), orgID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if !s.hasPermission(r.Context(), orgID, u.ID, "team", "create") {
		httpx.WriteError(w, httpx.Forbidden("Missing team permission"))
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
	u := userFrom(r.Context())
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
	if _, err := s.requireTeamPermission(r.Context(), body.TeamID, u.ID, "update"); err != nil {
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
	row["name"] = name
	row["updatedAt"] = time.Now().UTC()
	httpx.WriteJSON(w, 200, teamJSON(row))
}

func (s *Server) handleRemoveTeam(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var body struct {
		TeamID string `json:"teamId"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if _, err := s.requireTeamPermission(r.Context(), body.TeamID, u.ID, "delete"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `delete from team_member where team_id=$1`, body.TeamID)
	_, _ = s.Pool.Exec(r.Context(), `delete from team where id=$1`, body.TeamID)
	httpx.WriteJSON(w, 200, map[string]any{"message": "Team removed successfully."})
}

func (s *Server) handleListTeamMembers(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	teamID := r.URL.Query().Get("teamId")
	ws, err := s.teamWorkspace(r.Context(), teamID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.requireActiveWorkspace(r.Context(), ws, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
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
	u := userFrom(r.Context())
	var body struct {
		TeamID string `json:"teamId"`
		UserID string `json:"userId"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	ws, err := s.requireTeamPermission(r.Context(), body.TeamID, u.ID, "update")
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if _, _, err := s.requireWorkspaceMembership(r.Context(), ws, body.UserID); err != nil {
		httpx.WriteError(w, httpx.NotFound("Member not found"))
		return
	}
	var exists int
	_ = s.Pool.QueryRow(r.Context(), `select count(*) from team_member where team_id=$1 and user_id=$2`, body.TeamID, body.UserID).Scan(&exists)
	if exists > 0 {
		httpx.WriteError(w, httpx.Conflict("User is already a team member"))
		return
	}
	id := newID()
	_, err = s.Pool.Exec(r.Context(), `insert into team_member (id, team_id, user_id, created_at) values($1,$2,$3,now())`, id, body.TeamID, body.UserID)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not add team member"))
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `update team set member_count=(select count(*) from team_member where team_id=$1), updated_at=now() where id=$1`, body.TeamID)
	httpx.WriteJSON(w, 200, map[string]any{"id": id, "userId": body.UserID, "teamId": body.TeamID, "createdAt": time.Now().UTC()})
}

func (s *Server) handleRemoveTeamMember(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var body struct {
		TeamID string `json:"teamId"`
		UserID string `json:"userId"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if _, err := s.requireTeamPermission(r.Context(), body.TeamID, u.ID, "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `delete from team_member where team_id=$1 and user_id=$2`, body.TeamID, body.UserID)
	_, _ = s.Pool.Exec(r.Context(), `update team set member_count=(select count(*) from team_member where team_id=$1), updated_at=now() where id=$1`, body.TeamID)
	httpx.WriteJSON(w, 200, map[string]any{"message": "Team member removed successfully."})
}

func (s *Server) handleSetActiveTeam(w http.ResponseWriter, r *http.Request) {
	sess, u := s.currentSession(r)
	var body struct {
		TeamID *string `json:"teamId"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if sess == nil {
		httpx.WriteError(w, httpx.BadRequest("No active session"))
		return
	}
	if body.TeamID != nil {
		ws, err := s.teamWorkspace(r.Context(), *body.TeamID)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := s.requireActiveWorkspace(r.Context(), ws, u.ID); err != nil {
			httpx.WriteError(w, err)
			return
		}
		var member int
		_ = s.Pool.QueryRow(r.Context(), `select count(*) from team_member where team_id=$1 and user_id=$2`, *body.TeamID, u.ID).Scan(&member)
		if member == 0 {
			httpx.WriteError(w, httpx.Forbidden("You are not a member of this team"))
			return
		}
	}
	_, _ = s.Pool.Exec(r.Context(), `update session set active_team_id=$2, updated_at=now() where id=$1`, sess.ID, body.TeamID)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

// ---- device flow page ---------------------------------------------------------

func (s *Server) handleDevicePage(w http.ResponseWriter, r *http.Request) {
	code := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("user_code")))
	if strings.Contains(r.Header.Get("Accept"), "text/html") {
		target := "/device"
		if code != "" {
			target += "?user_code=" + code
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	if code == "" {
		httpx.WriteJSON(w, 400, map[string]any{"error": "invalid_request", "error_description": "user_code is required"})
		return
	}
	row, err := s.queryOne(r.Context(), `select status, expires_at from device_code where upper(user_code)=upper($1) order by created_at desc limit 1`, code)
	if err != nil {
		httpx.WriteJSON(w, 400, map[string]any{"error": "invalid_request", "error_description": "Invalid or expired device code"})
		return
	}
	status := str(row, "status")
	expiresAt, _ := row["expiresAt"].(time.Time)
	if status == "denied" || (!expiresAt.IsZero() && expiresAt.Before(time.Now())) {
		httpx.WriteJSON(w, 400, map[string]any{"error": "invalid_request", "error_description": "Invalid or expired device code"})
		return
	}
	expiresIn := 0
	if !expiresAt.IsZero() {
		expiresIn = int(time.Until(expiresAt).Seconds())
		if expiresIn < 0 {
			expiresIn = 0
		}
	}
	httpx.WriteJSON(w, 200, map[string]any{
		"user_code":        code,
		"status":           status,
		"verification_uri": s.Cfg.ClientURL + "/device",
		"expires_in":       expiresIn,
	})
}

// ---- MCP / tangled / import stubs ---------------------------------------------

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

// handleTangledWebhook accepts a signed repository delivery. Branch
// reconciliation is not implemented in this build, so a valid delivery is
// acknowledged as skipped instead of failing and being retried forever.
func (s *Server) handleTangledWebhook(w http.ResponseWriter, r *http.Request) {
	integrationID := param(r, "integrationId")
	row, err := s.queryOne(r.Context(), `select config from integration where id=$1 and type='tangled'`, integrationID)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Active Tangled connection not found"))
		return
	}
	var cfg struct {
		WebhookSecret string `json:"webhookSecret"`
	}
	if err := json.Unmarshal([]byte(str(row, "config")), &cfg); err != nil || cfg.WebhookSecret == "" {
		httpx.WriteError(w, httpx.Internal("Invalid stored connection"))
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
	if err != nil {
		httpx.WriteError(w, httpx.BadRequest("Invalid payload"))
		return
	}
	if len(body) > 1<<20 {
		httpx.WriteError(w, httpx.NewError(413, "Request body exceeds one MiB"))
		return
	}
	signature := r.Header.Get("X-Tangled-Signature-256")
	const prefix = "sha256="
	if !strings.HasPrefix(strings.ToLower(signature), prefix) {
		httpx.WriteError(w, httpx.Unauthorized("Missing or invalid signature"))
		return
	}
	received, err := hex.DecodeString(strings.TrimPrefix(strings.ToLower(signature), prefix))
	if err != nil {
		httpx.WriteError(w, httpx.Unauthorized("Missing or invalid signature"))
		return
	}
	mac := hmac.New(sha256.New, []byte(cfg.WebhookSecret))
	mac.Write(body)
	if !hmac.Equal(received, mac.Sum(nil)) {
		httpx.WriteError(w, httpx.Unauthorized("Invalid Tangled webhook signature"))
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{"status": "skipped"})
}

func (s *Server) handleTangledOutcome(w http.ResponseWriter, r *http.Request) {
	if projectID := param(r, "projectId"); projectID != "" {
		u := userFrom(r.Context())
		if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
			httpx.WriteError(w, err)
			return
		}
	}
	jsonNull(w)
}

func (s *Server) handleIntegrationSyncReview(w http.ResponseWriter, r *http.Request) {
	if projectID := param(r, "projectId"); projectID != "" {
		u := userFrom(r.Context())
		if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
			httpx.WriteError(w, err)
			return
		}
	}
	httpx.WriteError(w, httpx.NotFound("No pending integration sync"))
}

func (s *Server) handleIntegrationSyncResume(w http.ResponseWriter, r *http.Request) {
	if projectID := param(r, "projectId"); projectID != "" {
		u := userFrom(r.Context())
		if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
			httpx.WriteError(w, err)
			return
		}
	}
	httpx.WriteError(w, httpx.NotFound("No pending integration sync"))
}

func (s *Server) handleImportRuns(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	workspaceID := param(r, "workspaceId")
	if err := s.requireActiveWorkspace(r.Context(), workspaceID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{"runs": []any{}})
}

// handleWorkspaceBilling reports a disabled billing configuration so the web app
// can treat every workspace as fully entitled.
func (s *Server) handleWorkspaceBilling(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	if err := s.requireActiveWorkspace(r.Context(), param(r, "workspaceId"), u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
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
	u := userFrom(r.Context())
	if err := s.requireActiveWorkspace(r.Context(), param(r, "workspaceId"), u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteError(w, httpx.BadRequest("Billing is not configured on this instance"))
}
