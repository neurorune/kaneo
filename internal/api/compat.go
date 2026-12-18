package api

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/neurorune/kaneo/internal/httpx"
)

// ---- instance status / oauth -------------------------------------------------

func (s *Server) handleInstanceStatus(w http.ResponseWriter, r *http.Request) {
	var users, admins int
	_ = s.Pool.QueryRow(r.Context(), `select count(*) from "user"`).Scan(&users)
	_ = s.Pool.QueryRow(r.Context(), `select count(*) from "user" where coalesce(role,'') like '%admin%'`).Scan(&admins)
	httpx.WriteJSON(w, 200, map[string]any{"hasUsers": users > 0, "hasAdmin": admins > 0})
}

func (s *Server) handleOAuthIDToken(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, 200, map[string]any{"idToken": nil})
}

// ---- project archive ---------------------------------------------------------

func (s *Server) handleArchiveProject(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id := param(r, "projectId")
	if err := s.requireProjectAdmin(r.Context(), id, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `update project set archived_at=now(), updated_at=now() where id=$1`, id)
	s.publishProject("", id, "PROJECT_UPDATED", nil)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleUnarchiveProject(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id := param(r, "projectId")
	if err := s.requireProjectAdmin(r.Context(), id, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `update project set archived_at=null, updated_at=now() where id=$1`, id)
	s.publishProject("", id, "PROJECT_UPDATED", nil)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

// ---- task description pages --------------------------------------------------

func descriptionPage(content string, offset int) map[string]any {
	const pageSize = 64 * 1024
	if offset < 0 {
		offset = 0
	}
	if offset > len(content) {
		offset = len(content)
	}
	end := offset + pageSize
	var next any
	if end < len(content) {
		next = end
	} else {
		end = len(content)
	}
	return map[string]any{
		"content":    content[offset:end],
		"version":    itoa(len(content)),
		"nextOffset": next,
	}
}

func (s *Server) handleTaskDescription(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	taskID := param(r, "id")
	projectID, err := s.projectOfTask(r.Context(), taskID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	row, err := s.queryOne(r.Context(), `select description from task where id=$1`, taskID)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Task not found"))
		return
	}
	httpx.WriteJSON(w, 200, descriptionPage(str(row, "description"), httpx.QueryInt(r, "offset", 0, 0, 1_000_000_000)))
}

func (s *Server) handlePublicTaskDescription(w http.ResponseWriter, r *http.Request) {
	row, err := s.queryOne(r.Context(), `select t.description, p.is_public from task t join project p on p.id=t.project_id where t.id=$1`, param(r, "taskId"))
	if err != nil || !boolean(row, "isPublic") {
		httpx.WriteError(w, httpx.NotFound("Task not found"))
		return
	}
	httpx.WriteJSON(w, 200, descriptionPage(str(row, "description"), httpx.QueryInt(r, "offset", 0, 0, 1_000_000_000)))
}

// ---- generic activity --------------------------------------------------------

func (s *Server) handleCreateActivity(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var body struct {
		TaskID    string         `json:"taskId"`
		Message   *string        `json:"message"`
		Type      string         `json:"type"`
		EventData map[string]any `json:"eventData"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	projectID, err := s.projectOfTask(r.Context(), body.TaskID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	kind := body.Type
	if kind == "" {
		kind = "comment"
	}
	id := newID()
	// dbx only converts scalars, []string and json.RawMessage: encode the map
	// as JSON text so it is stored exactly as pgx stored it in jsonb.
	eventData, _ := json.Marshal(body.EventData)
	_, err = s.Pool.Exec(r.Context(), `insert into activity (id, task_id, type, created_at, updated_at, content, user_id, event_data)
		values($1,$2,$3,now(),now(),$4,$5,$6)`, id, body.TaskID, kind, body.Message, u.ID, json.RawMessage(eventData))
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not record activity"))
		return
	}
	s.publishProjectTask(projectID, body.TaskID, "TASK_UPDATED", "")
	row, _ := s.activityRow(r, id)
	httpx.WriteJSON(w, 200, row)
}

// ---- integrations that are configured out of this build -----------------------

func (s *Server) handleIntegrationGet(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, 200, nil)
}

func (s *Server) handleIntegrationMutation(w http.ResponseWriter, r *http.Request) {
	httpx.WriteError(w, httpx.NewError(502, "This integration is not configured on this server").WithCode("INTEGRATION_NOT_CONFIGURED"))
}

// ---- labels ------------------------------------------------------------------

func (s *Server) handleGetLabel(w http.ResponseWriter, r *http.Request) {
	row, err := s.queryOne(r.Context(), `select id, name, color, created_at, updated_at, task_id, workspace_id, workspace_label_id from label where id=$1`, param(r, "id"))
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Label not found"))
		return
	}
	httpx.WriteJSON(w, 200, row)
}

// requireProjectAdmin allows project settings changes for workspace owners and
// admins only.
func (s *Server) requireProjectAdmin(ctx context.Context, projectID, userID string) error {
	wsID, err := s.workspaceOfProject(ctx, projectID)
	if err != nil {
		return err
	}
	role, _, err := s.requireWorkspaceMembership(ctx, wsID, userID)
	if err != nil {
		return err
	}
	if role != "owner" && role != "admin" {
		return httpx.Forbidden("You do not have permission to manage this project")
	}
	return nil
}
