package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/neurorune/kaneo/internal/dbx"
	"github.com/neurorune/kaneo/internal/httpx"
)

func (s *Server) handleWorkspaceLabels(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	wsID := param(r, "workspaceId")
	if _, _, err := s.requireWorkspaceMembership(r.Context(), wsID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	rows, err := s.query(r.Context(), `select id, name, color, created_at, updated_at, task_id, workspace_id, deletion_started_at
		from label where workspace_id=$1 and task_id is null order by name`, wsID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, 200, obj(rows))
}

func (s *Server) handleTaskLabels(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	taskID := param(r, "taskId")
	projectID, err := s.projectOfTask(r.Context(), taskID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	rows, err := s.taskLabels(r, taskID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, 200, obj(rows))
}

func (s *Server) handleCreateLabel(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var body struct {
		Name        string `json:"name"`
		Color       string `json:"color"`
		WorkspaceID string `json:"workspaceId"`
		TaskID      string `json:"taskId"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	ctx := r.Context()
	if body.WorkspaceID == "" && body.TaskID != "" {
		body.WorkspaceID, _ = s.workspaceOfTask(ctx, body.TaskID)
	}
	if _, _, err := s.requireWorkspaceMembership(ctx, body.WorkspaceID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		httpx.WriteError(w, httpx.BadRequest("Label name is required"))
		return
	}
	if body.Color == "" {
		body.Color = "#6b7280"
	}
	id := newID()
	_, err := s.Pool.Exec(ctx, `insert into label (id, name, color, created_at, updated_at, workspace_id) values($1,$2,$3,now(),now(),$4)`,
		id, strings.TrimSpace(body.Name), body.Color, body.WorkspaceID)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not create label"))
		return
	}
	if body.TaskID != "" {
		projectID, err := s.projectOfTask(ctx, body.TaskID)
		if err == nil && s.projectAccessAllowed(ctx, projectID, u.ID) == nil {
			_, _ = s.Pool.Exec(ctx, `insert into label (id, name, color, created_at, updated_at, workspace_id, task_id, workspace_label_id)
				values($1,$2,$3,now(),now(),$4,$5,$6)`, newID(), body.Name, body.Color, body.WorkspaceID, body.TaskID, id)
			s.publishProjectTask(projectID, body.TaskID, "TASK_LABEL_UPDATED", "")
		}
	}
	row, _ := s.queryOne(ctx, `select id, name, color, created_at, updated_at, task_id, workspace_id from label where id=$1`, id)
	httpx.WriteJSON(w, 200, row)
}

func (s *Server) handleUpdateLabel(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id := param(r, "id")
	row, err := s.queryOne(r.Context(), `select * from label where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Label not found"))
		return
	}
	if _, _, err := s.requireWorkspaceMembership(r.Context(), str(row, "workspaceId"), u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		Name  *string `json:"name"`
		Color *string `json:"color"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, err = s.Pool.Exec(r.Context(), `update label set name=coalesce($2,name), color=coalesce($3,color), updated_at=now() where id=$1`, id, body.Name, body.Color)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not update label"))
		return
	}
	if str(row, "taskId") == "" {
		_, _ = s.Pool.Exec(r.Context(), `update label set name=coalesce($2,name), color=coalesce($3,color), updated_at=now() where workspace_label_id=$1`, id, body.Name, body.Color)
	}
	fresh, _ := s.queryOne(r.Context(), `select id, name, color, created_at, updated_at, task_id, workspace_id from label where id=$1`, id)
	httpx.WriteJSON(w, 200, fresh)
}

func (s *Server) handleDeleteLabel(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id := param(r, "id")
	row, err := s.queryOne(r.Context(), `select * from label where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Label not found"))
		return
	}
	if _, _, err := s.requireWorkspaceMembership(r.Context(), str(row, "workspaceId"), u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `delete from label where id=$1 or workspace_label_id=$1`, id)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleAssignLabel(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id := param(r, "id")
	var body struct {
		TaskID string `json:"taskId"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	ctx := r.Context()
	projectID, err := s.projectOfTask(ctx, body.TaskID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.projectAccessAllowed(ctx, projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	label, err := s.queryOne(ctx, `select * from label where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Label not found"))
		return
	}
	// Resolve the workspace definition when a task label row was passed.
	defID := str(label, "workspaceLabelId")
	defID = str(label, "id")
	if v := str(label, "workspaceLabelId"); v != "" {
		defID = v
	}
	def, err := s.queryOne(ctx, `select * from label where id=$1`, defID)
	if err != nil {
		def = label
	}
	_, _ = s.Pool.Exec(ctx, `delete from label where task_id=$1 and coalesce(workspace_label_id,id)=$2`, body.TaskID, defID)
	_, err = s.Pool.Exec(ctx, `insert into label (id, name, color, created_at, updated_at, workspace_id, task_id, workspace_label_id)
		values($1,$2,$3,now(),now(),$4,$5,$6)`, newID(), str(def, "name"), str(def, "color"), str(def, "workspaceId"), body.TaskID, defID)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not assign label"))
		return
	}
	s.publishProjectTask(projectID, body.TaskID, "TASK_LABEL_UPDATED", "")
	httpx.WriteJSON(w, 200, def)
}

func (s *Server) handleUnassignLabel(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id := param(r, "id")
	label, err := s.queryOne(r.Context(), `select * from label where id=$1`, id)
	if err != nil {
		// The UI may pass the workspace definition id; resolve a task copy.
		label, err = s.queryOne(r.Context(), `select * from label where workspace_label_id=$1 and task_id is not null limit 1`, id)
	}
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Label not found"))
		return
	}
	taskID := str(label, "taskId")
	if taskID == "" {
		httpx.WriteError(w, httpx.BadRequest("Label is not assigned to a task"))
		return
	}
	projectID, err := s.projectOfTask(r.Context(), taskID)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Task not found"))
		return
	}
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `delete from label where id=$1 and task_id=$2`, str(label, "id"), taskID)
	s.publishProjectTask(projectID, taskID, "TASK_LABEL_UPDATED", "")
	httpx.WriteJSON(w, 200, label)
}

func (s *Server) handlePendingLabelDeletions(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	rows, err := s.query(r.Context(), `select l.id, l.name, l.color, l.workspace_id, l.deletion_started_at from label l
		join workspace_member m on m.workspace_id=l.workspace_id and m.user_id=$1
		where l.task_id is null and l.deletion_started_at is not null`, u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, 200, obj(rows))
}

func (s *Server) handleRestoreLabel(w http.ResponseWriter, r *http.Request) {
	_, _ = s.Pool.Exec(r.Context(), `update label set deletion_started_at=null where id=$1`, param(r, "id"))
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleConfirmLabel(w http.ResponseWriter, r *http.Request) {
	_, _ = s.Pool.Exec(r.Context(), `delete from label where id=$1 or workspace_label_id=$1`, param(r, "id"))
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

var _ = errors.Is
var _ = dbx.ErrNoRows
