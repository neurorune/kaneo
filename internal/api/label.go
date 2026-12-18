package api

import (
	"context"
	"net/http"
	"strings"

	"github.com/neurorune/kaneo/internal/httpx"
)

// labelDeleteBatchSize mirrors upstream: a large workspace cascade removes at
// most this many task copies per request and asks the caller to repeat it.
const labelDeleteBatchSize = 25

const labelResponseCols = `id, name, color, created_at, updated_at, deletion_started_at, task_id, workspace_id`

func labelJSON(row map[string]any) map[string]any {
	if row == nil {
		return nil
	}
	return map[string]any{
		"id":                row["id"],
		"name":              row["name"],
		"color":             row["color"],
		"createdAt":         row["createdAt"],
		"updatedAt":         row["updatedAt"],
		"deletionStartedAt": row["deletionStartedAt"],
		"taskId":            row["taskId"],
		"workspaceId":       row["workspaceId"],
	}
}

func (s *Server) handleWorkspaceLabels(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	wsID := param(r, "workspaceId")
	if _, _, err := s.requireWorkspaceMembership(r.Context(), wsID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	rows, err := s.query(r.Context(), `select `+labelResponseCols+` from label where workspace_id=$1 and task_id is null order by name`, wsID)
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
	wsID, _ := s.workspaceOfProject(r.Context(), projectID)
	rows, err := s.query(r.Context(), `select `+labelResponseCols+` from label where task_id=$1 and workspace_id=$2 order by name`, taskID, wsID)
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
	if err := s.requireWorkspacePerm(ctx, body.WorkspaceID, u.ID, "label", "create"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		httpx.WriteError(w, httpx.BadRequest("Label name is required"))
		return
	}
	if body.Color == "" {
		body.Color = "#6b7280"
	}
	var projectID string
	if body.TaskID != "" {
		var err error
		projectID, err = s.projectOfTask(ctx, body.TaskID)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := s.requireProjectPerm(ctx, projectID, u.ID, "task", "update"); err != nil {
			httpx.WriteError(w, err)
			return
		}
	}
	// Reuse the workspace definition by name (there is a partial unique index
	// on workspace/name for definition rows).
	var definitionID string
	err := s.Pool.QueryRow(ctx, `select id from label where workspace_id=$1 and name=$2 and task_id is null`, body.WorkspaceID, name).Scan(&definitionID)
	if err == nil {
		existing, _ := s.queryOne(ctx, `select deletion_started_at from label where id=$1`, definitionID)
		if existing["deletionStartedAt"] != nil {
			httpx.WriteError(w, httpx.NewError(409, "This label is being deleted"))
			return
		}
	} else {
		definitionID = newID()
		_, err = s.Pool.Exec(ctx, `insert into label (id, name, color, created_at, updated_at, workspace_id)
			values($1,$2,$3,now(),now(),$4)`, definitionID, name, body.Color, body.WorkspaceID)
		if err != nil {
			httpx.WriteError(w, httpx.Internal("Could not create label"))
			return
		}
	}
	definition, _ := s.queryOne(ctx, `select `+labelResponseCols+` from label where id=$1`, definitionID)
	if body.TaskID == "" {
		httpx.WriteJSON(w, 200, definition)
		return
	}
	// Adopting this task's own legacy copy into the workspace definition is a
	// label edit, matching upstream insertTaskLabel.
	existingAssignment, _ := s.queryOne(ctx, `select id, workspace_label_id from label where task_id=$1 and name=$2`, body.TaskID, name)
	if existingAssignment != nil && str(existingAssignment, "workspaceLabelId") == "" {
		if err := s.checkWorkspacePermission(ctx, body.WorkspaceID, u.ID, "label", "update"); err != nil {
			httpx.WriteError(w, err)
			return
		}
	}
	assigned, err := s.attachLabel(ctx, body.TaskID, definition)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	s.publishProjectTask(projectID, body.TaskID, "TASK_LABEL_UPDATED", "")
	httpx.WriteJSON(w, 200, assigned)
}

// attachLabel makes a workspace definition visible on a task, adopting a
// legacy same-name copy when possible.
func (s *Server) attachLabel(ctx context.Context, taskID string, definition map[string]any) (map[string]any, error) {
	defID := str(definition, "id")
	wsID := str(definition, "workspaceId")
	taskWs, err := s.workspaceOfTask(ctx, taskID)
	if err != nil {
		return nil, err
	}
	if wsID != "" && wsID != taskWs {
		return nil, httpx.BadRequest("Label and task must belong to the same workspace")
	}
	name := str(definition, "name")
	color := str(definition, "color")
	existing, err := s.queryOne(ctx, `select `+labelResponseCols+`, workspace_label_id from label where task_id=$1 and name=$2`, taskID, name)
	if err == nil {
		existingDef := str(existing, "workspaceLabelId")
		if existingDef == defID {
			return existing, nil
		}
		if existingDef != "" {
			return nil, httpx.NewError(409, "This task already has a label with that name")
		}
		_, err = s.Pool.Exec(ctx, `update label set workspace_label_id=$2, color=$3, updated_at=now() where id=$1`, str(existing, "id"), defID, color)
		if err != nil {
			return nil, httpx.Internal("Could not assign label")
		}
		return s.queryOne(ctx, `select `+labelResponseCols+` from label where id=$1`, str(existing, "id"))
	}
	id := newID()
	_, err = s.Pool.Exec(ctx, `insert into label (id, name, color, created_at, updated_at, workspace_id, task_id, workspace_label_id)
		values($1,$2,$3,now(),now(),$4,$5,$6)`, id, name, color, taskWs, taskID, defID)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, httpx.NewError(409, "This task already has a label with that name")
		}
		return nil, httpx.Internal("Could not assign label")
	}
	return s.queryOne(ctx, `select `+labelResponseCols+` from label where id=$1`, id)
}

func (s *Server) handleUpdateLabel(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id := param(r, "id")
	row, err := s.queryOne(r.Context(), `select * from label where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Label not found"))
		return
	}
	wsID := str(row, "workspaceId")
	if err := s.requireWorkspacePerm(r.Context(), wsID, u.ID, "label", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.checkWorkspacePermission(r.Context(), wsID, u.ID, "task", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if row["deletionStartedAt"] != nil {
		httpx.WriteError(w, httpx.NewError(409, "This label is being deleted; resume its deletion instead"))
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
	name := str(row, "name")
	if body.Name != nil {
		name = *body.Name
	}
	color := str(row, "color")
	if body.Color != nil {
		color = *body.Color
	}
	clearLink := str(row, "taskId") != "" && str(row, "name") != name
	_, err = s.Pool.Exec(r.Context(), `update label set name=$2, color=$3, updated_at=now(),
		workspace_label_id=case when $4 then null else workspace_label_id end
		where id=$1 and deletion_started_at is null`, id, name, color, clearLink)
	if err != nil {
		if isUniqueViolation(err) {
			httpx.WriteError(w, httpx.NewError(409, "Another label already uses that name"))
			return
		}
		httpx.WriteError(w, httpx.Internal("Could not update label"))
		return
	}
	if str(row, "taskId") == "" {
		// Workspace definitions cascade their name and colour to assignments.
		_, _ = s.Pool.Exec(r.Context(), `update label set name=$2, color=$3, updated_at=now() where workspace_label_id=$1 and task_id is not null`, id, name, color)
	}
	fresh, _ := s.queryOne(r.Context(), `select `+labelResponseCols+` from label where id=$1`, id)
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
	wsID := str(row, "workspaceId")
	if err := s.requireWorkspacePerm(r.Context(), wsID, u.ID, "label", "delete"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.checkWorkspacePermission(r.Context(), wsID, u.ID, "task", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	ctx := r.Context()
	// A task copy is just an assignment: remove it directly.
	if str(row, "taskId") != "" {
		_, _ = s.Pool.Exec(ctx, `delete from label where id=$1`, id)
		httpx.WriteJSON(w, 200, labelJSON(row))
		return
	}
	// Workspace definitions enter a pending state so the deletion can resume.
	if row["deletionStartedAt"] == nil {
		_, _ = s.Pool.Exec(ctx, `update label set deletion_started_at=now(), updated_at=now() where id=$1`, id)
	}
	var copies int
	_ = s.Pool.QueryRow(ctx, `select count(*) from label where workspace_label_id=$1 and task_id is not null`, id).Scan(&copies)
	if copies > labelDeleteBatchSize {
		rows, _ := s.query(ctx, `select id from label where workspace_label_id=$1 and task_id is not null order by created_at, id limit $2`, id, labelDeleteBatchSize)
		for _, c := range rows {
			_, _ = s.Pool.Exec(ctx, `delete from label where id=$1`, str(c, "id"))
		}
		pending, _ := s.queryOne(ctx, `select `+labelResponseCols+` from label where id=$1`, id)
		out := labelJSON(pending)
		out["pendingDeletion"] = true
		httpx.WriteJSON(w, 202, out)
		return
	}
	_, _ = s.Pool.Exec(ctx, `delete from label where workspace_label_id=$1 and task_id is not null`, id)
	_, _ = s.Pool.Exec(ctx, `delete from label where id=$1`, id)
	httpx.WriteJSON(w, 200, labelJSON(row))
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
	if err := s.requireProjectPerm(ctx, projectID, u.ID, "task", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.checkProjectPermission(ctx, projectID, u.ID, "label", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	label, err := s.queryOne(ctx, `select * from label where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Label not found"))
		return
	}
	// Resolve the workspace definition behind a task copy.
	defID := str(label, "workspaceLabelId")
	if defID == "" {
		defID = str(label, "id")
	}
	definition, err := s.queryOne(ctx, `select `+labelResponseCols+` from label where id=$1`, defID)
	if err != nil {
		definition = label
	}
	// A label can only be attached to one task: detach it from its previous one.
	if prev := str(label, "taskId"); prev != "" && prev != body.TaskID {
		_, _ = s.Pool.Exec(ctx, `delete from label where id=$1`, id)
	}
	assigned, err := s.attachLabel(ctx, body.TaskID, definition)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	s.publishProjectTask(projectID, body.TaskID, "TASK_LABEL_UPDATED", "")
	httpx.WriteJSON(w, 200, assigned)
}

func (s *Server) handleUnassignLabel(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id := param(r, "id")
	label, err := s.queryOne(r.Context(), `select * from label where id=$1`, id)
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
	if err := s.requireProjectPerm(r.Context(), projectID, u.ID, "task", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.checkProjectPermission(r.Context(), projectID, u.ID, "label", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `delete from label where id=$1 and task_id=$2`, id, taskID)
	s.publishProjectTask(projectID, taskID, "TASK_LABEL_UPDATED", "")
	httpx.WriteJSON(w, 200, labelJSON(label))
}

func (s *Server) handlePendingLabelDeletions(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	rows, err := s.query(r.Context(), `select l.id, l.name, l.color, l.workspace_id, l.deletion_started_at, l.created_at, l.updated_at, l.task_id
		from label l join workspace_member m on m.workspace_id=l.workspace_id and m.user_id=$1
		where l.task_id is null and l.deletion_started_at is not null order by l.deletion_started_at, l.id`, u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		item := labelJSON(row)
		item["pendingDeletion"] = true
		out = append(out, item)
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleRestoreLabel(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	row, err := s.queryOne(r.Context(), `select * from label where id=$1`, param(r, "id"))
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Label not found"))
		return
	}
	if err := s.requireWorkspacePerm(r.Context(), str(row, "workspaceId"), u.ID, "label", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `update label set deletion_started_at=null, updated_at=now() where id=$1`, str(row, "id"))
	fresh, _ := s.queryOne(r.Context(), `select `+labelResponseCols+` from label where id=$1`, str(row, "id"))
	httpx.WriteJSON(w, 200, fresh)
}

func (s *Server) handleConfirmLabel(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	row, err := s.queryOne(r.Context(), `select * from label where id=$1`, param(r, "id"))
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Label not found"))
		return
	}
	wsID := str(row, "workspaceId")
	if err := s.requireWorkspacePerm(r.Context(), wsID, u.ID, "label", "delete"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.checkWorkspacePermission(r.Context(), wsID, u.ID, "task", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `delete from label where workspace_label_id=$1 and task_id is not null`, str(row, "id"))
	_, _ = s.Pool.Exec(r.Context(), `delete from label where id=$1`, str(row, "id"))
	httpx.WriteJSON(w, 200, labelJSON(row))
}
