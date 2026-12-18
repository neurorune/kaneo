package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/neurorune/kaneo/internal/httpx"
)

const relatedTaskCols = `t.id, t.title, t.status, t.priority, t.number, t.project_id, t.assignee_id as user_id,
	t.column_id, t.completed_before_archive, u.name as assignee_name,
	(select coalesce(min(c.is_final),0) from "column" c where c.project_id=t.project_id and c.slug=t.status
		and (t.column_id is null or c.id=t.column_id)) as subtask_completed,
	(exists(select 1 from "column" c where c.project_id=t.project_id and c.slug=t.status and c.is_final)) as task_completed`

func shapeRelatedTask(row map[string]any, relationType string) map[string]any {
	if row == nil {
		return nil
	}
	completed := boolean(row, "taskCompleted")
	if relationType == "subtask" {
		completed = boolean(row, "subtaskCompleted")
		if str(row, "status") == "archived" {
			completed = boolean(row, "completedBeforeArchive")
		}
	}
	return map[string]any{
		"id":           row["id"],
		"title":        row["title"],
		"status":       row["status"],
		"isCompleted":  completed,
		"priority":     row["priority"],
		"number":       row["number"],
		"projectId":    row["projectId"],
		"userId":       row["userId"],
		"assigneeName": row["assigneeName"],
	}
}

func (s *Server) taskRelationAccess(r *http.Request, taskID string) error {
	u := userFrom(r.Context())
	projectID, err := s.projectOfTask(r.Context(), taskID)
	if err != nil {
		return err
	}
	return s.projectAccessAllowed(r.Context(), projectID, u.ID)
}

// taskPermission checks a workspace permission on the project owning a task.
// Project access must already have been enforced.
func (s *Server) taskPermission(ctx context.Context, taskID, userID, resource, action string) error {
	projectID, err := s.projectOfTask(ctx, taskID)
	if err != nil {
		return err
	}
	return s.checkProjectPermission(ctx, projectID, userID, resource, action)
}

func (s *Server) handleCreateRelation(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SourceTaskID string `json:"sourceTaskId"`
		TargetTaskID string `json:"targetTaskId"`
		RelationType string `json:"relationType"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if body.SourceTaskID == "" || body.TargetTaskID == "" || body.SourceTaskID == body.TargetTaskID {
		httpx.WriteError(w, httpx.BadRequest("Two distinct task ids are required"))
		return
	}
	if err := s.taskRelationAccess(r, body.SourceTaskID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.taskRelationAccess(r, body.TargetTaskID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	// Upstream scopes relation writes to the source task's workspace.
	if err := s.taskPermission(r.Context(), body.SourceTaskID, userFrom(r.Context()).ID, "task", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	sourceWS, err := s.workspaceOfTask(r.Context(), body.SourceTaskID)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Source task not found"))
		return
	}
	targetWS, err := s.workspaceOfTask(r.Context(), body.TargetTaskID)
	if err != nil || targetWS != sourceWS {
		httpx.WriteError(w, httpx.NotFound("Target task not found"))
		return
	}
	typ := body.RelationType
	if typ == "" {
		typ = "related"
	}
	if typ != "subtask" && typ != "blocks" && typ != "related" {
		httpx.WriteError(w, httpx.BadRequest("Invalid relation type"))
		return
	}
	var exists bool
	_ = s.Pool.QueryRow(r.Context(), `select exists(select 1 from task_relation where relation_type=$3
		and ((source_task_id=$1 and target_task_id=$2) or (source_task_id=$2 and target_task_id=$1)))`,
		body.SourceTaskID, body.TargetTaskID, typ).Scan(&exists)
	if exists {
		httpx.WriteError(w, httpx.NewError(409, "This relation already exists"))
		return
	}
	id := newID()
	_, err = s.Pool.Exec(r.Context(), `insert into task_relation (id, source_task_id, target_task_id, relation_type, created_at) values($1,$2,$3,$4,now())`,
		id, body.SourceTaskID, body.TargetTaskID, typ)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not create relation"))
		return
	}
	row, _ := s.queryOne(r.Context(), `select id, source_task_id, target_task_id, relation_type, created_at from task_relation where id=$1`, id)
	s.publishRelation(r.Context(), body.SourceTaskID, body.TargetTaskID)
	httpx.WriteJSON(w, 200, row)
}

func (s *Server) publishRelation(ctx context.Context, sourceID, targetID string) {
	msg := map[string]any{"type": "TASK_RELATION_UPDATED", "sourceTaskId": sourceID, "targetTaskId": targetID}
	if projectID, err := s.projectOfTask(ctx, sourceID); err == nil {
		s.Hub.PublishProject(projectID, msg, "")
	}
}

func (s *Server) handleTaskRelations(w http.ResponseWriter, r *http.Request) {
	taskID := param(r, "taskId")
	if err := s.taskRelationAccess(r, taskID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	u := userFrom(r.Context())
	wsID, err := s.workspaceOfTask(r.Context(), taskID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	rows, err := s.query(r.Context(), `select id, source_task_id, target_task_id, relation_type, created_at
		from task_relation where source_task_id=$1 or target_task_id=$1 order by created_at`, taskID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	related := func(id string) map[string]any {
		row, err := s.queryOne(r.Context(), `select `+relatedTaskCols+` from task t
			left join "user" u on u.id=t.assignee_id where t.id=$1`, id)
		if err != nil {
			return nil
		}
		projectID := str(row, "projectId")
		projectWS, err := s.workspaceOfProject(r.Context(), projectID)
		if err != nil || projectWS != wsID {
			return nil
		}
		if s.projectAccessAllowed(r.Context(), projectID, u.ID) != nil {
			return nil
		}
		return row
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		source := related(str(row, "sourceTaskId"))
		target := related(str(row, "targetTaskId"))
		// Endpoints outside the caller's workspace access are dropped rather
		// than leaking a dangling id.
		if source == nil || target == nil {
			continue
		}
		relType := str(row, "relationType")
		out = append(out, map[string]any{
			"id":           row["id"],
			"sourceTaskId": row["sourceTaskId"],
			"targetTaskId": row["targetTaskId"],
			"relationType": relType,
			"createdAt":    row["createdAt"],
			"sourceTask":   shapeRelatedTask(source, relType),
			"targetTask":   shapeRelatedTask(target, relType),
		})
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleProjectRelations(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	// Both endpoints must live in the project so the list view never gets a
	// dangling end.
	rows, err := s.query(r.Context(), `select r.id, r.source_task_id, r.target_task_id, r.relation_type, r.created_at
		from task_relation r where r.source_task_id in (select id from task where project_id=$1)
		and r.target_task_id in (select id from task where project_id=$1) order by r.created_at`, projectID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, 200, obj(rows))
}

func (s *Server) handleDeleteRelation(w http.ResponseWriter, r *http.Request) {
	id := param(r, "id")
	row, err := s.queryOne(r.Context(), `select * from task_relation where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Task relation not found"))
		return
	}
	if err := s.taskRelationAccess(r, str(row, "sourceTaskId")); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.taskPermission(r.Context(), str(row, "sourceTaskId"), userFrom(r.Context()).ID, "task", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.taskRelationAccess(r, str(row, "targetTaskId")); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `delete from task_relation where id=$1`, id)
	s.publishRelation(r.Context(), str(row, "sourceTaskId"), str(row, "targetTaskId"))
	httpx.WriteJSON(w, 200, map[string]any{
		"id": row["id"], "sourceTaskId": row["sourceTaskId"], "targetTaskId": row["targetTaskId"],
		"relationType": row["relationType"], "createdAt": row["createdAt"],
	})
}

// ---- external links --------------------------------------------------------

func (s *Server) handleListExternalLinks(w http.ResponseWriter, r *http.Request) {
	taskID := param(r, "taskId")
	if err := s.taskRelationAccess(r, taskID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	rows, err := s.taskExternalLinks(r, taskID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, 200, obj(rows))
}

func (s *Server) shapeExternalLink(row map[string]any) map[string]any {
	if row == nil {
		return nil
	}
	var metadata any
	if raw, ok := row["metadata"].(json.RawMessage); ok {
		_ = json.Unmarshal(raw, &metadata)
	} else if v, ok := row["metadata"].(string); ok && v != "" {
		_ = json.Unmarshal([]byte(v), &metadata)
	}
	return map[string]any{
		"id":            row["id"],
		"taskId":        row["taskId"],
		"integrationId": row["integrationId"],
		"resourceType":  row["resourceType"],
		"externalId":    row["externalId"],
		"url":           row["url"],
		"title":         row["title"],
		"metadata":      metadata,
		"createdAt":     row["createdAt"],
		"updatedAt":     row["updatedAt"],
	}
}

func (s *Server) handleCreateExternalLink(w http.ResponseWriter, r *http.Request) {
	taskID := param(r, "taskId")
	if err := s.taskRelationAccess(r, taskID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.taskPermission(r.Context(), taskID, userFrom(r.Context()).ID, "task", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		URL          string          `json:"url"`
		Title        string          `json:"title"`
		ResourceType string          `json:"resourceType"`
		Metadata     json.RawMessage `json:"metadata"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if body.URL == "" {
		httpx.WriteError(w, httpx.BadRequest("URL is required"))
		return
	}
	lowerURL := strings.ToLower(strings.TrimSpace(body.URL))
	for _, scheme := range []string{"javascript:", "data:", "vbscript:", "file:", "blob:"} {
		if strings.HasPrefix(lowerURL, scheme) {
			httpx.WriteError(w, httpx.BadRequest("URL scheme is not allowed"))
			return
		}
	}
	rt := body.ResourceType
	if rt == "" {
		rt = "url"
	}
	if rt != "url" && rt != "pull_request" {
		httpx.WriteError(w, httpx.BadRequest("Invalid resource type"))
		return
	}
	if rt == "pull_request" && !strings.HasPrefix(lowerURL, "http://") && !strings.HasPrefix(lowerURL, "https://") {
		httpx.WriteError(w, httpx.BadRequest("Pull request links must use HTTP or HTTPS"))
		return
	}
	var metadata any
	if len(body.Metadata) > 0 && string(body.Metadata) != "null" {
		if rt != "pull_request" {
			httpx.WriteError(w, httpx.BadRequest("Metadata is only accepted for pull request links"))
			return
		}
		metadata = string(body.Metadata)
	}
	id := newID()
	_, err := s.Pool.Exec(r.Context(), `insert into external_link (id, task_id, resource_type, external_id, url, title, metadata, created_at, updated_at)
		values($1,$2,$3,$4,$5,$6,$7,now(),now())`, id, taskID, rt, body.URL, body.URL, body.Title, metadata)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not create link"))
		return
	}
	row, _ := s.queryOne(r.Context(), `select id, task_id, integration_id, resource_type, external_id, url, title, metadata, created_at, updated_at from external_link where id=$1`, id)
	if projectID, err := s.projectOfTask(r.Context(), taskID); err == nil {
		s.publishProjectTask(projectID, taskID, "TASK_UPDATED", "")
	}
	httpx.WriteJSON(w, 200, s.shapeExternalLink(row))
}

func (s *Server) handleUpdateExternalLink(w http.ResponseWriter, r *http.Request) {
	taskID := param(r, "taskId")
	id := param(r, "id")
	if err := s.taskRelationAccess(r, taskID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.taskPermission(r.Context(), taskID, userFrom(r.Context()).ID, "task", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		Title    *string         `json:"title"`
		Metadata json.RawMessage `json:"metadata"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	metadata := ""
	if len(body.Metadata) > 0 {
		metadata = string(body.Metadata)
	}
	res, err := s.Pool.Exec(r.Context(), `update external_link set title=coalesce($3,title),
		metadata=coalesce(nullif($4,''), metadata), updated_at=now() where id=$1 and task_id=$2 and integration_id is null`, id, taskID, body.Title, metadata)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not update link"))
		return
	}
	if res.RowsAffected() == 0 {
		httpx.WriteError(w, httpx.NotFound("External link not found"))
		return
	}
	row, _ := s.queryOne(r.Context(), `select id, task_id, integration_id, resource_type, external_id, url, title, metadata, created_at, updated_at from external_link where id=$1`, id)
	httpx.WriteJSON(w, 200, s.shapeExternalLink(row))
}

func (s *Server) handleDeleteExternalLink(w http.ResponseWriter, r *http.Request) {
	taskID := param(r, "taskId")
	id := param(r, "id")
	if err := s.taskRelationAccess(r, taskID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.taskPermission(r.Context(), taskID, userFrom(r.Context()).ID, "task", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	res, _ := s.Pool.Exec(r.Context(), `delete from external_link where id=$1 and task_id=$2`, id, taskID)
	if res.RowsAffected() == 0 {
		httpx.WriteError(w, httpx.NotFound("External link not found"))
		return
	}
	if projectID, err := s.projectOfTask(r.Context(), taskID); err == nil {
		s.publishProjectTask(projectID, taskID, "TASK_UPDATED", "")
	}
	httpx.WriteJSON(w, 200, map[string]any{"id": id})
}
