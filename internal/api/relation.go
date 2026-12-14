package api

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/neurorune/kaneo/internal/httpx"
)

const relatedTaskCols = `t.id, t.title, t.status, t.priority, t.number, t.project_id, t.assignee_id as user_id, u.name as assignee_name, c.is_final`

func shapeRelatedTask(row map[string]any) map[string]any {
	if row == nil {
		return nil
	}
	isCompleted := boolean(row, "isFinal") || str(row, "status") == "done" || str(row, "status") == "archived"
	return map[string]any{
		"id":           row["id"],
		"title":        row["title"],
		"status":       row["status"],
		"isCompleted":  isCompleted,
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
	typ := body.RelationType
	if typ == "" {
		typ = "related"
	}
	if typ != "subtask" && typ != "blocks" && typ != "related" {
		httpx.WriteError(w, httpx.BadRequest("Invalid relation type"))
		return
	}
	var exists bool
	_ = s.Pool.QueryRow(r.Context(), `select exists(select 1 from task_relation where source_task_id=$1 and target_task_id=$2 and relation_type=$3)`,
		body.SourceTaskID, body.TargetTaskID, typ).Scan(&exists)
	if exists {
		httpx.WriteError(w, httpx.NewError(409, "This relation already exists"))
		return
	}
	id := newID()
	_, err := s.Pool.Exec(r.Context(), `insert into task_relation (id, source_task_id, target_task_id, relation_type, created_at) values($1,$2,$3,$4,now())`,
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
	rows, err := s.query(r.Context(), `select id, source_task_id, target_task_id, relation_type, created_at
		from task_relation where source_task_id=$1 or target_task_id=$1 order by created_at`, taskID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	related := func(id string) map[string]any {
		row, err := s.queryOne(r.Context(), `select `+relatedTaskCols+` from task t
			left join "user" u on u.id=t.assignee_id left join "column" c on c.id=t.column_id where t.id=$1`, id)
		if err != nil {
			return nil
		}
		return shapeRelatedTask(row)
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, map[string]any{
			"id":           row["id"],
			"sourceTaskId": row["sourceTaskId"],
			"targetTaskId": row["targetTaskId"],
			"relationType": row["relationType"],
			"createdAt":    row["createdAt"],
			"sourceTask":   related(str(row, "sourceTaskId")),
			"targetTask":   related(str(row, "targetTaskId")),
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
	rows, err := s.query(r.Context(), `select r.id, r.source_task_id, r.target_task_id, r.relation_type, r.created_at
		from task_relation r join task t on t.id=r.source_task_id where t.project_id=$1 order by r.created_at`, projectID)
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
		httpx.WriteError(w, httpx.NotFound("Relation not found"))
		return
	}
	if err := s.taskRelationAccess(r, str(row, "sourceTaskId")); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `delete from task_relation where id=$1`, id)
	s.publishRelation(r.Context(), str(row, "sourceTaskId"), str(row, "targetTaskId"))
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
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
	var body struct {
		URL          string `json:"url"`
		Title        string `json:"title"`
		ResourceType string `json:"resourceType"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if body.URL == "" {
		httpx.WriteError(w, httpx.BadRequest("URL is required"))
		return
	}
	rt := body.ResourceType
	if rt == "" {
		rt = "url"
	}
	id := newID()
	_, err := s.Pool.Exec(r.Context(), `insert into external_link (id, task_id, resource_type, external_id, url, title, created_at, updated_at)
		values($1,$2,$3,$4,$5,$6,now(),now())`, id, taskID, rt, body.URL, body.URL, body.Title)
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
	_, err := s.Pool.Exec(r.Context(), `update external_link set title=coalesce($3,title),
		metadata=coalesce(nullif($4,''), metadata), updated_at=now() where id=$1 and task_id=$2`, id, taskID, body.Title, metadata)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not update link"))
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
	_, _ = s.Pool.Exec(r.Context(), `delete from external_link where id=$1 and task_id=$2`, id, taskID)
	if projectID, err := s.projectOfTask(r.Context(), taskID); err == nil {
		s.publishProjectTask(projectID, taskID, "TASK_UPDATED", "")
	}
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}
