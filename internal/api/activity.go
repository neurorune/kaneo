package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/neurorune/kaneo/internal/httpx"
)

func (s *Server) activityRow(r *http.Request, id string) (map[string]any, error) {
	row, err := s.queryOne(r.Context(), `select a.*, u.name as user_name, u.email as user_email, u.image as user_image
		from activity a left join "user" u on u.id=a.user_id where a.id=$1`, id)
	if err != nil {
		return nil, err
	}
	return shapeActivity(row), nil
}

func shapeActivity(row map[string]any) map[string]any {
	if row == nil {
		return nil
	}
	var eventData any
	if raw, ok := row["eventData"].(json.RawMessage); ok {
		var parsed any
		if json.Unmarshal(raw, &parsed) == nil {
			eventData = parsed
		}
	} else {
		eventData = row["eventData"]
	}
	return map[string]any{
		"id":                 row["id"],
		"taskId":             row["taskId"],
		"type":               row["type"],
		"createdAt":          row["createdAt"],
		"updatedAt":          row["updatedAt"],
		"userId":             row["userId"],
		"content":            row["content"],
		"eventData":          eventData,
		"externalUserName":   row["externalUserName"],
		"externalUserAvatar": row["externalUserAvatar"],
		"externalSource":     row["externalSource"],
		"externalUrl":        row["externalUrl"],
		"user": map[string]any{
			"id":    row["userId"],
			"name":  row["userName"],
			"email": row["userEmail"],
			"image": row["userImage"],
		},
	}
}

func (s *Server) handleListActivity(w http.ResponseWriter, r *http.Request) {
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
	limit := httpx.QueryInt(r, "limit", 200, 1, 500)
	rows, err := s.query(r.Context(), `select a.*, u.name as user_name, u.email as user_email, u.image as user_image
		from activity a left join "user" u on u.id=a.user_id where a.task_id=$1
		order by a.created_at desc, a.id desc limit $2`, taskID, limit)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, shapeActivity(row))
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleWorkspaceActivity(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	wsID := param(r, "workspaceId")
	if _, _, err := s.requireWorkspaceMembership(r.Context(), wsID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	limit := httpx.QueryInt(r, "limit", 50, 1, 200)
	rows, err := s.query(r.Context(), `select a.*, u.name as user_name, u.email as user_email, u.image as user_image,
		t.title as task_title, p.name as project_name, p.slug as project_slug
		from activity a join task t on t.id=a.task_id join project p on p.id=t.project_id
		left join "user" u on u.id=a.user_id
		where p.workspace_id=$1 order by a.created_at desc limit $2`, wsID, limit)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		item := shapeActivity(row)
		item["taskTitle"] = row["taskTitle"]
		item["projectName"] = row["projectName"]
		item["projectSlug"] = row["projectSlug"]
		out = append(out, item)
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleCreateComment(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var body struct {
		TaskID  string `json:"taskId"`
		Comment string `json:"comment"`
		Content string `json:"content"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	taskID := body.TaskID
	if taskID == "" {
		taskID = param(r, "taskId")
	}
	content := body.Comment
	if content == "" {
		content = body.Content
	}
	projectID, err := s.projectOfTask(r.Context(), taskID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	id := newID()
	_, err = s.Pool.Exec(r.Context(), `insert into activity (id, task_id, type, created_at, updated_at, content, user_id) values($1,$2,'comment',now(),now(),$3,$4)`,
		id, taskID, content, u.ID)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not create comment"))
		return
	}
	s.notifyTaskParticipants(r, projectID, taskID, u.ID, "task_comment", "New comment")
	s.publishProjectTask(projectID, taskID, "COMMENT_UPDATED", "")
	row, _ := s.activityRow(r, id)
	httpx.WriteJSON(w, 200, row)
}

func (s *Server) handleUpdateComment(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var body struct {
		ActivityID string `json:"activityId"`
		Comment    string `json:"comment"`
		Content    string `json:"content"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	id := body.ActivityID
	if id == "" {
		id = param(r, "id")
	}
	row, err := s.queryOne(r.Context(), `select * from activity where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Comment not found"))
		return
	}
	if str(row, "userId") != u.ID {
		httpx.WriteError(w, httpx.Forbidden("You can only edit your own comments"))
		return
	}
	content := body.Comment
	if content == "" {
		content = body.Content
	}
	_, _ = s.Pool.Exec(r.Context(), `update activity set content=$2, updated_at=now() where id=$1`, id, content)
	fresh, _ := s.activityRow(r, id)
	httpx.WriteJSON(w, 200, fresh)
}

func (s *Server) handleDeleteComment(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var body struct {
		ActivityID string `json:"activityId"`
	}
	_ = s.body(r, &body)
	id := body.ActivityID
	if id == "" {
		id = param(r, "id")
	}
	row, err := s.queryOne(r.Context(), `select * from activity where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Comment not found"))
		return
	}
	if str(row, "userId") != u.ID {
		httpx.WriteError(w, httpx.Forbidden("You can only delete your own comments"))
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `delete from activity where id=$1`, id)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleListComments(w http.ResponseWriter, r *http.Request) {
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
	rows, err := s.query(r.Context(), `select c.id, c.task_id, c.user_id, c.content, c.created_at, c.updated_at,
		u.name as user_name, u.email as user_email, u.image as user_image
		from comment c left join "user" u on u.id=c.user_id where c.task_id=$1 order by c.created_at`, taskID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, map[string]any{
			"id": row["id"], "taskId": row["taskId"], "userId": row["userId"],
			"content": row["content"], "createdAt": row["createdAt"], "updatedAt": row["updatedAt"],
			"user": map[string]any{"id": row["userId"], "name": row["userName"], "email": row["userEmail"], "image": row["userImage"]},
		})
	}
	httpx.WriteJSON(w, 200, out)
}

// notifyTaskParticipants inserts in-app notifications for the assignee and
// previous commenters, excluding the actor.
func (s *Server) notifyTaskParticipants(r *http.Request, projectID, taskID, actorID, kind, title string) {
	ctx := r.Context()
	rows, _ := s.query(ctx, `select distinct u.id from (
		select assignee_id as id from task where id=$1 and assignee_id is not null
		union select user_id as id from activity where task_id=$1 and user_id is not null
	) users join "user" u on u.id=users.id where u.id <> $2`, taskID, actorID)
	taskTitle := ""
	_ = s.Pool.QueryRow(ctx, `select title from task where id=$1`, taskID).Scan(&taskTitle)
	ws, _ := s.workspaceOfProject(ctx, projectID)
	eventData, _ := json.Marshal(map[string]any{"taskTitle": taskTitle, "projectId": projectID, "workspaceId": ws})
	var notifType = kind
	var eventJSON = string(eventData)
	for _, row := range rows {
		id := newID()
		_, _ = s.Pool.Exec(ctx, `insert into notification (id, title, content, type, is_read, resource_id, resource_type, created_at, updated_at, user_id, event_data)
			values($1,$2,null,$3,false,$4,'task',now(),now(),$5,$6)`, id, title, notifType, taskID, str(row, "id"), eventJSON)
		s.Hub.PublishUser(str(row, "id"), map[string]any{"type": "NOTIFICATION_CREATED", "notificationId": id})
	}
}

var _ = strings.TrimSpace
