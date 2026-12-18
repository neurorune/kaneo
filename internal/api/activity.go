package api

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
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
	since := now().AddDate(0, 0, -30)
	rows, err := s.query(r.Context(), `select a.id, a.type, a.created_at, a.content, a.event_data, a.user_id,
		au.name as user_name, au.image as user_image,
		a.external_user_name, a.external_user_avatar, a.external_source,
		t.id as task_id, t.title as task_title, t.number as task_number,
		p.id as project_id, p.slug as project_slug
		from activity a join task t on t.id=a.task_id join project p on p.id=t.project_id
		left join "user" au on au.id=a.user_id
		where p.workspace_id=$1 and p.archived_at is null and a.created_at >= $2
		order by a.created_at desc, a.id desc limit 20`, wsID, since)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	// Status events only store slugs; attach current column names where the
	// slug is unambiguous in that project.
	statusNames := map[string]string{}
	cols, _ := s.query(r.Context(), `select project_id, slug, name from "column" where project_id in (select id from project where workspace_id=$1)`, wsID)
	for _, c := range cols {
		key := str(c, "projectId") + "\x00" + str(c, "slug")
		if _, exists := statusNames[key]; exists {
			statusNames[key] = ""
		} else {
			statusNames[key] = str(c, "name")
		}
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		var eventData any
		if raw, ok := row["eventData"].(json.RawMessage); ok {
			_ = json.Unmarshal(raw, &eventData)
		} else {
			eventData = row["eventData"]
		}
		if str(row, "type") == "status_changed" {
			if m, ok := eventData.(map[string]any); ok {
				projectID := str(row, "projectId")
				for _, pair := range [][2]string{{"oldStatus", "oldStatusName"}, {"newStatus", "newStatusName"}} {
					if slug, ok := m[pair[0]].(string); ok {
						if name := statusNames[projectID+"\x00"+slug]; name != "" {
							m[pair[1]] = name
						}
					}
				}
				eventData = m
			}
		}
		out = append(out, map[string]any{
			"id":                 row["id"],
			"type":               row["type"],
			"createdAt":          row["createdAt"],
			"eventData":          eventData,
			"excerpt":            commentExcerpt(str(row, "content")),
			"userId":             row["userId"],
			"userName":           row["userName"],
			"userImage":          row["userImage"],
			"externalUserName":   row["externalUserName"],
			"externalUserAvatar": row["externalUserAvatar"],
			"taskId":             row["taskId"],
			"taskTitle":          row["taskTitle"],
			"taskNumber":         row["taskNumber"],
			"projectId":          row["projectId"],
			"projectSlug":        row["projectSlug"],
		})
	}
	httpx.WriteJSON(w, 200, out)
}

const excerptLength = 240

// commentExcerpt turns stored editor markup into a short plain-text preview.
func commentExcerpt(content string) any {
	if content == "" {
		return nil
	}
	text := content
	text = regexpReplaceImages(text)
	text = regexpReplaceLinks(text)
	text = regexpReplaceTags(text)
	text = strings.Join(strings.Fields(text), " ")
	if text == "" {
		return nil
	}
	runes := []rune(text)
	if len(runes) > excerptLength {
		return strings.TrimSpace(string(runes[:excerptLength-1])) + "…"
	}
	return text
}

func regexpReplaceImages(s string) string {
	re := regexp.MustCompile(`!\[[^\]]*\]\([^)]*\)`)
	return re.ReplaceAllString(s, " ")
}

func regexpReplaceLinks(s string) string {
	re := regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
	return re.ReplaceAllString(s, "$1")
}

func regexpReplaceTags(s string) string {
	re := regexp.MustCompile(`<[^>]*>`)
	return re.ReplaceAllString(s, " ")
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
	if strings.TrimSpace(content) == "" {
		httpx.WriteError(w, httpx.BadRequest("Comment is required"))
		return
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
	s.notifyComment(r.Context(), projectID, taskID, u.ID, content)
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
	row, err := s.queryOne(r.Context(), `select * from activity where id=$1 and type='comment'`, id)
	if err != nil || str(row, "userId") != u.ID {
		httpx.WriteError(w, httpx.NotFound("Comment not found or you are not the author"))
		return
	}
	projectID, err := s.projectOfTask(r.Context(), str(row, "taskId"))
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Comment not found or you are not the author"))
		return
	}
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	content := body.Comment
	if content == "" {
		content = body.Content
	}
	_, _ = s.Pool.Exec(r.Context(), `update activity set content=$2, updated_at=now() where id=$1`, id, content)
	fresh, _ := s.activityRow(r, id)
	s.publishProjectTask(projectID, str(row, "taskId"), "COMMENT_UPDATED", "")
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
	row, err := s.queryOne(r.Context(), `select * from activity where id=$1 and type='comment'`, id)
	if err != nil || str(row, "userId") != u.ID {
		httpx.WriteError(w, httpx.NotFound("Comment not found or you are not the author"))
		return
	}
	projectID, err := s.projectOfTask(r.Context(), str(row, "taskId"))
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Comment not found or you are not the author"))
		return
	}
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	shaped, _ := s.activityRow(r, id)
	_, _ = s.Pool.Exec(r.Context(), `delete from activity where id=$1`, id)
	s.publishProjectTask(projectID, str(row, "taskId"), "COMMENT_UPDATED", "")
	httpx.WriteJSON(w, 200, shaped)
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
	rows, err := s.query(r.Context(), `select a.id, a.task_id, a.user_id, a.content, a.created_at, a.updated_at,
		u.name as user_name, u.email as user_email, u.image as user_image
		from activity a left join "user" u on u.id=a.user_id
		where a.task_id=$1 and a.type='comment' order by a.created_at, a.id`, taskID)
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

// parseMentionIDs extracts ids from the editor's mention markup.
func parseMentionIDs(content string) []string {
	seen := map[string]bool{}
	out := []string{}
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, m := range mentionTagPattern.FindAllStringSubmatch(content, -1) {
		add(m[1])
	}
	for _, tag := range spanTagPattern.FindAllString(content, -1) {
		if !strings.Contains(tag, `data-type="kaneo-mention"`) {
			continue
		}
		if m := tagIDPattern.FindStringSubmatch(tag); m != nil {
			add(m[1])
		}
	}
	return out
}

var (
	mentionTagPattern = regexp.MustCompile(`(?is)<kaneo-mention[^>]*\bid="([^"]+)"`)
	spanTagPattern    = regexp.MustCompile(`(?is)<span[^>]*>`)
	tagIDPattern      = regexp.MustCompile(`(?is)\b(?:data-)?id="([^"]+)"`)
)

// notifyMentions notifies workspace members newly mentioned in content and
// returns the ids it handled.
func (s *Server) notifyMentions(ctx context.Context, projectID, taskID, actorID, before, after string) map[string]bool {
	handled := map[string]bool{}
	previous := map[string]bool{}
	for _, id := range parseMentionIDs(before) {
		previous[id] = true
	}
	for _, id := range parseMentionIDs(after) {
		if id == actorID || previous[id] {
			continue
		}
		if _, _, err := s.requireWorkspaceMembership(ctx, mustWorkspaceID(ctx, s, projectID), id); err != nil {
			continue
		}
		if s.projectAccessAllowed(ctx, projectID, id) != nil {
			continue
		}
		s.pushNotification(ctx, id, "task_mention", "", map[string]any{
			"taskTitle":     taskTitle(ctx, s, taskID),
			"projectId":     projectID,
			"workspaceId":   mustWorkspaceID(ctx, s, projectID),
			"mentionerName": "",
		}, taskID, "task")
		handled[id] = true
	}
	return handled
}

func taskTitle(ctx context.Context, s *Server, taskID string) string {
	var title string
	_ = s.Pool.QueryRow(ctx, `select title from task where id=$1`, taskID).Scan(&title)
	return title
}

func mustWorkspaceID(ctx context.Context, s *Server, projectID string) string {
	ws, _ := s.workspaceOfProject(ctx, projectID)
	return ws
}

// notifyComment mirrors upstream: mentioned members get task_mention, and the
// assignee gets task_comment unless already mentioned.
func (s *Server) notifyComment(ctx context.Context, projectID, taskID, actorID, content string) {
	handled := s.notifyMentions(ctx, projectID, taskID, actorID, "", content)
	var assignee string
	_ = s.Pool.QueryRow(ctx, `select coalesce(assignee_id,'') from task where id=$1`, taskID).Scan(&assignee)
	if assignee == "" || assignee == actorID || handled[assignee] {
		return
	}
	s.pushNotification(ctx, assignee, "task_comment", "", map[string]any{
		"taskTitle":      taskTitle(ctx, s, taskID),
		"projectId":      projectID,
		"workspaceId":    mustWorkspaceID(ctx, s, projectID),
		"commentPreview": truncateRunes(content, 160),
	}, taskID, "task")
}
