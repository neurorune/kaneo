package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/neurorune/kaneo/internal/dbx"
	"github.com/neurorune/kaneo/internal/httpx"
)

var projectColumns = `id, workspace_id, slug, icon, name, description, created_at, is_public,
	archived_at, position, last_task_number, background_version, include_subtasks`

func projectJSON(row map[string]any) map[string]any {
	if row == nil {
		return nil
	}
	return map[string]any{
		"id":                row["id"],
		"workspaceId":       row["workspaceId"],
		"slug":              row["slug"],
		"icon":              row["icon"],
		"name":              row["name"],
		"description":       row["description"],
		"createdAt":         row["createdAt"],
		"isPublic":          row["isPublic"],
		"archivedAt":        row["archivedAt"],
		"position":          row["position"],
		"lastTaskNumber":    row["lastTaskNumber"],
		"backgroundVersion": row["backgroundVersion"],
		"includeSubtasks":   row["includeSubtasks"],
	}
}

func (s *Server) projectRow(r *http.Request, id string) (map[string]any, error) {
	return s.queryOne(r.Context(), `select `+projectColumns+` from project where id=$1`, id)
}

func (s *Server) handleListProjects(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	wsID := r.URL.Query().Get("workspaceId")
	includeArchived := r.URL.Query().Get("includeArchived") == "true"
	if wsID == "" {
		httpx.WriteError(w, httpx.BadRequest("workspaceId is required"))
		return
	}
	if _, _, err := s.requireWorkspaceMembership(r.Context(), wsID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	query := `select ` + projectColumns + ` from project where workspace_id=$1`
	if !includeArchived {
		query += ` and archived_at is null`
	}
	query += ` and (not exists (select 1 from workspace_member_access a where a.workspace_id=$1 and a.user_id=$2 and a.project_access='selected')
		or id in (select project_id from workspace_member_project where workspace_id=$1 and user_id=$2)
		or exists (select 1 from "user" where id=$2 and coalesce(role,'') like '%admin%'))`
	query += ` order by position, created_at, id`
	rows, err := s.query(r.Context(), query, wsID, u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		p := projectJSON(row)
		stats, _ := s.queryOne(r.Context(), `select count(*) as total,
			coalesce(sum(case when status in ('done','archived') then 1 else 0 end), 0) as completed,
			min(case when due_date is not null and status not in ('done','archived') then due_date else null end) as due_date
			from task where project_id=$1`, str(row, "id"))
		total := num(stats, "total")
		completed := num(stats, "completed")
		pct := 0
		if total > 0 {
			pct = int(float64(completed)/float64(total)*100 + 0.5)
		}
		p["statistics"] = map[string]any{
			"totalTasks":           total,
			"completionPercentage": pct,
			"dueDate":              stats["dueDate"],
		}
		p["archivedTasks"] = []any{}
		p["plannedTasks"] = []any{}
		p["columns"] = []any{}
		out = append(out, p)
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleGetProject(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id := param(r, "projectId")
	if err := s.projectAccessAllowed(r.Context(), id, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	row, err := s.projectRow(r, id)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, 200, projectJSON(row))
}

func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var body struct {
		Name        string  `json:"name"`
		WorkspaceID string  `json:"workspaceId"`
		Slug        string  `json:"slug"`
		Icon        *string `json:"icon"`
		Description *string `json:"description"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if strings.TrimSpace(body.Name) == "" || body.WorkspaceID == "" {
		httpx.WriteError(w, httpx.BadRequest("Name and workspaceId are required"))
		return
	}
	if _, _, err := s.requireWorkspaceMembership(r.Context(), body.WorkspaceID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	slug := strings.TrimSpace(body.Slug)
	if slug == "" {
		slug = slugify(body.Name)
	}
	var pos int
	_ = s.Pool.QueryRow(r.Context(), `select coalesce(max(position),-1)+1 from project where workspace_id=$1`, body.WorkspaceID).Scan(&pos)
	id := newID()
	_, err := s.Pool.Exec(r.Context(), `insert into project (id, workspace_id, slug, icon, name, description, created_at, is_public, position, last_task_number)
		values($1,$2,$3,$4,$5,$6,now(),false,$7,0)`, id, body.WorkspaceID, slug, body.Icon, strings.TrimSpace(body.Name), body.Description, pos)
	if err != nil {
		logErr("create project", err)
		httpx.WriteError(w, httpx.Internal("Could not create project"))
		return
	}
	// Default columns match the upstream template.
	defaultColumns := []struct {
		name, slug string
		final      bool
	}{
		{"To Do", "to-do", false},
		{"In Progress", "in-progress", false},
		{"In Review", "in-review", false},
		{"Done", "done", true},
	}
	for i, c := range defaultColumns {
		_, _ = s.Pool.Exec(r.Context(), `insert into "column" (id, project_id, name, slug, position, is_final, created_at, updated_at)
			values($1,$2,$3,$4,$5,$6,now(),now())`, newID(), id, c.name, c.slug, i, c.final)
	}
	row, _ := s.projectRow(r, id)
	s.publishProject(body.WorkspaceID, id, "PROJECT_CREATED", nil)
	httpx.WriteJSON(w, 200, projectJSON(row))
}

func (s *Server) handleUpdateProject(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id := param(r, "projectId")
	if err := s.projectAccessAllowed(r.Context(), id, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		Name            *string `json:"name"`
		Slug            *string `json:"slug"`
		Icon            *string `json:"icon"`
		Description     *string `json:"description"`
		IsPublic        *bool   `json:"isPublic"`
		IncludeSubtasks *bool   `json:"includeSubtasks"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, err := s.Pool.Exec(r.Context(), `update project set
		name=coalesce($2,name), slug=coalesce($3,slug), icon=$4, description=$5,
		is_public=coalesce($6,is_public), include_subtasks=coalesce($7,include_subtasks) where id=$1`,
		id, body.Name, body.Slug, body.Icon, body.Description, body.IsPublic, body.IncludeSubtasks)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not update project"))
		return
	}
	row, _ := s.projectRow(r, id)
	s.publishProject("", id, "PROJECT_UPDATED", nil)
	httpx.WriteJSON(w, 200, projectJSON(row))
}

func (s *Server) handleDeleteProject(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id := param(r, "projectId")
	if err := s.projectAccessAllowed(r.Context(), id, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	ws, _ := s.workspaceOfProject(r.Context(), id)
	_, err := s.Pool.Exec(r.Context(), `delete from project where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not delete project"))
		return
	}
	s.publishProject(ws, id, "PROJECT_DELETED", nil)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleMoveProject(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id := param(r, "projectId")
	if err := s.projectAccessAllowed(r.Context(), id, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		WorkspaceID string `json:"workspaceId"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if _, _, err := s.requireWorkspaceMembership(r.Context(), body.WorkspaceID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var pos int
	_ = s.Pool.QueryRow(r.Context(), `select coalesce(max(position),-1)+1 from project where workspace_id=$1`, body.WorkspaceID).Scan(&pos)
	_, err := s.Pool.Exec(r.Context(), `update project set workspace_id=$2, position=$3 where id=$1`, id, body.WorkspaceID, pos)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not move project"))
		return
	}
	row, _ := s.projectRow(r, id)
	httpx.WriteJSON(w, 200, map[string]any{"project": projectJSON(row), "unassignedTaskCount": 0})
}

func (s *Server) handleReorderProjects(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var body struct {
		WorkspaceID string `json:"workspaceId"`
		Projects    []struct {
			ID       string `json:"id"`
			Position int    `json:"position"`
		} `json:"projects"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if _, _, err := s.requireWorkspaceMembership(r.Context(), body.WorkspaceID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	for _, p := range body.Projects {
		_, _ = s.Pool.Exec(r.Context(), `update project set position=$3 where id=$1 and workspace_id=$2`, p.ID, body.WorkspaceID, p.Position)
	}
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

// ---- public project --------------------------------------------------------

func (s *Server) handlePublicProject(w http.ResponseWriter, r *http.Request) {
	id := param(r, "id")
	row, err := s.projectRow(r, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Project not found"))
		return
	}
	if !boolean(row, "isPublic") {
		httpx.WriteError(w, httpx.NotFound("Project not found"))
		return
	}
	ctx := r.Context()
	page := httpx.QueryInt(r, "page", 1, 1, 1_000_000)
	limit := httpx.QueryInt(r, "limit", 100, 1, 200)
	offset := (page - 1) * limit
	var total int
	_ = s.Pool.QueryRow(ctx, `select count(*) from task where project_id=$1`, id).Scan(&total)
	rows, err := s.query(ctx, `select `+taskSelect+` from task t where t.project_id=$1 order by t.position, t.id limit `+strconv.Itoa(limit)+` offset `+strconv.Itoa(offset), id)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	cols, _ := s.query(ctx, `select id, project_id, name, slug, position, icon, color, is_final, created_at, updated_at from "column" where project_id=$1 order by position, id`, id)
	boardCols := make([]map[string]any, 0, len(cols))
	indexOfCol := map[string]int{}
	for _, c := range cols {
		indexOfCol[str(c, "id")] = len(boardCols)
		boardCols = append(boardCols, map[string]any{
			"id":       c["slug"],
			"pageKey":  c["id"],
			"slug":     c["slug"],
			"name":     c["name"],
			"icon":     c["icon"],
			"isFinal":  c["isFinal"],
			"position": c["position"],
			"tasks":    []map[string]any{},
		})
	}
	planned := []map[string]any{}
	archived := []map[string]any{}
	for _, t := range rows {
		labels, _ := s.taskLabels(r, str(t, "id"))
		bt := map[string]any{
			"id":                  t["id"],
			"title":               t["title"],
			"number":              t["number"],
			"description":         t["description"],
			"descriptionDeferred": false,
			"status":              t["status"],
			"priority":            t["priority"],
			"startDate":           t["startDate"],
			"dueDate":             t["dueDate"],
			"recurrence":          t["recurrence"],
			"position":            t["position"],
			"createdAt":           t["createdAt"],
			"userId":              t["userId"],
			"assigneeName":        nil,
			"assigneeId":          nil,
			"assigneeImage":       nil,
			"projectId":           t["projectId"],
			"isSubtask":           false,
			"subtaskCounts":       map[string]any{"completed": 0, "total": 0},
			"labels":              obj(labels),
			"externalLinks":       []any{},
		}
		isSub, subDone, subTotal := s.taskSubtaskMeta(r.Context(), str(t, "id"))
		bt["isSubtask"] = isSub
		bt["subtaskCounts"] = map[string]any{"completed": subDone, "total": subTotal}
		switch str(t, "status") {
		case "planned":
			planned = append(planned, bt)
		case "archived":
			archived = append(archived, bt)
		default:
			idx, ok := indexOfCol[str(t, "columnId")]
			if !ok && len(boardCols) > 0 {
				idx, ok = 0, true
			}
			if ok {
				boardCols[idx]["tasks"] = append(boardCols[idx]["tasks"].([]map[string]any), bt)
			} else {
				planned = append(planned, bt)
			}
		}
	}
	totalPages := 1
	if total > 0 {
		totalPages = (total + limit - 1) / limit
	}
	data := projectJSON(row)
	data["columns"] = boardCols
	data["archivedTasks"] = archived
	data["plannedTasks"] = planned
	data["pagination"] = map[string]any{
		"total":             total,
		"page":              page,
		"pageSize":          limit,
		"totalPages":        totalPages,
		"relatedPage":       1,
		"relatedPageSize":   100,
		"relatedTotalPages": 1,
		"relatedRevision":   "0",
		"revision":          "0",
	}
	httpx.WriteJSON(w, 200, data)
}

func (s *Server) handlePublicProjectDescription(w http.ResponseWriter, r *http.Request) {
	id := param(r, "id")
	row, err := s.projectRow(r, id)
	if err != nil || !boolean(row, "isPublic") {
		httpx.WriteError(w, httpx.NotFound("Project not found"))
		return
	}
	desc := str(row, "description")
	httpx.WriteJSON(w, 200, map[string]any{"id": id, "description": desc, "descriptionDeferred": false, "nextOffset": nil})
}

func (s *Server) handlePublicTask(w http.ResponseWriter, r *http.Request) {
	taskID := param(r, "taskId")
	row, err := s.queryOne(r.Context(), `select t.*, p.is_public from task t join project p on p.id=t.project_id where t.id=$1`, taskID)
	if err != nil || !boolean(row, "isPublic") {
		httpx.WriteError(w, httpx.NotFound("Task not found"))
		return
	}
	out := taskJSON(row)
	out["labels"], _ = s.taskLabels(r, taskID)
	out["comments"], _ = s.taskComments(r, taskID)
	httpx.WriteJSON(w, 200, out)
}

// ---- calendar feed ---------------------------------------------------------

func (s *Server) handleCalendarICS(w http.ResponseWriter, r *http.Request) {
	token := param(r, "token")
	feed, err := s.queryOne(r.Context(), `select * from calendar_feed where token=$1`, token)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Calendar feed not found"))
		return
	}
	projectID := str(feed, "projectId")
	tasks, _ := s.query(r.Context(), `select id, title, description, due_date, start_date, status from task where project_id=$1 and due_date is not null order by due_date`, projectID)
	var b strings.Builder
	b.WriteString("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Kaneo//Calendar//EN\r\nCALSCALE:GREGORIAN\r\n")
	for _, t := range tasks {
		due := timeValue(t, "dueDate")
		if due == nil {
			continue
		}
		b.WriteString("BEGIN:VEVENT\r\nUID:" + str(t, "id") + "@kaneo\r\nDTSTAMP:" + due.UTC().Format("20060102T150405Z") + "\r\nDTSTART:" + due.UTC().Format("20060102T150405Z") + "\r\nSUMMARY:" + escapeICS(str(t, "title")) + "\r\n")
		if d := str(t, "description"); d != "" {
			b.WriteString("DESCRIPTION:" + escapeICS(d) + "\r\n")
		}
		if st := str(t, "status"); st != "" {
			b.WriteString("STATUS:" + strings.ToUpper(escapeICS(st)) + "\r\n")
		}
		b.WriteString("END:VEVENT\r\n")
	}
	b.WriteString("END:VCALENDAR\r\n")
	w.Header().Set("Content-Type", "text/calendar; charset=utf-8")
	w.Write([]byte(b.String()))
}

func escapeICS(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, ";", "\\;")
	s = strings.ReplaceAll(s, ",", "\\,")
	s = strings.ReplaceAll(s, "\n", "\\n")
	return s
}

func (s *Server) calendarFeedJSON(row map[string]any) map[string]any {
	var ids []string
	if raw, ok := row["labelIds"].(json.RawMessage); ok {
		_ = json.Unmarshal(raw, &ids)
	}
	if ids == nil {
		ids = []string{}
	}
	return map[string]any{
		"id":        row["id"],
		"projectId": row["projectId"],
		"token":     row["token"],
		"labelIds":  ids,
		"timeZone":  row["timeZone"],
		"createdAt": row["createdAt"],
	}
}

func (s *Server) handleGetCalendarFeed(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	rows, err := s.query(r.Context(), `select id, project_id, token, label_ids, time_zone, created_at from calendar_feed where project_id=$1 order by created_at`, projectID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, s.calendarFeedJSON(row))
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleCreateCalendarFeed(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		LabelIDs []string `json:"labelIds"`
		TimeZone string   `json:"timeZone"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if body.LabelIDs == nil {
		body.LabelIDs = []string{}
	}
	ids, _ := json.Marshal(body.LabelIDs)
	if body.TimeZone == "" {
		body.TimeZone = "UTC"
	}
	id := newID()
	token := newID() + newID()
	_, err := s.Pool.Exec(r.Context(), `insert into calendar_feed (id, project_id, token, label_ids, time_zone, created_at) values($1,$2,$3,$4,$5,now())`,
		id, projectID, token, string(ids), body.TimeZone)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not create calendar feed"))
		return
	}
	row, _ := s.queryOne(r.Context(), `select id, project_id, token, label_ids, time_zone, created_at from calendar_feed where id=$1`, id)
	httpx.WriteJSON(w, 200, s.calendarFeedJSON(row))
}

func (s *Server) handleCalendarFeedLabels(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	wsID, err := s.workspaceOfProject(r.Context(), projectID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	defs, _ := s.query(r.Context(), `select id, name, color from label where workspace_id=$1 and task_id is null and deletion_started_at is null order by name`, wsID)
	local, _ := s.query(r.Context(), `select l.name, min(l.color) as color from label l join task t on t.id=l.task_id where t.project_id=$1 and l.workspace_id=$2 and l.workspace_label_id is null and l.deletion_started_at is null group by l.name order by l.name`, projectID, wsID)
	out := make([]map[string]any, 0, len(defs)+len(local))
	for _, row := range defs {
		out = append(out, map[string]any{"id": row["id"], "name": row["name"], "color": row["color"], "scope": "workspace"})
	}
	for _, row := range local {
		out = append(out, map[string]any{"id": "project:" + str(row, "name"), "name": row["name"], "color": row["color"], "scope": "project"})
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleRevokeCalendarFeed(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `delete from calendar_feed where id=$1 and project_id=$2`, param(r, "id"), projectID)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

var _ = dbx.ErrNoRows
