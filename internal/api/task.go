package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/neurorune/kaneo/internal/dbx"
	"github.com/neurorune/kaneo/internal/httpx"
)

const taskSelect = `t.id, t.project_id, t.position, t.number, t.assignee_id as user_id, t.title, t.description,
	t.status, t.priority, t.start_date, t.due_date, t.recurrence, t.created_at, t.column_id, t.updated_at`

func taskJSON(row map[string]any) map[string]any {
	if row == nil {
		return nil
	}
	return map[string]any{
		"id":                  row["id"],
		"projectId":           row["projectId"],
		"position":            row["position"],
		"number":              row["number"],
		"userId":              row["userId"],
		"title":               row["title"],
		"description":         row["description"],
		"descriptionDeferred": false,
		"status":              row["status"],
		"priority":            row["priority"],
		"startDate":           row["startDate"],
		"dueDate":             row["dueDate"],
		"recurrence":          row["recurrence"],
		"createdAt":           row["createdAt"],
		"updatedAt":           row["updatedAt"],
	}
}

func (s *Server) taskLabels(r *http.Request, taskID string) ([]map[string]any, error) {
	return s.query(r.Context(), `select id, name, color, task_id from label where task_id=$1 order by id`, taskID)
}

func (s *Server) taskComments(r *http.Request, taskID string) ([]map[string]any, error) {
	return s.query(r.Context(), `select c.id, c.task_id, c.user_id, c.content, c.created_at, c.updated_at,
		u.id as author_id, u.name as author_name, u.email as author_email, u.image as author_image
		from comment c join "user" u on u.id=c.user_id where c.task_id=$1 order by c.created_at`, taskID)
}

func (s *Server) taskExternalLinks(r *http.Request, taskID string) ([]map[string]any, error) {
	rows, err := s.query(r.Context(), `select id, task_id, integration_id, resource_type, external_id, url, title, metadata, created_at, updated_at from external_link where task_id=$1 order by created_at`, taskID)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if raw, ok := row["metadata"].(json.RawMessage); ok {
			var parsed any
			if json.Unmarshal(raw, &parsed) == nil {
				row["metadata"] = parsed
			} else {
				row["metadata"] = nil
			}
		}
		row["integration"] = nil
	}
	return rows, nil
}

func (s *Server) taskCustomFields(r *http.Request, taskID string) ([]map[string]any, error) {
	rows, err := s.query(r.Context(), `select v.field_id, v.value from custom_field_value v where v.task_id=$1`, taskID)
	if err != nil {
		return nil, err
	}
	return rows, nil
}

// ---- board list ------------------------------------------------------------

func (s *Server) handleListTasks(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if projectID == "" {
		projectID = param(r, "id")
	}
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	ctx := r.Context()
	proj, err := s.projectRow(r, projectID)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Project not found"))
		return
	}
	page := httpx.QueryInt(r, "page", 1, 1, 1_000_000)
	limit := httpx.QueryInt(r, "limit", 50, 1, 100)
	offset := (page - 1) * limit

	conds := []string{"t.project_id=$1"}
	args := []any{projectID}
	add := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	if v := r.URL.Query().Get("status"); v != "" {
		conds = append(conds, "t.status="+add(v))
	}
	if v := r.URL.Query().Get("priority"); v != "" {
		conds = append(conds, "t.priority="+add(v))
	}
	if v := r.URL.Query().Get("assigneeId"); v != "" {
		conds = append(conds, "t.assignee_id="+add(v))
	}
	if v := r.URL.Query().Get("dueBefore"); v != "" {
		if t, err := httpx.ParseTime(v); err == nil && t != nil {
			conds = append(conds, "t.due_date <= "+add(*t))
		}
	}
	if v := r.URL.Query().Get("dueAfter"); v != "" {
		if t, err := httpx.ParseTime(v); err == nil && t != nil {
			conds = append(conds, "t.due_date >= "+add(*t))
		}
	}
	where := strings.Join(conds, " and ")

	var total int
	_ = s.Pool.QueryRow(ctx, `select count(*) from task t where `+where, args...).Scan(&total)

	order := "t.position"
	switch r.URL.Query().Get("sortBy") {
	case "createdAt":
		order = "t.created_at"
	case "priority":
		order = "case t.priority when 'urgent' then 4 when 'high' then 3 when 'medium' then 2 when 'low' then 1 else 0 end"
	case "dueDate":
		order = "t.due_date"
	case "title":
		order = "t.title"
	case "number":
		order = "t.number"
	}
	if strings.EqualFold(r.URL.Query().Get("sortOrder"), "desc") {
		order += " desc"
	} else {
		order += " asc"
	}
	rows, err := s.query(ctx, `select `+taskSelect+`, u.name as assignee_name, u.image as assignee_image
		from task t left join "user" u on u.id=t.assignee_id
		where `+where+` order by `+order+`, t.id limit `+strconv.Itoa(limit)+` offset `+strconv.Itoa(offset), args...)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}

	columns, _ := s.query(ctx, `select id, project_id, name, slug, position, icon, color, is_final, created_at, updated_at from "column" where project_id=$1 order by position, id`, projectID)
	colByID := map[string]map[string]any{}
	colBySlug := map[string]map[string]any{}
	for _, c := range columns {
		colByID[str(c, "id")] = c
		if _, exists := colBySlug[str(c, "slug")]; !exists {
			colBySlug[str(c, "slug")] = c
		}
	}

	boardCols := make([]map[string]any, 0, len(columns))
	for _, c := range columns {
		boardCols = append(boardCols, map[string]any{
			"id":       c["slug"],
			"columnId": c["id"],
			"pageKey":  c["slug"],
			"slug":     c["slug"],
			"name":     c["name"],
			"icon":     c["icon"],
			"isFinal":  c["isFinal"],
			"position": c["position"],
			"tasks":    []map[string]any{},
		})
	}
	indexOfCol := map[string]int{}
	for i, c := range boardCols {
		indexOfCol[str(c, "columnId")] = i
	}

	planned := []map[string]any{}
	archived := []map[string]any{}
	for _, row := range rows {
		labels, _ := s.taskLabels(r, str(row, "id"))
		links, _ := s.taskExternalLinks(r, str(row, "id"))
		bt := map[string]any{
			"id":                  row["id"],
			"title":               row["title"],
			"number":              row["number"],
			"description":         row["description"],
			"descriptionDeferred": false,
			"status":              row["status"],
			"priority":            row["priority"],
			"startDate":           row["startDate"],
			"dueDate":             row["dueDate"],
			"recurrence":          row["recurrence"],
			"position":            row["position"],
			"createdAt":           row["createdAt"],
			"userId":              row["userId"],
			"assigneeName":        row["assigneeName"],
			"assigneeId":          row["userId"],
			"assigneeImage":       row["assigneeImage"],
			"projectId":           row["projectId"],
			"isSubtask":           false,
			"subtaskCounts":       map[string]any{"completed": 0, "total": 0},
			"labels":              obj(labels),
			"externalLinks":       obj(links),
		}
		isSub, subDone, subTotal := s.taskSubtaskMeta(r.Context(), str(row, "id"))
		bt["isSubtask"] = isSub
		bt["subtaskCounts"] = map[string]any{"completed": subDone, "total": subTotal}
		status := str(row, "status")
		if status == "planned" {
			planned = append(planned, bt)
			continue
		}
		if status == "archived" {
			archived = append(archived, bt)
			continue
		}
		colID := str(row, "columnId")
		idx, ok := indexOfCol[colID]
		if !ok {
			if c, exists := colBySlug[status]; exists {
				idx, ok = indexOfCol[str(c, "id")]
			}
		}
		if !ok && len(boardCols) > 0 {
			idx, ok = 0, true
		}
		if ok {
			boardCols[idx]["tasks"] = append(boardCols[idx]["tasks"].([]map[string]any), bt)
		} else {
			planned = append(planned, bt)
		}
	}

	relatedTotalPages := 1
	data := projectJSON(proj)
	data["columns"] = boardCols
	data["archivedTasks"] = archived
	data["plannedTasks"] = planned
	totalPages := 1
	if total > 0 {
		totalPages = (total + limit - 1) / limit
	}
	httpx.WriteJSON(w, 200, map[string]any{
		"data": data,
		"pagination": map[string]any{
			"total":             total,
			"page":              page,
			"pageSize":          limit,
			"totalPages":        totalPages,
			"relatedPage":       1,
			"relatedPageSize":   100,
			"relatedTotalPages": relatedTotalPages,
			"relatedRevision":   "0",
			"revision":          "0",
		},
	})
}

// ---- single task -----------------------------------------------------------

func (s *Server) handleGetTask(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id := param(r, "id")
	row, err := s.queryOne(r.Context(), `select `+taskSelect+`, u.name as assignee_name, u.image as assignee_image, p.workspace_id
		from task t left join "user" u on u.id=t.assignee_id join project p on p.id=t.project_id where t.id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Task not found"))
		return
	}
	if err := s.projectAccessAllowed(r.Context(), str(row, "projectId"), u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := taskJSON(row)
	out["workspaceId"] = row["workspaceId"]
	out["columnId"] = row["columnId"]
	out["assigneeName"] = row["assigneeName"]
	out["assigneeId"] = row["userId"]
	out["assigneeImage"] = row["assigneeImage"]
	isSub, subDone, subTotal := s.taskSubtaskMeta(r.Context(), id)
	out["isSubtask"] = isSub
	out["subtaskCounts"] = map[string]any{"completed": subDone, "total": subTotal}
	cf, _ := s.taskCustomFields(r, id)
	out["customFields"] = obj(cf)
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleCreateTask(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if projectID == "" {
		projectID = param(r, "id")
	}
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		Title        string          `json:"title"`
		Description  string          `json:"description"`
		StartDate    string          `json:"startDate"`
		DueDate      string          `json:"dueDate"`
		Priority     string          `json:"priority"`
		Status       string          `json:"status"`
		UserID       *string         `json:"userId"`
		ColumnID     *string         `json:"columnId"`
		Recurrence   json.RawMessage `json:"recurrence"`
		CustomFields []struct {
			FieldID string `json:"fieldId"`
			Value   string `json:"value"`
		} `json:"customFields"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if strings.TrimSpace(body.Title) == "" {
		httpx.WriteError(w, httpx.BadRequest("Title is required"))
		return
	}
	ctx := r.Context()
	status := body.Status
	if status == "" {
		status = "to-do"
	}
	var resolvedColumn *string
	if status != "planned" && status != "archived" {
		var colID string
		err := s.Pool.QueryRow(ctx, `select id from "column" where project_id=$1 and (slug=$2 or id=$2) order by is_final, position limit 1`, projectID, status).Scan(&colID)
		if err != nil {
			httpx.WriteError(w, httpx.BadRequest("Unknown task status"))
			return
		}
		resolvedColumn = &colID
	}
	priority := body.Priority
	if priority == "" {
		priority = "no-priority"
	}
	start, _ := httpx.ParseTime(body.StartDate)
	due, _ := httpx.ParseTime(body.DueDate)
	var recur *string
	if len(body.Recurrence) > 0 && string(body.Recurrence) != "null" {
		v := string(body.Recurrence)
		recur = &v
	}
	id := newID()
	var position int
	_ = s.Pool.QueryRow(ctx, `select coalesce(max(position), 0)+1 from task where project_id=$1`, projectID).Scan(&position)
	number := 1
	err := s.Pool.QueryRow(ctx, `update project set last_task_number=last_task_number+1 where id=$1 returning last_task_number`, projectID).Scan(&number)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not allocate task number"))
		return
	}
	var assignee *string
	if body.UserID != nil && strings.TrimSpace(*body.UserID) != "" {
		assignee = body.UserID
	}
	_, err = s.Pool.Exec(ctx, `insert into task (id, project_id, position, number, assignee_id, title, description, status, priority, start_date, due_date, created_at, updated_at, column_id, recurrence)
		values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,now(),now(),$12,$13)`,
		id, projectID, position, number, assignee, body.Title, body.Description, status, priority, start, due, resolvedColumn, recur)
	if err != nil {
		logErr("create task", err)
		httpx.WriteError(w, httpx.Internal("Could not create task"))
		return
	}
	for _, cf := range body.CustomFields {
		_, _ = s.Pool.Exec(ctx, `insert into custom_field_value (id, task_id, field_id, value, created_at, updated_at) values($1,$2,$3,$4,now(),now())
			on conflict (task_id, field_id) do update set value=$4, updated_at=now()`, newID(), id, cf.FieldID, cf.Value)
	}
	row, _ := s.queryOne(ctx, `select `+taskSelect+` from task t where t.id=$1`, id)
	s.publishProjectTask(projectID, id, "TASK_CREATED", "")
	httpx.WriteJSON(w, 200, taskJSON(row))
}

func (s *Server) handleUpdateTask(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id := param(r, "id")
	projectID, err := s.projectOfTask(r.Context(), id)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		Title       *string `json:"title"`
		Description *string `json:"description"`
		Status      *string `json:"status"`
		Priority    *string `json:"priority"`
		UserID      *string `json:"userId"`
		StartDate   *string `json:"startDate"`
		DueDate     *string `json:"dueDate"`
		ColumnID    *string `json:"columnId"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	ctx := r.Context()
	if body.Title != nil {
		_, _ = s.Pool.Exec(ctx, `update task set title=$2, updated_at=now() where id=$1`, id, *body.Title)
	}
	if body.Description != nil {
		_, _ = s.Pool.Exec(ctx, `update task set description=$2, updated_at=now() where id=$1`, id, *body.Description)
	}
	if body.Status != nil {
		s.applyStatus(ctx, projectID, id, *body.Status, body.ColumnID)
	}
	if body.Priority != nil {
		_, _ = s.Pool.Exec(ctx, `update task set priority=$2, updated_at=now() where id=$1`, id, *body.Priority)
	}
	if body.UserID != nil {
		var v *string
		if strings.TrimSpace(*body.UserID) != "" {
			v = body.UserID
		}
		_, _ = s.Pool.Exec(ctx, `update task set assignee_id=$2, updated_at=now() where id=$1`, id, v)
	}
	if body.StartDate != nil {
		t, _ := httpx.ParseTime(*body.StartDate)
		_, _ = s.Pool.Exec(ctx, `update task set start_date=$2, updated_at=now() where id=$1`, id, t)
	}
	if body.DueDate != nil {
		t, _ := httpx.ParseTime(*body.DueDate)
		_, _ = s.Pool.Exec(ctx, `update task set due_date=$2, updated_at=now() where id=$1`, id, t)
	}
	row, _ := s.queryOne(ctx, `select `+taskSelect+` from task t where t.id=$1`, id)
	s.publishProjectTask(projectID, id, "TASK_UPDATED", "")
	httpx.WriteJSON(w, 200, taskJSON(row))
}

func (s *Server) handleUpdateStatus(w http.ResponseWriter, r *http.Request) {
	s.taskFieldHandler("status")(w, r)
}
func (s *Server) handleUpdatePriority(w http.ResponseWriter, r *http.Request) {
	s.taskFieldHandler("priority")(w, r)
}
func (s *Server) handleUpdateAssignee(w http.ResponseWriter, r *http.Request) {
	s.taskFieldHandler("assignee")(w, r)
}
func (s *Server) handleUpdateDueDate(w http.ResponseWriter, r *http.Request) {
	s.taskFieldHandler("dueDate")(w, r)
}
func (s *Server) handleUpdateTitle(w http.ResponseWriter, r *http.Request) {
	s.taskFieldHandler("title")(w, r)
}
func (s *Server) handleUpdateDescription(w http.ResponseWriter, r *http.Request) {
	s.taskFieldHandler("description")(w, r)
}
func (s *Server) handleUpdateRecurrence(w http.ResponseWriter, r *http.Request) {
	s.taskFieldHandler("recurrence")(w, r)
}

func (s *Server) handleDeleteTask(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id := param(r, "id")
	projectID, err := s.projectOfTask(r.Context(), id)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `delete from task where id=$1`, id)
	s.publishProjectTask(projectID, id, "TASK_DELETED", "")
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

// ---- field updates ---------------------------------------------------------

func (s *Server) taskFieldHandler(field string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := userFrom(r.Context())
		id := param(r, "id")
		projectID, err := s.projectOfTask(r.Context(), id)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
			httpx.WriteError(w, err)
			return
		}
		var raw map[string]json.RawMessage
		if err := s.body(r, &raw); err != nil {
			httpx.WriteError(w, err)
			return
		}
		ctx := r.Context()
		switch field {
		case "status":
			var v string
			_ = json.Unmarshal(raw["status"], &v)
			var colID *string
			if c, ok := raw["columnId"]; ok {
				var s2 string
				_ = json.Unmarshal(c, &s2)
				if s2 != "" {
					colID = &s2
				}
			}
			if err := s.applyStatus(ctx, projectID, id, v, colID); err != nil {
				httpx.WriteError(w, err)
				return
			}
		case "priority":
			var v string
			_ = json.Unmarshal(raw["priority"], &v)
			_, _ = s.Pool.Exec(ctx, `update task set priority=$2, updated_at=now() where id=$1`, id, v)
		case "assignee":
			var v *string
			_ = json.Unmarshal(raw["userId"], &v)
			if v != nil && strings.TrimSpace(*v) == "" {
				v = nil
			}
			_, _ = s.Pool.Exec(ctx, `update task set assignee_id=$2, updated_at=now() where id=$1`, id, v)
		case "dueDate":
			var v string
			_ = json.Unmarshal(raw["dueDate"], &v)
			t, _ := httpx.ParseTime(v)
			_, _ = s.Pool.Exec(ctx, `update task set due_date=$2, updated_at=now() where id=$1`, id, t)
		case "startDate":
			var v string
			_ = json.Unmarshal(raw["startDate"], &v)
			t, _ := httpx.ParseTime(v)
			_, _ = s.Pool.Exec(ctx, `update task set start_date=$2, updated_at=now() where id=$1`, id, t)
		case "title":
			var v string
			_ = json.Unmarshal(raw["title"], &v)
			_, _ = s.Pool.Exec(ctx, `update task set title=$2, updated_at=now() where id=$1`, id, v)
		case "description":
			var v string
			_ = json.Unmarshal(raw["description"], &v)
			_, _ = s.Pool.Exec(ctx, `update task set description=$2, updated_at=now() where id=$1`, id, v)
		case "recurrence":
			var v json.RawMessage
			if raw["recurrence"] != nil {
				v = raw["recurrence"]
			}
			if len(v) == 0 || string(v) == "null" {
				_, _ = s.Pool.Exec(ctx, `update task set recurrence=null, updated_at=now() where id=$1`, id)
			} else {
				_, _ = s.Pool.Exec(ctx, `update task set recurrence=$2, updated_at=now() where id=$1`, id, string(v))
			}
		}
		row, _ := s.queryOne(ctx, `select `+taskSelect+` from task t where t.id=$1`, id)
		evt := "TASK_UPDATED"
		if field == "status" {
			evt = "TASK_MOVED"
		}
		s.publishProjectTask(projectID, id, evt, "")
		httpx.WriteJSON(w, 200, taskJSON(row))
	}
}

// applyStatus moves a task into the column named by status, keeping column_id
// in sync and falling back to a column with that slug.
func (s *Server) applyStatus(ctx context.Context, projectID, taskID, status string, columnID *string) error {
	var resolved *string
	if status != "planned" && status != "archived" {
		if columnID != nil && *columnID != "" {
			var ok bool
			_ = s.Pool.QueryRow(ctx, `select exists(select 1 from "column" where id=$1 and project_id=$2 and slug=$3)`, *columnID, projectID, status).Scan(&ok)
			if ok {
				resolved = columnID
			}
		}
		if resolved == nil {
			var colID string
			err := s.Pool.QueryRow(ctx, `select id from "column" where project_id=$1 and slug=$2 order by is_final, position, id limit 1`, projectID, status).Scan(&colID)
			if err == nil {
				resolved = &colID
			}
		}
	}
	var position int
	_ = s.Pool.QueryRow(ctx, `select coalesce(max(position), 0)+1 from task where project_id=$1 and status=$2 and id<>$3`, projectID, status, taskID).Scan(&position)
	_, err := s.Pool.Exec(ctx, `update task set status=$2, column_id=$3, position=$4, status_revision=status_revision+1, updated_at=now() where id=$1`, taskID, status, resolved, position)
	return err
}

// ---- bulk / reorder / duplicate / export -----------------------------------

func (s *Server) handleBulkUpdate(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var body struct {
		TaskIDs   []string `json:"taskIds"`
		Operation string   `json:"operation"`
		Value     *string  `json:"value"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	ctx := r.Context()
	updated := 0
	failed := []map[string]any{}
	for _, taskID := range body.TaskIDs {
		projectID, err := s.projectOfTask(ctx, taskID)
		if err != nil {
			failed = append(failed, map[string]any{"taskId": taskID, "error": "Task not found"})
			continue
		}
		if err := s.projectAccessAllowed(ctx, projectID, u.ID); err != nil {
			failed = append(failed, map[string]any{"taskId": taskID, "error": "No access"})
			continue
		}
		switch body.Operation {
		case "updateStatus":
			if body.Value != nil {
				_ = s.applyStatus(ctx, projectID, taskID, *body.Value, nil)
			}
		case "updatePriority":
			if body.Value != nil {
				_, _ = s.Pool.Exec(ctx, `update task set priority=$2 where id=$1`, taskID, *body.Value)
			}
		case "updateAssignee":
			var v *string
			if body.Value != nil && *body.Value != "" {
				v = body.Value
			}
			_, _ = s.Pool.Exec(ctx, `update task set assignee_id=$2 where id=$1`, taskID, v)
		case "delete":
			_, _ = s.Pool.Exec(ctx, `delete from task where id=$1`, taskID)
		case "addLabel":
			if body.Value != nil {
				_, _ = s.Pool.Exec(ctx, `insert into label (id, name, color, created_at, task_id, workspace_id, updated_at, workspace_label_id)
					select $1, name, color, now(), $2, workspace_id, now(), id from label where id=$3 and task_id is null`, newID(), taskID, *body.Value)
			}
		case "removeLabel":
			if body.Value != nil {
				_, _ = s.Pool.Exec(ctx, `delete from label where task_id=$1 and (id=$2 or workspace_label_id=$2)`, taskID, *body.Value)
			}
		case "updateDueDate":
			var t *time.Time
			if body.Value != nil {
				t, _ = httpx.ParseTime(*body.Value)
			}
			_, _ = s.Pool.Exec(ctx, `update task set due_date=$2 where id=$1`, taskID, t)
		}
		updated++
	}
	httpx.WriteJSON(w, 200, map[string]any{"updated": updated, "failed": failed})
}

func (s *Server) handleReorderTasks(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var body struct {
		ProjectID string `json:"projectId"`
		Tasks     []struct {
			ID       string `json:"id"`
			Position int    `json:"position"`
			Status   string `json:"status"`
		} `json:"tasks"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.projectAccessAllowed(r.Context(), body.ProjectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	for _, t := range body.Tasks {
		if t.Status != "" {
			_ = s.applyStatus(r.Context(), body.ProjectID, t.ID, t.Status, nil)
		}
		_, _ = s.Pool.Exec(r.Context(), `update task set position=$3 where id=$1 and project_id=$2`, t.ID, body.ProjectID, t.Position)
	}
	s.publishProjectTask(body.ProjectID, "", "TASKS_REORDERED", "")
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleMoveTask(w http.ResponseWriter, r *http.Request) {
	s.taskFieldHandler("status")(w, r)
}

func (s *Server) handleDuplicateTask(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id := param(r, "id")
	projectID, err := s.projectOfTask(r.Context(), id)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	ctx := r.Context()
	newTaskID := newID()
	var number int
	err = s.Pool.QueryRow(ctx, `update project set last_task_number=last_task_number+1 where id=$1 returning last_task_number`, projectID).Scan(&number)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not duplicate task"))
		return
	}
	_, err = s.Pool.Exec(ctx, `insert into task (id, project_id, position, number, assignee_id, title, description, status, priority, start_date, due_date, created_at, updated_at, column_id, recurrence)
		select $1, project_id, position+1, $2, assignee_id, title || ' (copy)', description, status, priority, start_date, due_date, now(), now(), column_id, recurrence from task where id=$3`,
		newTaskID, number, id)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not duplicate task"))
		return
	}
	_, _ = s.Pool.Exec(ctx, `insert into label (id, name, color, created_at, task_id, workspace_id, updated_at, workspace_label_id)
		select gen_random_uuid()::text, name, color, now(), $1, workspace_id, now(), coalesce(workspace_label_id, id) from label where task_id=$2`, newTaskID, id)
	_, _ = s.Pool.Exec(ctx, `insert into custom_field_value (id, task_id, field_id, value, created_at, updated_at)
		select gen_random_uuid()::text, $1, field_id, value, now(), now() from custom_field_value where task_id=$2`, newTaskID, id)
	row, _ := s.queryOne(ctx, `select `+taskSelect+` from task t where t.id=$1`, newTaskID)
	httpx.WriteJSON(w, 200, taskJSON(row))
}

func (s *Server) handleExportTasks(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	proj, _ := s.projectRow(r, projectID)
	tasks, err := s.query(r.Context(), `select `+taskSelect+` from task t where t.project_id=$1 order by position`, projectID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(tasks))
	for _, t := range tasks {
		labels, _ := s.taskLabels(r, str(t, "id"))
		out = append(out, map[string]any{
			"id": t["id"], "title": t["title"], "description": t["description"],
			"status": t["status"], "priority": t["priority"], "number": t["number"],
			"startDate": t["startDate"], "dueDate": t["dueDate"], "createdAt": t["createdAt"],
			"labels": obj(labels),
		})
	}
	httpx.WriteJSON(w, 200, map[string]any{
		"project": map[string]any{"id": proj["id"], "name": proj["name"], "slug": proj["slug"]},
		"tasks":   out,
	})
}

func (s *Server) handleAssignedTasks(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	wsID := r.URL.Query().Get("workspaceId")
	if wsID == "" {
		httpx.WriteJSON(w, 200, map[string]any{"tasks": []any{}, "total": 0})
		return
	}
	if _, _, err := s.requireWorkspaceMembership(r.Context(), wsID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	countOnly := r.URL.Query().Get("countOnly") == "true"
	if countOnly {
		var total int
		_ = s.Pool.QueryRow(r.Context(), `select count(*) from task t join project p on p.id=t.project_id where p.workspace_id=$1 and t.assignee_id=$2 and t.status not in ('archived')`, wsID, u.ID).Scan(&total)
		httpx.WriteJSON(w, 200, map[string]any{"tasks": []any{}, "total": total})
		return
	}
	rows, err := s.query(r.Context(), `select `+taskSelect+`, u.name as assignee_name, p.name as project_name, p.slug as project_slug
		from task t join project p on p.id=t.project_id left join "user" u on u.id=t.assignee_id
		where p.workspace_id=$1 and t.assignee_id=$2 and t.status not in ('archived') order by t.due_date nulls last, t.created_at desc`, wsID, u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, t := range rows {
		task := taskJSON(t)
		task["assigneeName"] = t["assigneeName"]
		task["assigneeId"] = t["userId"]
		task["projectName"] = t["projectName"]
		task["projectSlug"] = t["projectSlug"]
		out = append(out, task)
	}
	httpx.WriteJSON(w, 200, map[string]any{"tasks": out, "total": len(out)})
}

func (s *Server) handleTaskByTicketID(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	ticket := param(r, "ticketId")
	idx := strings.LastIndex(ticket, "-")
	if idx < 0 {
		httpx.WriteError(w, httpx.BadRequest("Invalid ticket ID"))
		return
	}
	slug, numberStr := ticket[:idx], ticket[idx+1:]
	number, err := strconv.Atoi(numberStr)
	if err != nil {
		httpx.WriteError(w, httpx.BadRequest("Invalid ticket ID"))
		return
	}
	query := `select ` + taskSelect + `, p.workspace_id from task t join project p on p.id=t.project_id where p.slug=$1 and t.number=$2`
	args := []any{slug, number}
	if v := r.URL.Query().Get("projectId"); v != "" {
		query += ` and p.id=$3`
		args = append(args, v)
	} else if v := r.URL.Query().Get("workspaceId"); v != "" {
		query += ` and p.workspace_id=$3`
		args = append(args, v)
	} else if v := r.URL.Query().Get("workspaceSlug"); v != "" {
		query += ` and p.workspace_id in (select id from workspace where slug=$3)`
		args = append(args, v)
	}
	query += ` order by p.archived_at nulls first, p.created_at desc limit 1`
	row, err := s.queryOne(r.Context(), query, args...)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Task not found"))
		return
	}
	if err := s.projectAccessAllowed(r.Context(), str(row, "projectId"), u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := taskJSON(row)
	out["workspaceId"] = row["workspaceId"]
	httpx.WriteJSON(w, 200, out)
}

// ---- description paging ----------------------------------------------------

func (s *Server) handleDescriptionMatches(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("query"))
	rows, err := s.query(r.Context(), `select id, title, number, description from task where project_id=$1 and ($2='' or description ilike '%'||$2||'%') order by position limit 50`, projectID, q)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{"matches": obj(rows), "total": len(rows)})
}

func (s *Server) handleDescriptionPages(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id := param(r, "taskId")
	projectID, err := s.projectOfTask(r.Context(), id)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	row, _ := s.queryOne(r.Context(), `select id, description from task where id=$1`, id)
	httpx.WriteJSON(w, 200, map[string]any{"id": id, "description": row["description"], "descriptionDeferred": false, "nextOffset": nil})
}

var _ = errors.Is
var _ = dbx.ErrNoRows

// handleImportTasks ports the bulk import endpoint. Each task is reported
// individually so a partial import still returns HTTP 200.
func (s *Server) handleImportTasks(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		Tasks []struct {
			Title       string  `json:"title"`
			Description string  `json:"description"`
			Status      string  `json:"status"`
			Priority    string  `json:"priority"`
			StartDate   *string `json:"startDate"`
			DueDate     *string `json:"dueDate"`
			UserID      *string `json:"userId"`
		} `json:"tasks"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	ctx := r.Context()
	columns, _ := s.query(ctx, `select id, slug, name from "column" where project_id=$1 order by position`, projectID)
	resolve := func(status string) (*string, bool) {
		if status == "planned" || status == "archived" {
			return nil, true
		}
		if status == "" {
			status = "to-do"
		}
		for _, c := range columns {
			if str(c, "slug") == status || strings.EqualFold(str(c, "name"), status) || slugify(str(c, "name")) == slugify(status) {
				id := str(c, "id")
				return &id, true
			}
		}
		return nil, false
	}
	results := make([]map[string]any, 0, len(body.Tasks))
	successful := 0
	for _, item := range body.Tasks {
		title := strings.TrimSpace(item.Title)
		if title == "" {
			results = append(results, map[string]any{"success": false, "title": item.Title, "error": "Title is required"})
			continue
		}
		col, ok := resolve(item.Status)
		if !ok {
			results = append(results, map[string]any{"success": false, "title": title, "error": "Unknown status"})
			continue
		}
		status := item.Status
		if status == "" {
			status = "to-do"
		}
		priority := item.Priority
		if priority == "" {
			priority = "no-priority"
		}
		start, _ := httpx.ParseTime(ptrString(item.StartDate))
		due, _ := httpx.ParseTime(ptrString(item.DueDate))
		var assignee *string
		if item.UserID != nil && strings.TrimSpace(*item.UserID) != "" {
			assignee = item.UserID
		}
		id := newID()
		var position, number int
		_ = s.Pool.QueryRow(ctx, `select coalesce(max(position),0)+1 from task where project_id=$1`, projectID).Scan(&position)
		if err := s.Pool.QueryRow(ctx, `update project set last_task_number=last_task_number+1 where id=$1 returning last_task_number`, projectID).Scan(&number); err != nil {
			results = append(results, map[string]any{"success": false, "title": title, "error": "Could not allocate task number"})
			continue
		}
		_, err := s.Pool.Exec(ctx, `insert into task (id, project_id, position, number, assignee_id, title, description, status, priority, start_date, due_date, created_at, updated_at, column_id)
			values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,now(),now(),$12)`,
			id, projectID, position, number, assignee, title, item.Description, status, priority, start, due, col)
		if err != nil {
			logErr("import task", err)
			results = append(results, map[string]any{"success": false, "title": title, "error": "Could not create task"})
			continue
		}
		successful++
		results = append(results, map[string]any{"success": true, "id": id, "title": title})
	}
	s.publishProject("", projectID, "PROJECT_UPDATED", nil)
	httpx.WriteJSON(w, 200, map[string]any{"results": map[string]any{
		"total": len(body.Tasks), "successful": successful, "failed": len(body.Tasks) - successful, "tasks": results,
	}})
}

func ptrString(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}
