package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/neurorune/kaneo/internal/httpx"
)

const taskSelect = `t.id, t.project_id, t.position, t.number, t.assignee_id as user_id, t.title, t.description,
	t.status, t.priority, t.start_date, t.due_date, t.recurrence, t.created_at, t.column_id, t.updated_at`

const maxTaskPosition = 2_147_483_646

var validPriorities = []string{"no-priority", "low", "medium", "high", "urgent"}

func validPriority(p string) bool {
	for _, v := range validPriorities {
		if v == p {
			return true
		}
	}
	return false
}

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

// ---- shared task helpers ---------------------------------------------------

func (s *Server) validTaskStatuses(ctx context.Context, projectID string) ([]string, error) {
	rows, err := s.query(ctx, `select slug from "column" where project_id=$1 order by position`, projectID)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(rows)+2)
	for _, row := range rows {
		out = append(out, str(row, "slug"))
	}
	return append(out, virtualStatuses...), nil
}

func invalidStatusError(valid []string, status string) error {
	return httpx.BadRequest(`Invalid status "` + status + `". Valid statuses for this project: ` + strings.Join(valid, ", "))
}

// resolveEditColumn ports upstream resolveTaskEditColumn: repeated legacy slugs
// are only disambiguated by the column the task already sits in.
func (s *Server) resolveEditColumn(ctx context.Context, projectID, status string, currentStatus string, currentColumnID *string) (*string, error) {
	if isVirtualStatus(status) {
		return nil, nil
	}
	rows, err := s.query(ctx, `select id from "column" where project_id=$1 and slug=$2 order by id`, projectID, status)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, str(row, "id"))
	}
	if currentStatus == status && currentColumnID != nil {
		for _, id := range ids {
			if id == *currentColumnID {
				return currentColumnID, nil
			}
		}
	}
	if len(ids) > 1 {
		return nil, httpx.NewError(409, "The requested status matches more than one destination")
	}
	if len(ids) == 1 {
		return &ids[0], nil
	}
	valid, _ := s.validTaskStatuses(ctx, projectID)
	return nil, invalidStatusError(valid, status)
}

func (s *Server) nextTaskPosition(ctx context.Context, projectID, status string, columnID *string) int {
	var position int
	if columnID != nil {
		_ = s.Pool.QueryRow(ctx, `select coalesce(max(position),0)+1 from task where project_id=$1 and column_id=$2`, projectID, *columnID).Scan(&position)
	} else {
		_ = s.Pool.QueryRow(ctx, `select coalesce(max(position),0)+1 from task where project_id=$1 and status=$2`, projectID, status).Scan(&position)
	}
	return position
}

func (s *Server) assertAssignableUser(ctx context.Context, projectID, userID string) error {
	wsID, err := s.workspaceOfProject(ctx, projectID)
	if err != nil {
		return err
	}
	if _, _, err := s.requireWorkspaceMembership(ctx, wsID, userID); err != nil {
		return httpx.NotFound("User is not assignable to this task")
	}
	if err := s.projectAccessAllowed(ctx, projectID, userID); err != nil {
		return httpx.NotFound("User is not assignable to this task")
	}
	return nil
}

// recordTaskActivity writes one activity row for a system event.
func (s *Server) recordTaskActivity(ctx context.Context, taskID, typ, userID, content string, eventData any) {
	var data any
	if eventData != nil {
		if raw, err := json.Marshal(eventData); err == nil {
			data = string(raw)
		}
	}
	var body any
	if content != "" {
		body = content
	}
	id := newID()
	_, _ = s.Pool.Exec(ctx, `insert into activity (id, task_id, type, created_at, updated_at, user_id, content, event_data)
		values($1,$2,$3,now(),now(),$4,$5,$6)`, id, taskID, typ, userID, body, data)
}

// notifyTaskAssignment stores an in-app notification for a new assignee.
func (s *Server) notifyTaskAssignment(ctx context.Context, projectID, taskID, actorID, assigneeID string) {
	if assigneeID == "" || assigneeID == actorID {
		return
	}
	title := ""
	_ = s.Pool.QueryRow(ctx, `select title from task where id=$1`, taskID).Scan(&title)
	ws, _ := s.workspaceOfProject(ctx, projectID)
	s.pushNotification(ctx, assigneeID, "task_assignee_changed", "You were assigned a task", map[string]any{
		"taskTitle": title, "projectId": projectID, "workspaceId": ws,
	}, taskID, "task")
}

// deferDescription omits descriptions above the board limit (64 KiB) so the
// client loads them through the description pages instead.
func deferDescription(v any) (any, bool) {
	text, ok := v.(string)
	if !ok {
		return v, false
	}
	if len(text) > 64*1024 {
		return nil, true
	}
	return text, false
}

// taskSubtaskMetaCore reports subtask membership and direct-child progress.
// Completion follows the child's final column and is preserved on archive.
func (s *Server) taskSubtaskMetaCore(ctx context.Context, taskID string) (bool, int, int) {
	var isSub bool
	_ = s.Pool.QueryRow(ctx, `select exists(select 1 from task_relation where target_task_id=$1 and relation_type='subtask')`, taskID).Scan(&isSub)
	var total, completed int
	_ = s.Pool.QueryRow(ctx, `select count(*), coalesce(sum(case
			when tt.status='archived' then tt.completed_before_archive
			else (select coalesce(min(c.is_final),0) from "column" c where c.project_id=tt.project_id and c.slug=tt.status
				and (tt.column_id is null or c.id=tt.column_id)) end), 0)
		from task_relation r join task tt on tt.id=r.target_task_id
		where r.source_task_id=$1 and r.relation_type='subtask'`, taskID).Scan(&total, &completed)
	return isSub, completed, total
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
		boardDesc, boardDeferred := deferDescription(row["description"])
		bt := map[string]any{
			"id":                  row["id"],
			"title":               row["title"],
			"number":              row["number"],
			"description":         boardDesc,
			"descriptionDeferred": boardDeferred,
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
		isSub, subDone, subTotal := s.taskSubtaskMetaCore(r.Context(), str(row, "id"))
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

	data := projectJSON(proj)
	data["description"], data["descriptionDeferred"] = deferDescription(proj["description"])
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
			"relatedTotalPages": 1,
		},
	})
}

// ---- single task -----------------------------------------------------------

func (s *Server) taskDetailJSON(r *http.Request, row map[string]any) map[string]any {
	id := str(row, "id")
	out := taskJSON(row)
	out["workspaceId"] = row["workspaceId"]
	out["columnId"] = row["columnId"]
	out["assigneeName"] = row["assigneeName"]
	out["assigneeId"] = row["userId"]
	out["assigneeImage"] = row["assigneeImage"]
	isSub, subDone, subTotal := s.taskSubtaskMetaCore(r.Context(), id)
	out["isSubtask"] = isSub
	out["subtaskCounts"] = map[string]any{"completed": subDone, "total": subTotal}
	// Same-project parents show their own progress in the detail view.
	parents, _ := s.query(r.Context(), `select distinct r.source_task_id from task_relation r
		join task p on p.id=r.source_task_id where r.target_task_id=$1 and r.relation_type='subtask' and p.project_id=$2`, id, str(row, "projectId"))
	parentCounts := make([]map[string]any, 0, len(parents))
	for _, p := range parents {
		_, done, total := s.taskSubtaskMetaCore(r.Context(), str(p, "sourceTaskId"))
		parentCounts = append(parentCounts, map[string]any{"taskId": str(p, "sourceTaskId"), "completed": done, "total": total})
	}
	out["parentSubtaskCounts"] = parentCounts
	cf, _ := s.taskCustomFields(r, id)
	out["customFields"] = obj(cf)
	return out
}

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
	httpx.WriteJSON(w, 200, s.taskDetailJSON(r, row))
}

// customFieldDefinition is the subset of a definition needed while writing
// task values.
type customFieldDefinition struct {
	ID           string
	Name         string
	Type         string
	Required     bool
	DefaultValue *string
	Options      []string
	Hidden       []string
}

func (s *Server) loadCustomFieldDefinitions(ctx context.Context, projectID string) (map[string]customFieldDefinition, error) {
	rows, err := s.query(ctx, `select id, name, type, required, default_value, options, hidden_options from custom_field_definition where project_id=$1`, projectID)
	if err != nil {
		return nil, err
	}
	out := make(map[string]customFieldDefinition, len(rows))
	for _, row := range rows {
		def := customFieldDefinition{
			ID:       str(row, "id"),
			Name:     str(row, "name"),
			Type:     str(row, "type"),
			Required: boolean(row, "required"),
			Options:  jsonStringList(row["options"]),
			Hidden:   jsonStringList(row["hiddenOptions"]),
		}
		if v, ok := row["defaultValue"].(string); ok {
			def.DefaultValue = &v
		}
		out[def.ID] = def
	}
	return out, nil
}

func jsonStringList(v any) []string {
	var out []string
	switch x := v.(type) {
	case json.RawMessage:
		_ = json.Unmarshal(x, &out)
	case string:
		_ = json.Unmarshal([]byte(x), &out)
	case []any:
		for _, item := range x {
			if sv, ok := item.(string); ok {
				out = append(out, sv)
			}
		}
	}
	return out
}

func listContains(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}

// prepareCustomFields validates submitted values against the project's
// definitions and fills in required defaults.
func (s *Server) prepareCustomFields(ctx context.Context, projectID string, input []struct {
	FieldID string `json:"fieldId"`
	Value   string `json:"value"`
}) (map[string]string, error) {
	defs, err := s.loadCustomFieldDefinitions(ctx, projectID)
	if err != nil {
		return nil, err
	}
	values := map[string]string{}
	for _, cf := range input {
		def, ok := defs[cf.FieldID]
		if !ok {
			return nil, httpx.BadRequest(`Field "` + cf.FieldID + `" does not belong to this project.`)
		}
		val := strings.TrimSpace(cf.Value)
		if val != "" && strings.EqualFold(def.Type, "dropdown") && listContains(def.Hidden, val) {
			return nil, httpx.BadRequest(`Custom field "` + def.Name + `" has a hidden option selected.`)
		}
		if val != "" && strings.EqualFold(def.Type, "multiselect") {
			var picked []string
			if json.Unmarshal([]byte(val), &picked) == nil {
				for _, p := range picked {
					if listContains(def.Hidden, p) {
						return nil, httpx.BadRequest(`Custom field "` + def.Name + `" has a hidden option selected.`)
					}
				}
			}
		}
		values[cf.FieldID] = val
	}
	for _, def := range defs {
		if v, ok := values[def.ID]; ok && !emptyCustomValue(def.Type, v) {
			continue
		}
		if !def.Required {
			continue
		}
		if def.DefaultValue != nil && strings.TrimSpace(*def.DefaultValue) != "" {
			values[def.ID] = strings.TrimSpace(*def.DefaultValue)
			continue
		}
		return nil, httpx.BadRequest(`Custom field "` + def.Name + `" is required to create a task.`)
	}
	return values, nil
}

func (s *Server) handleCreateTask(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if projectID == "" {
		projectID = param(r, "id")
	}
	if err := s.requireProjectPerm(r.Context(), projectID, u.ID, "task", "create"); err != nil {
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
	if status == "" && body.ColumnID != nil && *body.ColumnID != "" {
		_ = s.Pool.QueryRow(ctx, `select slug from "column" where id=$1 and project_id=$2`, *body.ColumnID, projectID).Scan(&status)
	}
	if status == "" {
		status = "to-do"
	}
	valid, _ := s.validTaskStatuses(ctx, projectID)
	if !listContains(valid, status) {
		httpx.WriteError(w, invalidStatusError(valid, status))
		return
	}
	var columnID *string
	if !isVirtualStatus(status) {
		var id string
		if err := s.Pool.QueryRow(ctx, `select id from "column" where project_id=$1 and slug=$2 order by position, id limit 1`, projectID, status).Scan(&id); err == nil {
			columnID = &id
		}
	}
	priority := body.Priority
	if priority == "" {
		priority = "no-priority"
	}
	if !validPriority(priority) {
		httpx.WriteError(w, httpx.BadRequest("Invalid priority"))
		return
	}
	start, err := httpx.ParseTime(body.StartDate)
	if err != nil {
		httpx.WriteError(w, httpx.BadRequest("Invalid startDate"))
		return
	}
	due, err := httpx.ParseTime(body.DueDate)
	if err != nil {
		httpx.WriteError(w, httpx.BadRequest("Invalid dueDate"))
		return
	}
	if start != nil && due != nil && start.After(*due) {
		httpx.WriteError(w, httpx.BadRequest("Start date cannot be after due date"))
		return
	}
	var recur *string
	if len(body.Recurrence) > 0 && string(body.Recurrence) != "null" {
		if err := validateRecurrence(body.Recurrence); err != nil {
			httpx.WriteError(w, err)
			return
		}
		v := string(body.Recurrence)
		recur = &v
	}
	if recur != nil {
		var isFinal bool
		_ = s.Pool.QueryRow(ctx, `select coalesce(max(is_final),0) from "column" where project_id=$1 and slug=$2`, projectID, status).Scan(&isFinal)
		if isFinal {
			httpx.WriteError(w, httpx.BadRequest("Create the task in an open column to make it repeat"))
			return
		}
	}
	var assignee *string
	if body.UserID != nil && strings.TrimSpace(*body.UserID) != "" {
		v := strings.TrimSpace(*body.UserID)
		if err := s.assertAssignableUser(ctx, projectID, v); err != nil {
			httpx.WriteError(w, err)
			return
		}
		assignee = &v
	}
	cfValues, err := s.prepareCustomFields(ctx, projectID, body.CustomFields)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	id := newID()
	position := s.nextTaskPosition(ctx, projectID, status, columnID)
	var number int
	if err := s.Pool.QueryRow(ctx, `update project set last_task_number=last_task_number+1 where id=$1 returning last_task_number`, projectID).Scan(&number); err != nil {
		httpx.WriteError(w, httpx.Internal("Could not allocate task number"))
		return
	}
	_, err = s.Pool.Exec(ctx, `insert into task (id, project_id, position, number, assignee_id, title, description, status, priority, start_date, due_date, created_at, updated_at, column_id, recurrence)
		values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,now(),now(),$12,$13)`,
		id, projectID, position, number, assignee, body.Title, body.Description, status, priority, start, due, columnID, recur)
	if err != nil {
		logErr("create task", err)
		httpx.WriteError(w, httpx.Internal("Could not create task"))
		return
	}
	for fieldID, value := range cfValues {
		_, _ = s.Pool.Exec(ctx, `insert into custom_field_value (id, task_id, field_id, value, created_at, updated_at) values($1,$2,$3,$4,now(),now())`,
			newID(), id, fieldID, value)
	}
	s.recordTaskActivity(ctx, id, "created", u.ID, "", nil)
	s.notifyMentions(ctx, projectID, id, u.ID, "", body.Description)
	if assignee != nil {
		s.notifyTaskAssignment(ctx, projectID, id, u.ID, *assignee)
	}
	row, _ := s.queryOne(ctx, `select `+taskSelect+`, us.name as assignee_name from task t left join "user" us on us.id=t.assignee_id where t.id=$1`, id)
	s.publishProjectTask(projectID, id, "TASK_CREATED", "")
	out := taskJSON(row)
	out["assigneeName"] = row["assigneeName"]
	httpx.WriteJSON(w, 200, out)
}

// readNullableField distinguishes an omitted JSON field from an explicit null.
func readNullableField(raw map[string]json.RawMessage, key string) (present bool, isNull bool, text string, err error) {
	v, ok := raw[key]
	if !ok {
		return false, false, "", nil
	}
	if string(v) == "null" {
		return true, true, "", nil
	}
	if err := json.Unmarshal(v, &text); err != nil {
		return true, false, "", httpx.BadRequest("Invalid " + key)
	}
	return true, false, text, nil
}

func (s *Server) handleUpdateTask(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id := param(r, "id")
	projectID, err := s.projectOfTask(r.Context(), id)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.requireProjectPerm(r.Context(), projectID, u.ID, "task", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	existing, err := s.queryOne(r.Context(), `select `+taskSelect+` from task t where t.id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Task not found"))
		return
	}
	var raw map[string]json.RawMessage
	if err := s.body(r, &raw); err != nil {
		httpx.WriteError(w, err)
		return
	}
	ctx := r.Context()
	if v, ok := raw["projectId"]; ok {
		var requested string
		_ = json.Unmarshal(v, &requested)
		if requested != "" && requested != projectID {
			httpx.WriteError(w, httpx.BadRequest("Use the task move endpoint to move tasks between projects"))
			return
		}
	}

	// Parse and validate every field before writing anything, so a bad value
	// cannot leave a half-applied update behind (dbx has no transactions).
	var (
		title       *string
		descPresent bool
		descValue   any
		priority    *string
		assigneeSet bool
		assignee    *string
		startSet    bool
		start       *time.Time
		dueSet      bool
		due         *time.Time
		position    *int
		status      *string
		statusColID *string
	)
	if v, ok := raw["title"]; ok {
		var t string
		if err := json.Unmarshal(v, &t); err != nil {
			httpx.WriteError(w, httpx.BadRequest("Invalid title"))
			return
		}
		title = &t
	}
	present, isNull, text, err := readNullableField(raw, "description")
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if present {
		descPresent = true
		if !isNull {
			descValue = text
		}
	}
	if v, ok := raw["priority"]; ok {
		var p string
		if err := json.Unmarshal(v, &p); err != nil || !validPriority(p) {
			httpx.WriteError(w, httpx.BadRequest("Invalid priority"))
			return
		}
		priority = &p
	}
	present, isNull, text, err = readNullableField(raw, "userId")
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if present {
		assigneeSet = true
		nextAssignee := ""
		if !isNull {
			nextAssignee = strings.TrimSpace(text)
		}
		// Changing (or clearing) the assignee needs task:assign on top of
		// task:update, like upstream requireTaskAssigneePermission.
		if nextAssignee != str(existing, "userId") {
			if err := s.checkProjectPermission(ctx, projectID, u.ID, "task", "assign"); err != nil {
				httpx.WriteError(w, err)
				return
			}
		}
		if nextAssignee != "" {
			if nextAssignee != str(existing, "userId") {
				if err := s.assertAssignableUser(ctx, projectID, nextAssignee); err != nil {
					httpx.WriteError(w, err)
					return
				}
			}
			v := nextAssignee
			assignee = &v
		}
	}
	startSet, isNull, text, err = readNullableField(raw, "startDate")
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	start = timeValue(existing, "startDate")
	if startSet && !isNull && text != "" {
		start, err = httpx.ParseTime(text)
		if err != nil || start == nil {
			httpx.WriteError(w, httpx.BadRequest("Invalid startDate"))
			return
		}
	} else if startSet {
		start = nil
	}
	dueSet, isNull, text, err = readNullableField(raw, "dueDate")
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	due = timeValue(existing, "dueDate")
	if dueSet && !isNull && text != "" {
		due, err = httpx.ParseTime(text)
		if err != nil || due == nil {
			httpx.WriteError(w, httpx.BadRequest("Invalid dueDate"))
			return
		}
	} else if dueSet {
		due = nil
	}
	if start != nil && due != nil && start.After(*due) {
		httpx.WriteError(w, httpx.BadRequest("Start date cannot be after due date"))
		return
	}
	if v, ok := raw["position"]; ok {
		var p int
		if err := json.Unmarshal(v, &p); err != nil || p < 0 || p > maxTaskPosition {
			httpx.WriteError(w, httpx.BadRequest("Invalid position"))
			return
		}
		position = &p
	}
	if v, ok := raw["status"]; ok {
		var st string
		_ = json.Unmarshal(v, &st)
		var currentCol *string
		if c := str(existing, "columnId"); c != "" {
			currentCol = &c
		}
		if _, err := s.resolveEditColumn(ctx, projectID, st, str(existing, "status"), currentCol); err != nil {
			httpx.WriteError(w, err)
			return
		}
		status = &st
		if c, ok := raw["columnId"]; ok {
			var cid string
			_ = json.Unmarshal(c, &cid)
			if cid != "" {
				statusColID = &cid
			}
		}
	}

	// All inputs are valid: apply them.
	if title != nil {
		if old := str(existing, "title"); old != *title {
			s.recordTaskActivity(ctx, id, "title_changed", u.ID, "", map[string]any{"oldTitle": old, "newTitle": *title})
		}
		_, _ = s.Pool.Exec(ctx, `update task set title=$2, updated_at=now() where id=$1`, id, *title)
	}
	if descPresent {
		newDesc := ""
		if sv, ok := descValue.(string); ok {
			newDesc = sv
		}
		if old := str(existing, "description"); old != newDesc {
			s.recordTaskActivity(ctx, id, "description_changed", u.ID, "", nil)
		}
		_, _ = s.Pool.Exec(ctx, `update task set description=$2, updated_at=now() where id=$1`, id, descValue)
		s.notifyMentions(ctx, projectID, id, u.ID, str(existing, "description"), newDesc)
	}
	if priority != nil {
		if old := str(existing, "priority"); old != *priority {
			s.recordTaskActivity(ctx, id, "priority_changed", u.ID, "", map[string]any{"oldPriority": old, "newPriority": *priority})
		}
		_, _ = s.Pool.Exec(ctx, `update task set priority=$2, updated_at=now() where id=$1`, id, *priority)
	}
	if assigneeSet {
		oldAssignee := str(existing, "userId")
		_, _ = s.Pool.Exec(ctx, `update task set assignee_id=$2, updated_at=now() where id=$1`, id, assignee)
		if assignee == nil && oldAssignee != "" {
			s.recordTaskActivity(ctx, id, "unassigned", u.ID, "", map[string]any{})
		} else if assignee != nil && oldAssignee != *assignee {
			name := ""
			_ = s.Pool.QueryRow(ctx, `select name from "user" where id=$1`, *assignee).Scan(&name)
			s.recordTaskActivity(ctx, id, "assignee_changed", u.ID, "", map[string]any{"newAssigneeId": *assignee, "newAssignee": name, "isSelfAssigned": u.ID == *assignee})
			s.notifyTaskAssignment(ctx, projectID, id, u.ID, *assignee)
		}
	}
	if startSet {
		_, _ = s.Pool.Exec(ctx, `update task set start_date=$2, updated_at=now() where id=$1`, id, start)
	}
	if dueSet {
		oldDue := timeValue(existing, "dueDate")
		if !sameTime(oldDue, due) {
			s.recordTaskActivity(ctx, id, "due_date_changed", u.ID, "", map[string]any{"oldDueDate": isoTimeValue(oldDue), "newDueDate": isoTimeValue(due)})
		}
		_, _ = s.Pool.Exec(ctx, `update task set due_date=$2, updated_at=now() where id=$1`, id, due)
	}
	if position != nil {
		_, _ = s.Pool.Exec(ctx, `update task set position=$2, updated_at=now() where id=$1`, id, *position)
	}
	if status != nil {
		if err := s.setTaskStatus(ctx, projectID, id, *status, statusColID, u.ID); err != nil {
			httpx.WriteError(w, err)
			return
		}
	}
	row, _ := s.queryOne(ctx, `select `+taskSelect+`, us.name as assignee_name from task t left join "user" us on us.id=t.assignee_id where t.id=$1`, id)
	s.publishProjectTask(projectID, id, "TASK_UPDATED", "")
	out := taskJSON(row)
	out["assigneeName"] = row["assigneeName"]
	httpx.WriteJSON(w, 200, out)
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
	if err := s.requireProjectPerm(r.Context(), projectID, u.ID, "task", "delete"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	row, err := s.queryOne(r.Context(), `select `+taskSelect+` from task t where t.id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Task not found"))
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `delete from task where id=$1`, id)
	s.publishProjectTask(projectID, id, "TASK_DELETED", "")
	httpx.WriteJSON(w, 200, taskJSON(row))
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
		// The assignee endpoint uses task:assign; the rest use task:update.
		perm := "update"
		if field == "assignee" {
			perm = "assign"
		}
		if err := s.requireProjectPerm(r.Context(), projectID, u.ID, "task", perm); err != nil {
			httpx.WriteError(w, err)
			return
		}
		existing, err := s.queryOne(r.Context(), `select `+taskSelect+` from task t where t.id=$1`, id)
		if err != nil {
			httpx.WriteError(w, httpx.NotFound("Task not found"))
			return
		}
		var raw map[string]json.RawMessage
		if err := s.body(r, &raw); err != nil {
			httpx.WriteError(w, err)
			return
		}
		ctx := r.Context()
		requiredKeys := map[string]string{
			"status": "status", "priority": "priority", "assignee": "userId",
			"title": "title", "description": "description", "recurrence": "recurrence",
		}
		if key, ok := requiredKeys[field]; ok {
			if _, present := raw[key]; !present {
				httpx.WriteError(w, httpx.BadRequest(key+" is required"))
				return
			}
		}
		switch field {
		case "status":
			var v string
			_ = json.Unmarshal(raw["status"], &v)
			var colID *string
			if c, ok := raw["columnId"]; ok {
				var cid string
				_ = json.Unmarshal(c, &cid)
				if cid != "" {
					colID = &cid
				}
			}
			if err := s.setTaskStatus(ctx, projectID, id, v, colID, u.ID); err != nil {
				httpx.WriteError(w, err)
				return
			}
		case "priority":
			var v string
			_ = json.Unmarshal(raw["priority"], &v)
			if !validPriority(v) {
				httpx.WriteError(w, httpx.BadRequest("Invalid priority"))
				return
			}
			if old := str(existing, "priority"); old != v {
				s.recordTaskActivity(ctx, id, "priority_changed", u.ID, "", map[string]any{"oldPriority": old, "newPriority": v})
			}
			_, _ = s.Pool.Exec(ctx, `update task set priority=$2, updated_at=now() where id=$1`, id, v)
		case "assignee":
			var v *string
			_ = json.Unmarshal(raw["userId"], &v)
			if v != nil && strings.TrimSpace(*v) == "" {
				v = nil
			}
			if v != nil && *v != str(existing, "userId") {
				if err := s.assertAssignableUser(ctx, projectID, *v); err != nil {
					httpx.WriteError(w, err)
					return
				}
			}
			old := str(existing, "userId")
			_, _ = s.Pool.Exec(ctx, `update task set assignee_id=$2, updated_at=now() where id=$1`, id, v)
			if v == nil && old != "" {
				s.recordTaskActivity(ctx, id, "unassigned", u.ID, "", map[string]any{})
			} else if v != nil && old != *v {
				name := ""
				_ = s.Pool.QueryRow(ctx, `select name from "user" where id=$1`, *v).Scan(&name)
				s.recordTaskActivity(ctx, id, "assignee_changed", u.ID, "", map[string]any{"newAssigneeId": *v, "newAssignee": name, "isSelfAssigned": u.ID == *v})
				s.notifyTaskAssignment(ctx, projectID, id, u.ID, *v)
			}
		case "dueDate":
			present, isNull, text, err := readNullableField(raw, "dueDate")
			if err != nil {
				httpx.WriteError(w, err)
				return
			}
			if present {
				var t *time.Time
				if !isNull && text != "" {
					t, err = httpx.ParseTime(text)
					if err != nil || t == nil {
						httpx.WriteError(w, httpx.BadRequest("Invalid dueDate"))
						return
					}
				}
				_, _ = s.Pool.Exec(ctx, `update task set due_date=$2, updated_at=now() where id=$1`, id, t)
			}
		case "startDate":
			present, isNull, text, err := readNullableField(raw, "startDate")
			if err != nil {
				httpx.WriteError(w, err)
				return
			}
			if present {
				var t *time.Time
				if !isNull && text != "" {
					t, err = httpx.ParseTime(text)
					if err != nil || t == nil {
						httpx.WriteError(w, httpx.BadRequest("Invalid startDate"))
						return
					}
				}
				_, _ = s.Pool.Exec(ctx, `update task set start_date=$2, updated_at=now() where id=$1`, id, t)
			}
		case "title":
			var v string
			_ = json.Unmarshal(raw["title"], &v)
			if old := str(existing, "title"); old != v {
				s.recordTaskActivity(ctx, id, "title_changed", u.ID, "", map[string]any{"oldTitle": old, "newTitle": v})
			}
			_, _ = s.Pool.Exec(ctx, `update task set title=$2, updated_at=now() where id=$1`, id, v)
		case "description":
			var v string
			_ = json.Unmarshal(raw["description"], &v)
			_, _ = s.Pool.Exec(ctx, `update task set description=$2, updated_at=now() where id=$1`, id, v)
			s.notifyMentions(ctx, projectID, id, u.ID, str(existing, "description"), v)
		case "recurrence":
			var v json.RawMessage
			if raw["recurrence"] != nil {
				v = raw["recurrence"]
			}
			if len(v) == 0 || string(v) == "null" {
				_, _ = s.Pool.Exec(ctx, `update task set recurrence=null, updated_at=now() where id=$1`, id)
			} else {
				// Starting a recurrence also creates the next task.
				if err := s.checkProjectPermission(ctx, projectID, u.ID, "task", "create"); err != nil {
					httpx.WriteError(w, err)
					return
				}
				if err := validateRecurrence(v); err != nil {
					httpx.WriteError(w, err)
					return
				}
				var completed bool
				_ = s.Pool.QueryRow(ctx, `select exists(select 1 from "column" c where c.project_id=$2 and c.slug=$3 and c.is_final)`, id, projectID, str(existing, "status")).Scan(&completed)
				if completed {
					httpx.WriteError(w, httpx.NewError(409, "The task is completed and no longer holds a rule; reopen it first"))
					return
				}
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

// resolveBoardColumn mirrors the board's fallback: a valid saved link wins,
// then the first open column, then the first final one.
func (s *Server) resolveBoardColumn(ctx context.Context, projectID, status string, columnID *string) string {
	rows, _ := s.query(ctx, `select id, is_final from "column" where project_id=$1 and slug=$2 order by position, id`, projectID)
	if len(rows) == 0 {
		return ""
	}
	if columnID != nil {
		for _, row := range rows {
			if str(row, "id") == *columnID {
				return *columnID
			}
		}
	}
	for _, row := range rows {
		if !boolean(row, "isFinal") {
			return str(row, "id")
		}
	}
	return str(rows[0], "id")
}

// setTaskStatus resolves the destination column, stores the new status and
// column, records the activity, and rolls recurring tasks forward.
func (s *Server) setTaskStatus(ctx context.Context, projectID, taskID, status string, columnID *string, actorID string) error {
	existing, err := s.queryOne(ctx, `select `+taskSelect+` from task t where t.id=$1`, taskID)
	if err != nil {
		return httpx.NotFound("Task not found")
	}
	var currentCol *string
	if v := str(existing, "columnId"); v != "" {
		currentCol = &v
	}
	resolved, err := s.resolveEditColumn(ctx, projectID, status, str(existing, "status"), currentCol)
	if err != nil {
		return err
	}
	oldStatus := str(existing, "status")
	wasCompleted := s.taskCompleted(ctx, projectID, oldStatus, currentCol, boolean(existing, "completedBeforeArchive"))
	_, err = s.Pool.Exec(ctx, `update task set status=$2, column_id=$3, status_revision=status_revision+1, updated_at=now() where id=$1`,
		taskID, status, resolved)
	if err != nil {
		return err
	}
	// Archive keeps the completion state it had, for subtask progress and
	// unarchiving; leaving the archive clears the flag again.
	if status == "archived" {
		_, _ = s.Pool.Exec(ctx, `update task set completed_before_archive=$2 where id=$1`, taskID, wasCompleted)
	} else if oldStatus == "archived" {
		_, _ = s.Pool.Exec(ctx, `update task set completed_before_archive=false where id=$1`, taskID)
	}
	if oldStatus != status {
		s.recordTaskActivity(ctx, taskID, "status_changed", actorID, "", map[string]any{"oldStatus": oldStatus, "newStatus": status})
		if assignee := str(existing, "userId"); assignee != "" && assignee != actorID {
			ws, _ := s.workspaceOfProject(ctx, projectID)
			s.pushNotification(ctx, assignee, "task_status_changed", "", map[string]any{
				"taskTitle": taskTitle(ctx, s, taskID), "oldStatus": oldStatus, "newStatus": status,
				"projectId": projectID, "workspaceId": ws,
			}, taskID, "task")
		}
	}
	if !isVirtualStatus(status) {
		var isFinal bool
		_ = s.Pool.QueryRow(ctx, `select is_final from "column" where id=$1`, *resolved).Scan(&isFinal)
		if isFinal {
			_, _ = s.createNextOccurrence(ctx, projectID, taskID, actorID)
		}
	}
	return nil
}

// taskCompleted reports whether a task sits in a final column. Archived tasks
// keep the flag they had when archived.
func (s *Server) taskCompleted(ctx context.Context, projectID, status string, columnID *string, completedBeforeArchive bool) bool {
	if status == "archived" {
		return completedBeforeArchive
	}
	if columnID != nil {
		var isFinal bool
		if err := s.Pool.QueryRow(ctx, `select is_final from "column" where id=$1 and project_id=$2`, *columnID, projectID).Scan(&isFinal); err == nil {
			return isFinal
		}
	}
	var isFinal bool
	_ = s.Pool.QueryRow(ctx, `select coalesce(min(is_final),0) from "column" where project_id=$1 and slug=$2`, projectID, status).Scan(&isFinal)
	return isFinal
}

// ---- recurrence ------------------------------------------------------------

type recurrenceRule struct {
	Frequency string `json:"frequency"`
	Interval  int    `json:"interval"`
	Weekdays  []int  `json:"weekdays"`
	TimeZone  string `json:"timeZone"`
}

func parseRecurrence(raw any) (*recurrenceRule, error) {
	var text string
	switch v := raw.(type) {
	case string:
		text = v
	case json.RawMessage:
		text = string(v)
	default:
		return nil, errors.New("no recurrence")
	}
	if strings.TrimSpace(text) == "" || text == "null" {
		return nil, errors.New("no recurrence")
	}
	var rule recurrenceRule
	if err := json.Unmarshal([]byte(text), &rule); err != nil {
		return nil, err
	}
	return &rule, nil
}

func validateRecurrence(raw json.RawMessage) error {
	var rule recurrenceRule
	if err := json.Unmarshal(raw, &rule); err != nil {
		return httpx.BadRequest("Invalid recurrence rule")
	}
	switch rule.Frequency {
	case "daily", "weekly", "monthly", "yearly":
	default:
		return httpx.BadRequest("Invalid recurrence frequency")
	}
	if rule.Interval < 1 || rule.Interval > 99 {
		return httpx.BadRequest("Recurrence interval must be between 1 and 99")
	}
	if rule.Frequency != "weekly" && len(rule.Weekdays) > 0 {
		return httpx.BadRequest("Weekdays only apply to weekly rules")
	}
	if len(rule.Weekdays) > 7 {
		return httpx.BadRequest("Invalid recurrence weekdays")
	}
	seen := map[int]bool{}
	for _, d := range rule.Weekdays {
		if d < 0 || d > 6 || seen[d] {
			return httpx.BadRequest("Invalid recurrence weekdays")
		}
		seen[d] = true
	}
	return nil
}

func nextOccurrenceDate(from time.Time, rule *recurrenceRule) time.Time {
	loc := time.UTC
	if rule.TimeZone != "" {
		if l, err := time.LoadLocation(rule.TimeZone); err == nil {
			loc = l
		}
	}
	d := from.In(loc)
	interval := rule.Interval
	if interval < 1 {
		interval = 1
	}
	switch rule.Frequency {
	case "daily":
		return d.AddDate(0, 0, interval)
	case "weekly":
		if len(rule.Weekdays) > 0 {
			today := int(d.Weekday())
			days := append([]int(nil), rule.Weekdays...)
			sort.Ints(days)
			next := -1
			for _, wd := range days {
				if wd > today {
					next = wd
					break
				}
			}
			if next >= 0 {
				return d.AddDate(0, 0, next-today)
			}
			return d.AddDate(0, 0, (7-today)+days[0]+(interval-1)*7)
		}
		return d.AddDate(0, 0, 7*interval)
	case "monthly":
		return addMonthsClamped(d, interval)
	case "yearly":
		return addMonthsClamped(d, 12*interval)
	}
	return d
}

// addMonthsClamped keeps month-end dates in range (Jan 31 + 1 month is Feb 28)
// instead of letting Go normalize the overflow into March.
func addMonthsClamped(d time.Time, months int) time.Time {
	y, m, day := d.Date()
	first := time.Date(y, m+time.Month(months), 1, d.Hour(), d.Minute(), d.Second(), d.Nanosecond(), d.Location())
	last := first.AddDate(0, 1, -1).Day()
	if day > last {
		day = last
	}
	return time.Date(first.Year(), first.Month(), day, d.Hour(), d.Minute(), d.Second(), d.Nanosecond(), d.Location())
}

// calendarDaysBetween compares local calendar days, ignoring DST hour shifts.
func calendarDaysBetween(from, to time.Time) int {
	a := time.Date(from.Year(), from.Month(), from.Day(), 0, 0, 0, 0, time.UTC)
	b := time.Date(to.Year(), to.Month(), to.Day(), 0, 0, 0, 0, time.UTC)
	return int(b.Sub(a).Hours() / 24)
}

// createNextOccurrence ports upstream's completion behaviour: a repeating task
// that lands in a final column hands its rule to a fresh task in the first open
// column, with dates moved forward. It returns the new task id, if any.
func (s *Server) createNextOccurrence(ctx context.Context, projectID, taskID, actorID string) (string, bool) {
	source, err := s.queryOne(ctx, `select `+taskSelect+` from task t where t.id=$1`, taskID)
	if err != nil {
		return "", false
	}
	rule, err := parseRecurrence(source["recurrence"])
	if err != nil {
		return "", false
	}
	ruleText := str(source, "recurrence")
	var columnID, slug string
	if err := s.Pool.QueryRow(ctx, `select id, slug from "column" where project_id=$1 and is_final=0 order by position, id limit 1`, projectID).Scan(&columnID, &slug); err != nil {
		return "", false
	}
	// Move the rule off the completed task; the row update is the claim.
	res, err := s.Pool.Exec(ctx, `update task set recurrence=null where id=$1 and recurrence is not null`, taskID)
	if err != nil {
		return "", false
	}
	if n := res.RowsAffected(); n != 1 {
		return "", false
	}
	completedAt := now()
	due := timeValue(source, "dueDate")
	var nextDue time.Time
	if due != nil {
		nextDue = nextOccurrenceDate(*due, rule)
	} else {
		nextDue = nextOccurrenceDate(completedAt, rule)
	}
	var nextStart *time.Time
	if st := timeValue(source, "startDate"); st != nil && due != nil {
		shift := calendarDaysBetween(*due, nextDue)
		v := st.AddDate(0, 0, shift)
		nextStart = &v
	}
	newTaskID := newID()
	position := s.nextTaskPosition(ctx, projectID, slug, &columnID)
	var number int
	if err := s.Pool.QueryRow(ctx, `update project set last_task_number=last_task_number+1 where id=$1 returning last_task_number`, projectID).Scan(&number); err != nil {
		return "", false
	}
	ruleJSON, _ := json.Marshal(rule)
	_, err = s.Pool.Exec(ctx, `insert into task (id, project_id, position, number, assignee_id, title, description, status, priority, start_date, due_date, created_at, updated_at, column_id, recurrence)
		values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,now(),now(),$12,$13)`,
		newTaskID, projectID, position, number, source["userId"], source["title"], source["description"], slug, source["priority"], nextStart, nextDue, columnID, string(ruleJSON))
	if err != nil {
		// Put the rule back so the series is not silently lost.
		_, _ = s.Pool.Exec(ctx, `update task set recurrence=$2 where id=$1 and recurrence is null`, taskID, ruleText)
		return "", false
	}
	if uid := str(source, "userId"); uid != "" {
		if s.assertAssignableUser(ctx, projectID, uid) != nil {
			_, _ = s.Pool.Exec(ctx, `update task set assignee_id=null where id=$1`, newTaskID)
		}
	}
	_, _ = s.Pool.Exec(ctx, `insert into custom_field_value (id, task_id, field_id, value, created_at, updated_at)
		select lower(hex(randomblob(12))), $1, field_id, value, now(), now() from custom_field_value where task_id=$2`, newTaskID, taskID)
	_, _ = s.Pool.Exec(ctx, `insert into label (id, name, color, created_at, updated_at, workspace_id, task_id, workspace_label_id)
		select lower(hex(randomblob(12))), name, color, now(), now(), workspace_id, $1, coalesce(workspace_label_id, id) from label where task_id=$2`, newTaskID, taskID)
	s.recordTaskActivity(ctx, newTaskID, "created", actorID, "", map[string]any{"recurrenceOf": taskID})
	s.publishProjectTask(projectID, newTaskID, "TASK_CREATED", "")
	return newTaskID, true
}

// ---- bulk / reorder / duplicate / export -----------------------------------

func (s *Server) handleBulkUpdate(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var body struct {
		TaskIDs        []string `json:"taskIds"`
		Operation      string   `json:"operation"`
		Value          *string  `json:"value"`
		ExpectedColumn *struct {
			WorkspaceID string `json:"workspaceId"`
			Name        string `json:"name"`
			Slug        string `json:"slug"`
			ProjectID   string `json:"projectId"`
			ColumnID    string `json:"columnId"`
		} `json:"expectedColumn"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	ctx := r.Context()
	seen := map[string]bool{}
	ids := make([]string, 0, len(body.TaskIDs))
	for _, id := range body.TaskIDs {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		httpx.WriteError(w, httpx.NotFound("No tasks found"))
		return
	}
	valid := map[string]bool{
		"updateStatus": true, "updatePriority": true, "updateAssignee": true,
		"delete": true, "addLabel": true, "removeLabel": true, "updateDueDate": true,
	}
	if !valid[body.Operation] {
		httpx.WriteError(w, httpx.BadRequest(`Unknown operation "`+body.Operation+`"`))
		return
	}
	if body.Operation == "updateStatus" && (body.Value == nil || *body.Value == "") {
		httpx.WriteError(w, httpx.BadRequest("Status value is required"))
		return
	}
	if (body.Operation == "addLabel" || body.Operation == "removeLabel") && (body.Value == nil || *body.Value == "") {
		httpx.WriteError(w, httpx.BadRequest("Label ID is required"))
		return
	}
	if body.ExpectedColumn != nil {
		if body.Operation != "updateStatus" {
			httpx.WriteError(w, httpx.BadRequest("Invalid column precondition"))
			return
		}
		exp := body.ExpectedColumn
		destSlug := ""
		if body.Value != nil {
			destSlug = *body.Value
		}
		wsID, _ := s.workspaceOfProject(ctx, exp.ProjectID)
		if wsID != exp.WorkspaceID {
			httpx.WriteError(w, httpx.NewError(409, "Selected tasks or workflow changed. Refresh before moving tasks."))
			return
		}
		var confirmed map[string]any
		if destSlug == "archived" {
			confirmed, _ = s.queryOne(ctx, `select id, name, slug, is_final from "column" where id=$1 and project_id=$2`, exp.ColumnID, exp.ProjectID)
			if confirmed == nil || str(confirmed, "slug") != exp.Slug || str(confirmed, "name") != exp.Name || !boolean(confirmed, "isFinal") {
				httpx.WriteError(w, httpx.NewError(409, "Selected tasks or workflow changed. Refresh before moving tasks."))
				return
			}
			for _, taskID := range ids {
				row, err := s.queryOne(ctx, `select `+taskSelect+` from task t where t.id=$1 and t.project_id=$2`, taskID, exp.ProjectID)
				if err != nil || str(row, "status") != exp.Slug || s.resolveBoardColumn(ctx, exp.ProjectID, str(row, "status"), strPtr(row, "columnId")) != exp.ColumnID {
					httpx.WriteError(w, httpx.NewError(409, "Selected tasks or workflow changed. Refresh before moving tasks."))
					return
				}
			}
		} else {
			rows, _ := s.query(ctx, `select id, name, slug, is_final from "column" where project_id=$1 and slug=$2`, exp.ProjectID, destSlug)
			if len(rows) != 1 || str(rows[0], "id") != exp.ColumnID || str(rows[0], "name") != exp.Name || str(rows[0], "slug") != exp.Slug || boolean(rows[0], "isFinal") {
				httpx.WriteError(w, httpx.NewError(409, "Selected tasks or workflow changed. Refresh before moving tasks."))
				return
			}
			for _, taskID := range ids {
				var status string
				if err := s.Pool.QueryRow(ctx, `select status from task where id=$1 and project_id=$2`, taskID, exp.ProjectID).Scan(&status); err != nil || status != "planned" {
					httpx.WriteError(w, httpx.NewError(409, "Selected tasks or workflow changed. Refresh before moving tasks."))
					return
				}
			}
		}
	}
	updated := 0
	for _, taskID := range ids {
		projectID, err := s.projectOfTask(ctx, taskID)
		if err != nil {
			httpx.WriteError(w, httpx.NotFound("No tasks found"))
			return
		}
		// Each bulk operation needs the permission its single-task endpoint
		// needs, mirroring upstream requireBulkTaskPermission.
		action := "update"
		switch body.Operation {
		case "delete":
			action = "delete"
		case "updateAssignee":
			action = "assign"
		case "addLabel", "removeLabel":
			if err := s.requireProjectPerm(ctx, projectID, u.ID, "label", "update"); err != nil {
				httpx.WriteError(w, err)
				return
			}
		}
		if err := s.requireProjectPerm(ctx, projectID, u.ID, "task", action); err != nil {
			httpx.WriteError(w, err)
			return
		}
		switch body.Operation {
		case "updateStatus":
			if err := s.setTaskStatus(ctx, projectID, taskID, *body.Value, nil, u.ID); err != nil {
				httpx.WriteError(w, err)
				return
			}
		case "updatePriority":
			if body.Value == nil || !validPriority(*body.Value) {
				httpx.WriteError(w, httpx.BadRequest("Invalid priority"))
				return
			}
			_, _ = s.Pool.Exec(ctx, `update task set priority=$2, updated_at=now() where id=$1`, taskID, *body.Value)
		case "updateAssignee":
			var v *string
			if body.Value != nil && strings.TrimSpace(*body.Value) != "" {
				trimmed := strings.TrimSpace(*body.Value)
				if err := s.assertAssignableUser(ctx, projectID, trimmed); err != nil {
					httpx.WriteError(w, err)
					return
				}
				v = &trimmed
				s.notifyTaskAssignment(ctx, projectID, taskID, u.ID, trimmed)
			}
			_, _ = s.Pool.Exec(ctx, `update task set assignee_id=$2, updated_at=now() where id=$1`, taskID, v)
		case "delete":
			_, _ = s.Pool.Exec(ctx, `delete from task where id=$1`, taskID)
		case "addLabel":
			_, _ = s.Pool.Exec(ctx, `insert into label (id, name, color, created_at, task_id, workspace_id, updated_at, workspace_label_id)
				select $1, name, color, now(), $2, workspace_id, now(), id from label where id=$3 and task_id is null`, newID(), taskID, *body.Value)
		case "removeLabel":
			_, _ = s.Pool.Exec(ctx, `delete from label where task_id=$1 and (id=$2 or workspace_label_id=$2)`, taskID, *body.Value)
		case "updateDueDate":
			var t *time.Time
			if body.Value != nil && *body.Value != "" {
				parsed, err := httpx.ParseTime(*body.Value)
				if err != nil {
					httpx.WriteError(w, httpx.BadRequest("Invalid dueDate"))
					return
				}
				t = parsed
			}
			_, _ = s.Pool.Exec(ctx, `update task set due_date=$2, updated_at=now() where id=$1`, taskID, t)
		}
		updated++
	}
	httpx.WriteJSON(w, 200, map[string]any{"success": true, "updatedCount": updated})
}

func (s *Server) handleReorderTasks(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var body struct {
		ProjectID     string          `json:"projectId"`
		Tasks         []reorderEntry  `json:"tasks"`
		ExpectedTasks json.RawMessage `json:"expectedTasks"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.requireProjectPerm(r.Context(), body.ProjectID, u.ID, "task", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	ctx := r.Context()
	seen := map[string]bool{}
	for _, t := range body.Tasks {
		if seen[t.ID] {
			httpx.WriteError(w, httpx.BadRequest("Task IDs must be unique"))
			return
		}
		seen[t.ID] = true
		if t.Position < 0 || t.Position > maxTaskPosition {
			httpx.WriteError(w, httpx.BadRequest("Invalid position"))
			return
		}
	}
	// An array precondition is a snapshot of the affected cards.
	if len(body.ExpectedTasks) > 0 && string(body.ExpectedTasks) != "null" {
		var expected []reorderEntry
		if json.Unmarshal(body.ExpectedTasks, &expected) == nil {
			for _, e := range expected {
				current, err := s.queryOne(ctx, `select position, status from task where id=$1 and project_id=$2`, e.ID, body.ProjectID)
				if err != nil || num(current, "position") != e.Position || str(current, "status") != e.Status {
					httpx.WriteError(w, httpx.NewError(409, "Board changed; refresh before reordering"))
					return
				}
			}
		}
	}
	type updatedEntry struct {
		ID       string
		Position int
		Status   string
		ColumnID *string
	}
	updates := make([]updatedEntry, 0, len(body.Tasks))
	for _, t := range body.Tasks {
		row, err := s.queryOne(ctx, `select `+taskSelect+` from task t where t.id=$1 and t.project_id=$2`, t.ID, body.ProjectID)
		if err != nil {
			httpx.WriteError(w, httpx.NotFound("Tasks must belong to the requested project"))
			return
		}
		status := t.Status
		var columnID *string
		if v := str(row, "columnId"); v != "" {
			columnID = &v
		}
		if status != "" {
			var err error
			columnID, err = s.resolveEditColumn(ctx, body.ProjectID, status, str(row, "status"), columnID)
			if err != nil {
				httpx.WriteError(w, err)
				return
			}
		} else {
			status = str(row, "status")
		}
		updates = append(updates, updatedEntry{ID: t.ID, Position: t.Position, Status: status, ColumnID: columnID})
	}
	for _, up := range updates {
		prior, _ := s.queryOne(ctx, `select status from task where id=$1`, up.ID)
		_, _ = s.Pool.Exec(ctx, `update task set position=$2, status=$3, column_id=$4, updated_at=now() where id=$1`,
			up.ID, up.Position, up.Status, up.ColumnID)
		if old := str(prior, "status"); old != up.Status {
			s.recordTaskActivity(ctx, up.ID, "status_changed", u.ID, "", map[string]any{"oldStatus": old, "newStatus": up.Status})
			if !isVirtualStatus(up.Status) {
				var isFinal bool
				_ = s.Pool.QueryRow(ctx, `select is_final from "column" where id=$1`, up.ColumnID).Scan(&isFinal)
				if isFinal {
					_, _ = s.createNextOccurrence(ctx, body.ProjectID, up.ID, u.ID)
				}
			}
		}
	}
	s.publishProjectTask(body.ProjectID, "", "TASKS_REORDERED", "")
	out := make([]map[string]any, 0, len(updates))
	for _, up := range updates {
		out = append(out, map[string]any{"id": up.ID, "position": up.Position, "status": up.Status})
	}
	httpx.WriteJSON(w, 200, out)
}

type reorderEntry struct {
	ID       string `json:"id"`
	Position int    `json:"position"`
	Status   string `json:"status"`
}

func (s *Server) handleMoveTask(w http.ResponseWriter, r *http.Request) {
	rawBytes, err := httpx.ReadBody(r)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		DestinationProjectID string `json:"destinationProjectId"`
		DestinationStatus    string `json:"destinationStatus"`
		// Older clients used the status endpoint shape here.
		Status   string `json:"status"`
		ColumnID string `json:"columnId"`
	}
	if len(rawBytes) > 0 {
		if err := json.Unmarshal(rawBytes, &body); err != nil {
			httpx.WriteError(w, httpx.BadRequest("Request body must be valid JSON"))
			return
		}
	}
	if body.DestinationProjectID == "" {
		// Legacy status-shaped body: replay it through the status handler.
		r.Body = io.NopCloser(bytes.NewReader(rawBytes))
		s.taskFieldHandler("status")(w, r)
		return
	}
	u := userFrom(r.Context())
	id := param(r, "id")
	ctx := r.Context()
	sourceProjectID, err := s.projectOfTask(ctx, id)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.requireProjectPerm(ctx, sourceProjectID, u.ID, "task", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if sourceProjectID == body.DestinationProjectID {
		httpx.WriteError(w, httpx.BadRequest("Task is already in that project"))
		return
	}
	sourceWS, err := s.workspaceOfProject(ctx, sourceProjectID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	destWS, err := s.workspaceOfProject(ctx, body.DestinationProjectID)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Project not found"))
		return
	}
	if sourceWS != destWS {
		httpx.WriteError(w, httpx.NotFound("Project not found"))
		return
	}
	if err := s.requireProjectPerm(ctx, body.DestinationProjectID, u.ID, "task", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	existing, err := s.queryOne(ctx, `select `+taskSelect+` from task t where t.id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Task not found"))
		return
	}
	var firstColumnID, firstSlug string
	if err := s.Pool.QueryRow(ctx, `select id, slug from "column" where project_id=$1 order by position, id limit 1`, body.DestinationProjectID).Scan(&firstColumnID, &firstSlug); err != nil {
		httpx.WriteError(w, httpx.BadRequest("Destination project does not have a workflow"))
		return
	}
	resolvedID, resolvedSlug := firstColumnID, firstSlug
	if body.DestinationStatus != "" {
		err := s.Pool.QueryRow(ctx, `select id, slug from "column" where project_id=$1 and slug=$2 order by position, id limit 1`, body.DestinationProjectID, body.DestinationStatus).Scan(&resolvedID, &resolvedSlug)
		if err != nil {
			httpx.WriteError(w, httpx.BadRequest("Selected status is not valid for the destination project"))
			return
		}
	} else {
		_ = s.Pool.QueryRow(ctx, `select id, slug from "column" where project_id=$1 and slug=$2 order by position, id limit 1`, body.DestinationProjectID, str(existing, "status")).Scan(&resolvedID, &resolvedSlug)
	}
	position := s.nextTaskPosition(ctx, body.DestinationProjectID, resolvedSlug, &resolvedID)
	var number int
	if err := s.Pool.QueryRow(ctx, `update project set last_task_number=last_task_number+1 where id=$1 returning last_task_number`, body.DestinationProjectID).Scan(&number); err != nil {
		httpx.WriteError(w, httpx.Internal("Could not move task"))
		return
	}
	// An assignee without access to the destination project is unassigned.
	var assignee *string
	if v := str(existing, "userId"); v != "" {
		if s.projectAccessAllowed(ctx, body.DestinationProjectID, v) == nil {
			assignee = &v
		} else {
			_, _ = s.Pool.Exec(ctx, `update task set assignee_id=null where id=$1`, id)
			s.recordTaskActivity(ctx, id, "unassigned", u.ID, "", map[string]any{})
		}
	}
	_, err = s.Pool.Exec(ctx, `update task set project_id=$2, status=$3, column_id=$4, number=$5, position=$6, updated_at=now() where id=$1`,
		id, body.DestinationProjectID, resolvedSlug, resolvedID, number, position)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not move task"))
		return
	}
	sourceName := ""
	_ = s.Pool.QueryRow(ctx, `select name from project where id=$1`, sourceProjectID).Scan(&sourceName)
	destName := ""
	_ = s.Pool.QueryRow(ctx, `select name from project where id=$1`, body.DestinationProjectID).Scan(&destName)
	s.recordTaskActivity(ctx, id, "moved", u.ID, "", map[string]any{
		"fromProjectId": sourceProjectID, "fromProjectName": sourceName,
		"toProjectId": body.DestinationProjectID, "toProjectName": destName,
		"oldStatus": str(existing, "status"), "newStatus": resolvedSlug,
	})
	var destinationFinal bool
	_ = s.Pool.QueryRow(ctx, `select is_final from "column" where id=$1`, resolvedID).Scan(&destinationFinal)
	if destinationFinal {
		_, _ = s.createNextOccurrence(ctx, body.DestinationProjectID, id, u.ID)
	}
	s.publishProjectTask(sourceProjectID, id, "TASK_DELETED", "")
	s.publishProjectTask(body.DestinationProjectID, id, "TASK_CREATED", "")
	task, _ := s.queryOne(ctx, `select `+taskSelect+`, us.name as assignee_name from task t left join "user" us on us.id=t.assignee_id where t.id=$1`, id)
	out := taskJSON(task)
	out["assigneeName"] = task["assigneeName"]
	if assignee == nil {
		out["userId"] = nil
	}
	httpx.WriteJSON(w, 200, map[string]any{"task": out, "sourceProjectId": sourceProjectID, "destinationProjectId": body.DestinationProjectID})
}

func (s *Server) handleDuplicateTask(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id := param(r, "id")
	projectID, err := s.projectOfTask(r.Context(), id)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.requireProjectPerm(r.Context(), projectID, u.ID, "task", "create"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		Title *string `json:"title"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	ctx := r.Context()
	source, err := s.queryOne(ctx, `select `+taskSelect+` from task t where t.id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Task not found"))
		return
	}
	// A duplicate subtask keeps its parents, which upstream treats as a
	// task:update action on top of task:create.
	parentRows, _ := s.query(ctx, `select source_task_id, relation_type from task_relation where target_task_id=$1 and relation_type='subtask'`, id)
	if len(parentRows) > 0 {
		if err := s.checkProjectPermission(ctx, projectID, u.ID, "task", "update"); err != nil {
			httpx.WriteError(w, err)
			return
		}
	}
	status := str(source, "status")
	var columnID *string
	colRows, _ := s.query(ctx, `select id from "column" where project_id=$1 and slug=$2 order by position, id`, projectID, status)
	if len(colRows) == 1 {
		v := str(colRows[0], "id")
		columnID = &v
	} else if len(colRows) > 1 {
		if v := str(source, "columnId"); v != "" {
			for _, c := range colRows {
				if str(c, "id") == v {
					columnID = &v
				}
			}
		}
	}
	title := str(source, "title")
	if body.Title != nil && strings.TrimSpace(*body.Title) != "" {
		title = strings.TrimSpace(*body.Title)
	}
	assigneeID := str(source, "userId")
	if assigneeID != "" {
		if err := s.assertAssignableUser(ctx, projectID, assigneeID); err != nil {
			httpx.WriteError(w, httpx.Forbidden("User is not assignable to this task"))
			return
		}
	}
	newTaskID := newID()
	position := s.nextTaskPosition(ctx, projectID, status, columnID)
	var number int
	if err := s.Pool.QueryRow(ctx, `update project set last_task_number=last_task_number+1 where id=$1 returning last_task_number`, projectID).Scan(&number); err != nil {
		httpx.WriteError(w, httpx.Internal("Could not duplicate task"))
		return
	}
	_, err = s.Pool.Exec(ctx, `insert into task (id, project_id, position, number, assignee_id, title, description, status, priority, start_date, due_date, created_at, updated_at, column_id, recurrence)
		select $1, project_id, $2, $3, assignee_id, $4, description, status, priority, start_date, due_date, now(), now(), $5, null from task where id=$6`,
		newTaskID, position, number, title, columnID, id)
	if err != nil {
		logErr("duplicate task", err)
		httpx.WriteError(w, httpx.Internal("Could not duplicate task"))
		return
	}
	// Copy labels. Workspace-linked copies follow their definition; a
	// task-only label stays independent (workspace_label_id null).
	labelRows, _ := s.query(ctx, `select id, name, color, workspace_id, workspace_label_id from label where task_id=$1`, id)
	for _, l := range labelRows {
		name, color := str(l, "name"), str(l, "color")
		var defID any
		if v := str(l, "workspaceLabelId"); v != "" {
			def, err := s.queryOne(ctx, `select name, color, deletion_started_at from label where id=$1`, v)
			if err != nil || def["deletionStartedAt"] != nil {
				continue
			}
			name, color = str(def, "name"), str(def, "color")
			defID = v
		}
		_, _ = s.Pool.Exec(ctx, `insert into label (id, name, color, created_at, updated_at, workspace_id, task_id, workspace_label_id)
			values($1,$2,$3,now(),now(),$4,$5,$6)`, newID(), name, color, str(l, "workspaceId"), newTaskID, defID)
	}
	cfRows, _ := s.query(ctx, `select field_id, value from custom_field_value where task_id=$1`, id)
	for _, cf := range cfRows {
		_, _ = s.Pool.Exec(ctx, `insert into custom_field_value (id, task_id, field_id, value, created_at, updated_at)
			values($1,$2,$3,$4,now(),now())`, newID(), newTaskID, str(cf, "fieldId"), cf["value"])
	}
	// A duplicate subtask stays a subtask of the same parents.
	for _, rel := range parentRows {
		_, _ = s.Pool.Exec(ctx, `insert into task_relation (id, source_task_id, target_task_id, relation_type, created_at)
			values($1,$2,$3,'subtask',now())`, newID(), str(rel, "sourceTaskId"), newTaskID)
	}
	s.recordTaskActivity(ctx, newTaskID, "created", u.ID, "", nil)
	s.publishProjectTask(projectID, newTaskID, "TASK_CREATED", "")
	row, _ := s.queryOne(ctx, `select `+taskSelect+`, us.name as assignee_name from task t left join "user" us on us.id=t.assignee_id where t.id=$1`, newTaskID)
	out := taskJSON(row)
	out["assigneeName"] = row["assigneeName"]
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleExportTasks(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if err := s.requireProjectPerm(r.Context(), projectID, u.ID, "project", "read"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.checkProjectPermission(r.Context(), projectID, u.ID, "task", "read"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	proj, err := s.projectRow(r, projectID)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Project not found"))
		return
	}
	tasks, err := s.query(r.Context(), `select `+taskSelect+` from task t where t.project_id=$1 order by position`, projectID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(tasks))
	for _, t := range tasks {
		labelRows, _ := s.query(r.Context(), `select name, color from label where task_id=$1`, str(t, "id"))
		labels := make([]map[string]any, 0, len(labelRows))
		for _, l := range labelRows {
			labels = append(labels, map[string]any{"name": l["name"], "color": l["color"]})
		}
		priority := str(t, "priority")
		if priority == "" {
			priority = "low"
		}
		desc := str(t, "description")
		out = append(out, map[string]any{
			"title":       t["title"],
			"description": desc,
			"status":      t["status"],
			"priority":    priority,
			"dueDate":     isoTimeValue(t["dueDate"]),
			"startDate":   isoTimeValue(t["startDate"]),
			"userId":      nullableTaskString(t["userId"]),
			"labels":      labels,
		})
	}
	httpx.WriteJSON(w, 200, map[string]any{
		"project": map[string]any{
			"name":        proj["name"],
			"slug":        proj["slug"],
			"description": proj["description"],
			"exportedAt":  httpx.FormatTime(now()),
		},
		"tasks": out,
	})
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}

func isoTimeValue(v any) any {
	switch x := v.(type) {
	case time.Time:
		return x.UTC().Format(time.RFC3339Nano)
	case *time.Time:
		if x == nil {
			return nil
		}
		return x.UTC().Format(time.RFC3339Nano)
	case string:
		if x == "" {
			return nil
		}
		return x
	default:
		return nil
	}
}

func nullableTaskString(v any) any {
	if v == nil {
		return nil
	}
	if sv, ok := v.(string); ok && sv == "" {
		return nil
	}
	return v
}

func (s *Server) handleAssignedTasks(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	wsID := r.URL.Query().Get("workspaceId")
	if wsID == "" {
		httpx.WriteError(w, httpx.BadRequest("Invalid workspace ID or query parameters"))
		return
	}
	if _, _, err := s.requireWorkspaceMembership(r.Context(), wsID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	ctx := r.Context()
	openAndMine := `p.workspace_id=$1 and p.archived_at is null and t.assignee_id=$2 and t.status<>'archived'
		and not coalesce((select c.is_final from "column" c where c.id=t.column_id and c.project_id=t.project_id),
			exists(select 1 from "column" c where c.project_id=t.project_id and c.slug=t.status and c.is_final))
		and (not exists (select 1 from workspace_member_access a where a.workspace_id=p.workspace_id and a.user_id=$2 and a.project_access='selected')
			or p.id in (select project_id from workspace_member_project where workspace_id=p.workspace_id and user_id=$2)
			or exists (select 1 from "user" su where su.id=$2 and coalesce(su.role,'') like '%admin%'))`
	countOnly := r.URL.Query().Get("countOnly") == "true"
	var total int
	_ = s.Pool.QueryRow(ctx, `select count(*) from task t join project p on p.id=t.project_id where `+openAndMine, wsID, u.ID).Scan(&total)
	if countOnly {
		httpx.WriteJSON(w, 200, map[string]any{"tasks": []any{}, "total": total})
		return
	}
	rows, err := s.query(ctx, `select t.id, t.project_id, t.number, t.title, t.status, t.priority, t.due_date, t.created_at,
		p.name as project_name, p.slug as project_slug, p.icon as project_icon,
		(select c.name from "column" c where c.project_id=t.project_id and c.slug=t.status
			order by case when c.id=t.column_id then 0 else 1 end, c.position, c.created_at, c.id limit 1) as status_name,
		(select c.icon from "column" c where c.project_id=t.project_id and c.slug=t.status
			order by case when c.id=t.column_id then 0 else 1 end, c.position, c.created_at, c.id limit 1) as status_icon
		from task t join project p on p.id=t.project_id where `+openAndMine+`
		order by t.due_date asc nulls last,
			case t.priority when 'urgent' then 4 when 'high' then 3 when 'medium' then 2 when 'low' then 1 else 0 end desc,
			t.created_at asc, t.id asc limit 100`, wsID, u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, t := range rows {
		labelRows, _ := s.query(ctx, `select id, name, color from label where task_id=$1 order by name, id`, str(t, "id"))
		out = append(out, map[string]any{
			"id":          t["id"],
			"projectId":   t["projectId"],
			"number":      t["number"],
			"title":       t["title"],
			"status":      t["status"],
			"statusName":  t["statusName"],
			"statusIcon":  t["statusIcon"],
			"priority":    t["priority"],
			"dueDate":     t["dueDate"],
			"projectName": t["projectName"],
			"projectSlug": t["projectSlug"],
			"projectIcon": t["projectIcon"],
			"labels":      obj(labelRows),
		})
	}
	httpx.WriteJSON(w, 200, map[string]any{"tasks": out, "total": total})
}

func (s *Server) handleTaskByTicketID(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	ticket := param(r, "ticketId")
	idx := strings.LastIndex(ticket, "-")
	if idx <= 0 || idx == len(ticket)-1 {
		httpx.WriteError(w, httpx.BadRequest("Invalid ticket ID"))
		return
	}
	slug, numberStr := ticket[:idx], ticket[idx+1:]
	number, err := strconv.Atoi(numberStr)
	if err != nil || number <= 0 {
		httpx.WriteError(w, httpx.BadRequest("Invalid ticket ID"))
		return
	}
	query := `select ` + taskSelect + `, p.workspace_id, us.name as assignee_name from task t
		join project p on p.id=t.project_id left join "user" us on us.id=t.assignee_id
		where lower(p.slug)=lower($1) and t.number=$2`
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
	query += ` order by p.archived_at nulls first, p.created_at desc`
	rows, err := s.query(r.Context(), query, args...)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	var found map[string]any
	for _, row := range rows {
		if s.projectAccessAllowed(r.Context(), str(row, "projectId"), u.ID) == nil {
			if found != nil {
				httpx.WriteError(w, httpx.NewError(409, "Ticket ID matches multiple accessible tasks"))
				return
			}
			found = row
		}
	}
	if found == nil {
		httpx.WriteError(w, httpx.NotFound("No accessible task has this ticket ID"))
		return
	}
	out := taskJSON(found)
	out["workspaceId"] = found["workspaceId"]
	out["columnId"] = found["columnId"]
	out["assigneeName"] = found["assigneeName"]
	out["assigneeId"] = found["userId"]
	httpx.WriteJSON(w, 200, out)
}

// ---- description paging ----------------------------------------------------

const descriptionChunkCharacters = 32 * 1024

func taskDescriptionVersion(row map[string]any) string {
	if t := timeValue(row, "updatedAt"); t != nil {
		return strconv.FormatInt(t.UnixMilli(), 10)
	}
	return "0"
}

func taskDescriptionPage(row map[string]any, offset int, version string) (map[string]any, error) {
	current := taskDescriptionVersion(row)
	if version != "" && version != current {
		return nil, httpx.NewError(409, "Description changed or is unavailable; refresh before loading it again")
	}
	chars := []rune(str(row, "description"))
	if offset < 0 {
		offset = 0
	}
	if offset > len(chars) {
		offset = len(chars)
	}
	end := offset + descriptionChunkCharacters
	if end > len(chars) {
		end = len(chars)
	}
	var next any
	if end < len(chars) {
		next = end
	}
	return map[string]any{
		"content":    string(chars[offset:end]),
		"version":    current,
		"nextOffset": next,
	}, nil
}

func (s *Server) handleDescriptionMatches(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("query"))
	if q == "" {
		httpx.WriteError(w, httpx.BadRequest("Search query is required"))
		return
	}
	after := r.URL.Query().Get("after")
	args := []any{projectID, q}
	query := `select id from task where project_id=$1 and length(cast(description as blob)) > 65536
		and instr(lower(description), lower($2)) > 0`
	if after != "" {
		query += ` and id > $3`
		args = append(args, after)
	}
	query += ` order by id limit 101`
	rows, err := s.query(r.Context(), query, args...)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	ids := make([]string, 0, len(rows))
	for i, row := range rows {
		if i == 100 {
			break
		}
		ids = append(ids, str(row, "id"))
	}
	var nextCursor any
	if len(rows) > 100 {
		nextCursor = ids[len(ids)-1]
	}
	httpx.WriteJSON(w, 200, map[string]any{"ids": ids, "nextCursor": nextCursor})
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
	row, err := s.queryOne(r.Context(), `select id, description, updated_at from task where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Task not found"))
		return
	}
	offset := httpx.QueryInt(r, "offset", 0, 0, 2_000_000_000)
	page, err := taskDescriptionPage(row, offset, r.URL.Query().Get("version"))
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, 200, page)
}

// ---- import ----------------------------------------------------------------

func (s *Server) handleImportTasks(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if err := s.requireProjectPerm(r.Context(), projectID, u.ID, "task", "create"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	proj, err := s.projectRow(r, projectID)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Project not found"))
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
	wsID, _ := s.workspaceOfProject(ctx, projectID)
	columns, _ := s.query(ctx, `select id, slug, name from "column" where project_id=$1 order by position`, projectID)
	resolveStatus := func(status string) (string, string, string, string) {
		// returns status, column id ("" for virtual), warning, error
		if status == "" {
			status = "to-do"
		}
		if isVirtualStatus(status) {
			return status, "", "", ""
		}
		var bySlug, byName []map[string]any
		for _, c := range columns {
			if str(c, "slug") == status {
				bySlug = append(bySlug, c)
			}
			if strings.EqualFold(str(c, "name"), status) || slugify(str(c, "name")) == slugify(status) {
				byName = append(byName, c)
			}
		}
		matches := bySlug
		if len(matches) == 0 {
			matches = byName
		}
		if len(matches) > 1 {
			return "", "", "", `Status "` + status + `" matches more than one column`
		}
		if len(matches) == 1 {
			return str(matches[0], "slug"), str(matches[0], "id"), "", ""
		}
		return "planned", "", `Unknown status "` + status + `" mapped to "planned"`, ""
	}
	resolveAssignee := func(ref string) (string, string) {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			return "", ""
		}
		row, err := s.queryOne(ctx, `select id from "user" where id=$1`, ref)
		if err != nil {
			row, err = s.queryOne(ctx, `select id from "user" where lower(email)=lower($1) limit 1`, ref)
		}
		if err != nil {
			return "", "User is not assignable"
		}
		id := str(row, "id")
		if _, _, err := s.requireWorkspaceMembership(ctx, wsID, id); err != nil {
			return "", "User is not assignable"
		}
		if s.projectAccessAllowed(ctx, projectID, id) != nil {
			return "", "User does not have access to this project"
		}
		return id, ""
	}
	results := make([]map[string]any, 0, len(body.Tasks))
	successful := 0
	for _, item := range body.Tasks {
		taskData := map[string]any{
			"title": item.Title, "description": item.Description, "status": item.Status,
			"priority": item.Priority, "startDate": item.StartDate, "dueDate": item.DueDate, "userId": item.UserID,
		}
		title := strings.TrimSpace(item.Title)
		if title == "" {
			results = append(results, map[string]any{"success": false, "error": "Task title cannot be empty", "task": taskData})
			continue
		}
		status, colID, warning, resolveErr := resolveStatus(item.Status)
		if resolveErr != "" {
			results = append(results, map[string]any{"success": false, "error": resolveErr, "task": taskData})
			continue
		}
		warnings := []string{}
		if warning != "" {
			warnings = append(warnings, warning)
		}
		priority := item.Priority
		if priority == "" {
			priority = "low"
		}
		if !validPriority(priority) {
			warnings = append(warnings, `Unknown priority "`+priority+`" mapped to "no-priority"`)
			priority = "no-priority"
		}
		start, err := httpx.ParseTime(ptrString(item.StartDate))
		if err != nil {
			results = append(results, map[string]any{"success": false, "error": "Invalid startDate", "task": taskData})
			continue
		}
		due, err := httpx.ParseTime(ptrString(item.DueDate))
		if err != nil {
			results = append(results, map[string]any{"success": false, "error": "Invalid dueDate", "task": taskData})
			continue
		}
		if start != nil && due != nil && start.After(*due) {
			results = append(results, map[string]any{"success": false, "error": "Start date cannot be after due date", "task": taskData})
			continue
		}
		assigneeID, assigneeErr := resolveAssignee(ptrString(item.UserID))
		if assigneeErr != "" {
			results = append(results, map[string]any{"success": false, "error": assigneeErr, "task": taskData})
			continue
		}
		var columnID *string
		if colID != "" {
			columnID = &colID
		}
		id := newID()
		position := s.nextTaskPosition(ctx, projectID, status, columnID)
		var number int
		if err := s.Pool.QueryRow(ctx, `update project set last_task_number=last_task_number+1 where id=$1 returning last_task_number`, projectID).Scan(&number); err != nil {
			results = append(results, map[string]any{"success": false, "error": "Could not allocate task number", "task": taskData})
			continue
		}
		var assignee *string
		if assigneeID != "" {
			assignee = &assigneeID
		}
		_, err = s.Pool.Exec(ctx, `insert into task (id, project_id, position, number, assignee_id, title, description, status, priority, start_date, due_date, created_at, updated_at, column_id)
			values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,now(),now(),$12)`,
			id, projectID, position, number, assignee, title, item.Description, status, priority, start, due, columnID)
		if err != nil {
			logErr("import task", err)
			results = append(results, map[string]any{"success": false, "error": "Failed to create task", "task": taskData})
			continue
		}
		s.recordTaskActivity(ctx, id, "create", u.ID, "imported the task", nil)
		created, _ := s.queryOne(ctx, `select `+taskSelect+` from task t where t.id=$1`, id)
		entry := map[string]any{"success": true, "task": taskJSON(created)}
		if len(warnings) > 0 {
			entry["warnings"] = warnings
		}
		results = append(results, entry)
		successful++
	}
	s.publishProject("", projectID, "PROJECT_UPDATED", nil)
	httpx.WriteJSON(w, 200, map[string]any{
		"importedAt": httpx.FormatTime(now()),
		"project":    map[string]any{"id": proj["id"], "name": proj["name"], "slug": proj["slug"]},
		"results": map[string]any{
			"total": len(body.Tasks), "successful": successful, "failed": len(body.Tasks) - successful, "tasks": results,
		},
	})
}

func ptrString(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}
