package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/neurorune/kaneo/internal/httpx"
)

// escapeLike neutralizes LIKE wildcards so a query containing % or _ matches
// literally. SQLite accepts ESCAPE '\'.
func escapeSearchLike(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

// searchProjectAccess limits projects to those the user can see, honouring
// restricted memberships and instance admins.
func searchProjectAccess(alias string, arg string) string {
	return `(not exists (select 1 from workspace_member_access a where a.workspace_id=` + alias + `.workspace_id and a.user_id=` + arg + ` and a.project_access='selected')
		or ` + alias + `.id in (select project_id from workspace_member_project where workspace_id=` + alias + `.workspace_id and user_id=` + arg + `)
		or exists (select 1 from "user" su where su.id=` + arg + ` and coalesce(su.role,'') like '%admin%'))`
}

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" {
		httpx.WriteError(w, httpx.BadRequest("Search query is required"))
		return
	}
	kind := r.URL.Query().Get("type")
	if kind == "" {
		kind = "all"
	}
	wsID := r.URL.Query().Get("workspaceId")
	projectID := r.URL.Query().Get("projectId")
	limit := httpx.QueryInt(r, "limit", 20, 1, 100)
	like := "%" + escapeSearchLike(strings.ToLower(q)) + "%"

	type result struct {
		id        string
		kind      string
		title     string
		desc      string
		content   string
		projectID string
		project   string
		slug      string
		wsID      string
		wsName    string
		userID    string
		userName  string
		createdAt any
		score     int
		number    any
		priority  any
		status    any
	}
	results := make([]result, 0)

	scope := ""
	args := []any{u.ID, like}
	if wsID != "" {
		scope += " and p.workspace_id=$3"
		args = append(args, wsID)
	}
	if projectID != "" {
		scope += " and p.id=$" + itoa(len(args)+1)
		args = append(args, projectID)
	}

	if kind == "all" || kind == "tasks" {
		match := `(lower(t.title) like $2 escape '\' or lower(t.description) like $2 escape '\')`
		taskArgs := append([]any{}, args...)
		shortIDMatch := ""
		if slug, number, ok := ticketQuery(q); ok {
			shortIDMatch = ` or (lower(p.slug)=lower($` + itoa(len(taskArgs)+1) + `) and t.number=$` + itoa(len(taskArgs)+2) + `)`
			taskArgs = append(taskArgs, slug, number)
		}
		rows, qerr := s.query(r.Context(), `select t.id, t.title, coalesce(t.description,'') as description, t.project_id,
			p.name as project_name, p.slug as project_slug, p.workspace_id, w.name as workspace_name,
			t.assignee_id as user_id, au.name as user_name, t.created_at, t.number, t.priority, t.status
			from task t join project p on p.id=t.project_id join workspace w on w.id=p.workspace_id
			left join "user" au on au.id=t.assignee_id
			where (`+match+shortIDMatch+`)
			and (p.workspace_id in (select workspace_id from workspace_member where user_id=$1)
				or exists (select 1 from "user" su where su.id=$1 and coalesce(su.role,'') like '%admin%'))
			and `+searchProjectAccess("p", "$1")+scope+`
			order by t.updated_at desc limit 100`, taskArgs...)
		if qerr != nil {
			logErr("search tasks", qerr)
		}
		for _, row := range rows {
			score := 1
			title := strings.ToLower(str(row, "title"))
			desc := strings.ToLower(str(row, "description"))
			needle := strings.ToLower(q)
			if strings.Contains(title, needle) {
				score = 3
			} else if strings.Contains(desc, needle) {
				score = 2
			}
			if slug, number, ok := ticketQuery(q); ok && strings.EqualFold(str(row, "projectSlug"), slug) && num(row, "number") == number {
				score = 10
			}
			results = append(results, result{
				id: str(row, "id"), kind: "task", title: str(row, "title"), desc: str(row, "description"),
				projectID: str(row, "projectId"), project: str(row, "projectName"), slug: str(row, "projectSlug"),
				wsID: str(row, "workspaceId"), wsName: str(row, "workspaceName"), userID: str(row, "userId"),
				userName: str(row, "userName"), createdAt: row["createdAt"], score: score, number: row["number"],
				priority: row["priority"], status: row["status"],
			})
		}
	}

	if kind == "all" || kind == "projects" {
		pScope := ""
		pArgs := []any{u.ID, like}
		if wsID != "" {
			pScope += " and p.workspace_id=$3"
			pArgs = append(pArgs, wsID)
		}
		rows, _ := s.query(r.Context(), `select p.id, p.name, coalesce(p.description,'') as description, p.slug,
			p.workspace_id, w.name as workspace_name, p.created_at
			from project p join workspace w on w.id=p.workspace_id
			where (lower(p.name) like $2 escape '\' or lower(p.description) like $2 escape '\')
			and (p.workspace_id in (select workspace_id from workspace_member where user_id=$1)
				or exists (select 1 from "user" su where su.id=$1 and coalesce(su.role,'') like '%admin%'))
			and `+searchProjectAccess("p", "$1")+pScope+`
			order by p.updated_at desc limit 100`, pArgs...)
		for _, row := range rows {
			score := 1
			if strings.Contains(strings.ToLower(str(row, "name")), strings.ToLower(q)) {
				score = 3
			} else if strings.Contains(strings.ToLower(str(row, "description")), strings.ToLower(q)) {
				score = 2
			}
			results = append(results, result{
				id: str(row, "id"), kind: "project", title: str(row, "name"), desc: str(row, "description"),
				projectID: str(row, "id"), project: str(row, "name"), slug: str(row, "slug"),
				wsID: str(row, "workspaceId"), wsName: str(row, "workspaceName"), createdAt: row["createdAt"], score: score,
			})
		}
	}

	if kind == "all" || kind == "workspaces" {
		rows, _ := s.query(r.Context(), `select w.id, w.name, coalesce(w.description,'') as description, w.slug, w.created_at
			from workspace w join workspace_member m on m.workspace_id=w.id
			where m.user_id=$1 and (lower(w.name) like $2 escape '\' or lower(w.description) like $2 escape '\') limit 100`, u.ID, like)
		for _, row := range rows {
			score := 1
			if strings.Contains(strings.ToLower(str(row, "name")), strings.ToLower(q)) {
				score = 3
			} else if strings.Contains(strings.ToLower(str(row, "description")), strings.ToLower(q)) {
				score = 2
			}
			results = append(results, result{
				id: str(row, "id"), kind: "workspace", title: str(row, "name"), desc: str(row, "description"),
				slug: str(row, "slug"), wsID: str(row, "id"), wsName: str(row, "name"), createdAt: row["createdAt"], score: score,
			})
		}
	}

	if kind == "all" || kind == "comments" || kind == "activities" {
		commentFilter := ""
		if kind == "comments" {
			commentFilter = " and a.type='comment'"
		}
		rows, _ := s.query(r.Context(), `select a.id, a.content, a.type, a.event_data, a.task_id, a.user_id, a.created_at,
			t.title as task_title, t.number as task_number, t.project_id, p.name as project_name, p.slug as project_slug, p.workspace_id,
			w.name as workspace_name, au.name as user_name
			from activity a join task t on t.id=a.task_id join project p on p.id=t.project_id
			join workspace w on w.id=p.workspace_id left join "user" au on au.id=a.user_id
			where (lower(coalesce(a.content, cast(a.event_data as text), '')) like $2 escape '\' or lower(t.title) like $2 escape '\')`+commentFilter+`
			and (p.workspace_id in (select workspace_id from workspace_member where user_id=$1)
				or exists (select 1 from "user" su where su.id=$1 and coalesce(su.role,'') like '%admin%'))
			and `+searchProjectAccess("p", "$1")+scope+`
			order by a.created_at desc limit 100`, args...)
		for _, row := range rows {
			typ := "activity"
			if str(row, "type") == "comment" {
				typ = "comment"
			}
			content := str(row, "content")
			if content == "" {
				content = activitySearchSummary(str(row, "type"), row["eventData"])
			}
			score := 1
			if strings.Contains(strings.ToLower(content), strings.ToLower(q)) {
				score = 2
			}
			title := str(row, "type") + " on " + str(row, "taskTitle")
			if typ == "comment" {
				title = "Comment on " + str(row, "taskTitle")
			}
			results = append(results, result{
				id: str(row, "id"), kind: typ, title: title, content: content,
				projectID: str(row, "projectId"), project: str(row, "projectName"), slug: str(row, "projectSlug"),
				wsID: str(row, "workspaceId"), wsName: str(row, "workspaceName"), userID: str(row, "userId"),
				userName: str(row, "userName"), createdAt: row["createdAt"], score: score, number: row["taskNumber"],
			})
		}
	}

	// Higher relevance first, then newest.
	sortSearchResults(results, func(a, b result) bool {
		if a.score != b.score {
			return a.score > b.score
		}
		return timeAfter(b.createdAt, a.createdAt)
	})
	total := len(results)
	if total > limit {
		results = results[:limit]
	}
	out := make([]map[string]any, 0, len(results))
	for _, r := range results {
		item := map[string]any{
			"id": r.id, "type": r.kind, "title": r.title, "description": r.desc,
			"createdAt": r.createdAt, "relevanceScore": r.score,
		}
		setIfNotEmpty(item, "content", r.content)
		setIfNotEmpty(item, "projectId", r.projectID)
		setIfNotEmpty(item, "projectName", r.project)
		setIfNotEmpty(item, "projectSlug", r.slug)
		setIfNotEmpty(item, "workspaceId", r.wsID)
		setIfNotEmpty(item, "workspaceName", r.wsName)
		setIfNotEmpty(item, "userId", r.userID)
		setIfNotEmpty(item, "userName", r.userName)
		if r.number != nil {
			item["taskNumber"] = r.number
		}
		if r.priority != nil {
			item["priority"] = r.priority
		}
		if r.status != nil {
			item["status"] = r.status
		}
		out = append(out, item)
	}
	httpx.WriteJSON(w, 200, map[string]any{"results": out, "totalCount": total, "searchQuery": q})
}

// sortSearchResults is a tiny insertion sort to keep the generic result local.
func sortSearchResults[T any](items []T, less func(a, b T) bool) {
	for i := 1; i < len(items); i++ {
		for j := i; j > 0 && less(items[j], items[j-1]); j-- {
			items[j], items[j-1] = items[j-1], items[j]
		}
	}
}

func timeAfter(a, b any) bool {
	at, ok1 := a.(time.Time)
	bt, ok2 := b.(time.Time)
	if !ok1 || !ok2 {
		return false
	}
	return at.After(bt)
}

func activitySearchSummary(typ string, eventData any) string {
	var data map[string]any
	switch v := eventData.(type) {
	case json.RawMessage:
		_ = json.Unmarshal(v, &data)
	case string:
		_ = json.Unmarshal([]byte(v), &data)
	case map[string]any:
		data = v
	}
	get := func(key string) string {
		if data == nil || data[key] == nil {
			return ""
		}
		return strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(toDisplayCase(strAny(data[key])), "-", " "), "_", " "))
	}
	switch typ {
	case "status_changed":
		return "changed status from " + get("oldStatus") + " to " + get("newStatus")
	case "priority_changed":
		return "changed priority from " + get("oldPriority") + " to " + get("newPriority")
	case "unassigned":
		return "unassigned the task"
	case "assignee_changed":
		if b, _ := data["isSelfAssigned"].(bool); b {
			return "assigned the task to themselves"
		}
		return "assigned the task to " + get("newAssignee")
	case "due_date_changed":
		if get("newDueDate") == "" {
			return "cleared the due date"
		}
		if get("oldDueDate") == "" {
			return "set due date to " + get("newDueDate")
		}
		return "changed due date from " + get("oldDueDate") + " to " + get("newDueDate")
	case "title_changed":
		return "changed title from \"" + get("oldTitle") + "\" to \"" + get("newTitle") + "\""
	case "task":
		return "created the task"
	}
	return ""
}

func strAny(v any) string {
	if v == nil {
		return ""
	}
	if sv, ok := v.(string); ok {
		return sv
	}
	return ""
}

func toDisplayCase(value string) string {
	parts := strings.FieldsFunc(value, func(r rune) bool { return r == '-' || r == '_' || r == ' ' })
	for i, part := range parts {
		if part == "" {
			continue
		}
		parts[i] = strings.ToUpper(part[:1]) + strings.ToLower(part[1:])
	}
	return strings.Join(parts, " ")
}

func setIfNotEmpty(m map[string]any, key, value string) {
	if value != "" {
		m[key] = value
	}
}

// ticketQuery parses a short ticket id such as WEB-123.
func ticketQuery(q string) (string, int, bool) {
	q = strings.TrimSpace(strings.TrimPrefix(q, "#"))
	idx := strings.LastIndex(q, "-")
	if idx <= 0 || idx == len(q)-1 {
		return "", 0, false
	}
	number := 0
	for _, r := range q[idx+1:] {
		if r < '0' || r > '9' {
			return "", 0, false
		}
		number = number*10 + int(r-'0')
	}
	if number <= 0 {
		return "", 0, false
	}
	return q[:idx], number, true
}
