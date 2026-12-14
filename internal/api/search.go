package api

import (
	"net/http"
	"strings"

	"github.com/neurorune/kaneo/internal/httpx"
)

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" {
		httpx.WriteError(w, httpx.BadRequest("Search query is required"))
		return
	}
	kind := r.URL.Query().Get("type")
	if kind == "" || kind == "all" {
		kind = "all"
	}
	wsID := r.URL.Query().Get("workspaceId")
	projectID := r.URL.Query().Get("projectId")
	limit := httpx.QueryInt(r, "limit", 20, 1, 100)
	like := "%" + q + "%"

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
		match := `(t.title ilike $2 or t.description ilike $2)`
		taskArgs := append([]any{}, args...)
		if slug, number, ok := ticketQuery(q); ok {
			match += ` or (lower(p.slug)=lower($` + itoa(len(taskArgs)+1) + `) and t.number=$` + itoa(len(taskArgs)+2) + `)`
			taskArgs = append(taskArgs, slug, number)
		}
		rows, qerr := s.query(r.Context(), `select t.id, t.title, coalesce(t.description,'') as description, t.project_id,
			p.name as project_name, p.slug as project_slug, p.workspace_id, w.name as workspace_name,
			t.assignee_id, t.created_at, t.number, t.priority, t.status
			from task t join project p on p.id=t.project_id join workspace w on w.id=p.workspace_id
			left join "user" u on u.id=t.assignee_id
			where (`+match+`)
			and (p.workspace_id in (select workspace_id from workspace_member where user_id=$1) or coalesce(u.role,'') like '%admin%')`+scope+`
			order by t.updated_at desc limit 100`, taskArgs...)
		if qerr != nil {
			logErr("search tasks", qerr)
		}
		for _, row := range rows {
			score := 40
			if strings.Contains(strings.ToLower(str(row, "title")), strings.ToLower(q)) {
				score = 80
			}
			results = append(results, result{
				id: str(row, "id"), kind: "task", title: str(row, "title"), desc: str(row, "description"),
				projectID: str(row, "projectId"), project: str(row, "projectName"), slug: str(row, "projectSlug"),
				wsID: str(row, "workspaceId"), wsName: str(row, "workspaceName"), userID: str(row, "userId"),
				createdAt: row["createdAt"], score: score, number: row["number"],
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
			where (p.name ilike $2 or p.description ilike $2)
			and (p.workspace_id in (select workspace_id from workspace_member where user_id=$1))`+pScope+`
			order by p.updated_at desc limit 100`, pArgs...)
		for _, row := range rows {
			results = append(results, result{
				id: str(row, "id"), kind: "project", title: str(row, "name"), desc: str(row, "description"),
				projectID: str(row, "id"), project: str(row, "name"), slug: str(row, "slug"),
				wsID: str(row, "workspaceId"), wsName: str(row, "workspaceName"), createdAt: row["createdAt"], score: 60,
			})
		}
	}

	if kind == "all" || kind == "workspaces" {
		rows, _ := s.query(r.Context(), `select w.id, w.name, coalesce(w.description,'') as description, w.slug, w.created_at
			from workspace w join workspace_member m on m.workspace_id=w.id
			where m.user_id=$1 and (w.name ilike $2 or w.description ilike $2) limit 100`, u.ID, like)
		for _, row := range rows {
			results = append(results, result{
				id: str(row, "id"), kind: "workspace", title: str(row, "name"), desc: str(row, "description"),
				slug: str(row, "slug"), wsID: str(row, "id"), wsName: str(row, "name"), createdAt: row["createdAt"], score: 50,
			})
		}
	}

	if kind == "all" || kind == "comments" || kind == "activities" {
		rows, _ := s.query(r.Context(), `select a.id, a.content, a.type, a.task_id, a.user_id, a.created_at,
			t.title as task_title, t.project_id, p.name as project_name, p.slug as project_slug, p.workspace_id,
			w.name as workspace_name, u.name as user_name
			from activity a join task t on t.id=a.task_id join project p on p.id=t.project_id
			join workspace w on w.id=p.workspace_id left join "user" u on u.id=a.user_id
			where a.content ilike $2
			and (p.workspace_id in (select workspace_id from workspace_member where user_id=$1) or coalesce(u.role,'') like '%admin%')
			order by a.created_at desc limit 100`, u.ID, like)
		for _, row := range rows {
			typ := "activity"
			if str(row, "type") == "comment" {
				typ = "comment"
			}
			if kind != "all" && typeFilterMismatch(kind, typ) {
				continue
			}
			results = append(results, result{
				id: str(row, "id"), kind: typ, title: str(row, "taskTitle"), content: str(row, "content"),
				projectID: str(row, "projectId"), project: str(row, "projectName"), slug: str(row, "projectSlug"),
				wsID: str(row, "workspaceId"), wsName: str(row, "workspaceName"), userID: str(row, "userId"),
				userName: str(row, "userName"), createdAt: row["createdAt"], score: 30,
			})
		}
	}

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

func typeFilterMismatch(filter, actual string) bool {
	if filter == "comments" {
		return actual != "comment"
	}
	if filter == "activities" {
		return actual != "activity"
	}
	if filter == "tasks" || filter == "projects" || filter == "workspaces" {
		return actual != filter
	}
	return false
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
