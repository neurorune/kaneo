package api

import (
	"context"
	"encoding/json"
	"hash/fnv"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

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

// missingWorkspacePermission mirrors upstream's 403 MISSING_PERMISSION envelope.
func missingWorkspacePermission(resource, action string) error {
	return httpx.Forbidden("Missing permission").WithMissing(resource + ":" + action)
}

// checkWorkspacePermission verifies one workspace permission without
// re-resolving membership; callers must already have checked access.
func (s *Server) checkWorkspacePermission(ctx context.Context, workspaceID, userID, resource, action string) error {
	if s.hasPermission(ctx, workspaceID, userID, resource, action) {
		return nil
	}
	return missingWorkspacePermission(resource, action)
}

// checkProjectPermission is checkWorkspacePermission for a project.
func (s *Server) checkProjectPermission(ctx context.Context, projectID, userID, resource, action string) error {
	wsID, err := s.workspaceOfProject(ctx, projectID)
	if err != nil {
		return err
	}
	return s.checkWorkspacePermission(ctx, wsID, userID, resource, action)
}

// requireWorkspacePerm checks workspace membership and one permission.
func (s *Server) requireWorkspacePerm(ctx context.Context, workspaceID, userID, resource, action string) error {
	if _, _, err := s.requireWorkspaceMembership(ctx, workspaceID, userID); err != nil {
		return err
	}
	return s.checkWorkspacePermission(ctx, workspaceID, userID, resource, action)
}

// requireProjectPerm checks project access and one workspace permission.
func (s *Server) requireProjectPerm(ctx context.Context, projectID, userID, resource, action string) error {
	if err := s.projectAccessAllowed(ctx, projectID, userID); err != nil {
		return err
	}
	return s.checkProjectPermission(ctx, projectID, userID, resource, action)
}

func (s *Server) handleListProjects(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	wsID := r.URL.Query().Get("workspaceId")
	includeArchived := r.URL.Query().Get("includeArchived") == "true"
	if wsID == "" {
		httpx.WriteError(w, httpx.BadRequest("workspaceId is required"))
		return
	}
	role, ws, err := s.requireWorkspaceMembership(r.Context(), wsID, u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if ws["archivedAt"] != nil && role != "owner" && role != "admin" {
		httpx.WriteError(w, httpx.NewError(403, "Workspace is archived").WithCode("WORKSPACE_ARCHIVED"))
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
			min(due_date) as due_date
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
	if err := s.requireWorkspacePerm(r.Context(), body.WorkspaceID, u.ID, "project", "create"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	slug := strings.TrimSpace(body.Slug)
	if slug == "" {
		slug = slugify(body.Name)
	}
	// Project keys are ticket-id prefixes, so they must be unique per
	// workspace (compared case-insensitively).
	conflict, _ := s.queryOne(r.Context(), `select name from project where workspace_id=$1 and lower(slug)=lower($2) limit 1`, body.WorkspaceID, slug)
	if conflict != nil {
		httpx.WriteError(w, httpx.NewError(409, `This workspace already has a project using the key "`+slug+`" (`+str(conflict, "name")+`). Choose a different key.`))
		return
	}
	var pos int
	_ = s.Pool.QueryRow(r.Context(), `select coalesce(max(position),-1)+1 from project where workspace_id=$1`, body.WorkspaceID).Scan(&pos)
	icon := body.Icon
	if icon == nil || *icon == "" {
		defaultIcon := "Layout"
		icon = &defaultIcon
	}
	id := newID()
	_, err := s.Pool.Exec(r.Context(), `insert into project (id, workspace_id, slug, icon, name, description, created_at, is_public, position, last_task_number)
		values($1,$2,$3,$4,$5,$6,now(),false,$7,0)`, id, body.WorkspaceID, slug, icon, strings.TrimSpace(body.Name), body.Description, pos)
	if err != nil {
		logErr("create project", err)
		httpx.WriteError(w, httpx.Internal("Could not create project"))
		return
	}
	// A member restricted to selected projects sees this new one.
	var restricted bool
	_ = s.Pool.QueryRow(r.Context(), `select exists(select 1 from workspace_member_access where workspace_id=$1 and user_id=$2 and project_access='selected')`, body.WorkspaceID, u.ID).Scan(&restricted)
	if restricted {
		_, _ = s.Pool.Exec(r.Context(), `insert into workspace_member_project (id, workspace_id, user_id, project_id, created_at) values($1,$2,$3,$4,now()) on conflict do nothing`, newID(), body.WorkspaceID, u.ID, id)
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
	if err := s.requireProjectPerm(r.Context(), id, u.ID, "project", "update"); err != nil {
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
	existing, _ := s.projectRow(r, id)
	// Visibility changes are a sharing action on top of project:update.
	if body.IsPublic != nil && *body.IsPublic != boolean(existing, "isPublic") {
		if err := s.checkProjectPermission(r.Context(), id, u.ID, "project", "share"); err != nil {
			httpx.WriteError(w, err)
			return
		}
	}
	if body.Slug != nil && *body.Slug != "" && !strings.EqualFold(*body.Slug, str(existing, "slug")) {
		conflict, _ := s.queryOne(r.Context(), `select name from project where workspace_id=$1 and lower(slug)=lower($2) and id<>$3 limit 1`, str(existing, "workspaceId"), *body.Slug, id)
		if conflict != nil {
			httpx.WriteError(w, httpx.NewError(409, `This workspace already has a project using the key "`+*body.Slug+`" (`+str(conflict, "name")+`). Choose a different key.`))
			return
		}
	}
	_, err := s.Pool.Exec(r.Context(), `update project set
		name=coalesce($2,name), slug=coalesce($3,slug), icon=coalesce($4,icon),
		description=case when $5 is null then description else $5 end,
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
	if err := s.requireProjectPerm(r.Context(), id, u.ID, "project", "delete"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	ws, _ := s.workspaceOfProject(r.Context(), id)
	row, _ := s.projectRow(r, id)
	_, err := s.Pool.Exec(r.Context(), `delete from project where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not delete project"))
		return
	}
	s.publishProject(ws, id, "PROJECT_DELETED", nil)
	httpx.WriteJSON(w, 200, projectJSON(row))
}

func (s *Server) handleMoveProject(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id := param(r, "projectId")
	// Upstream requires both update and delete in the source workspace.
	if err := s.requireProjectPerm(r.Context(), id, u.ID, "project", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.checkProjectPermission(r.Context(), id, u.ID, "project", "delete"); err != nil {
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
	if err := s.requireWorkspacePerm(r.Context(), body.WorkspaceID, u.ID, "project", "create"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.checkWorkspacePermission(r.Context(), body.WorkspaceID, u.ID, "workspace", "manage_settings"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	sourceWS, err := s.workspaceOfProject(r.Context(), id)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if sourceWS == body.WorkspaceID {
		httpx.WriteError(w, httpx.BadRequest("Project already belongs to this workspace"))
		return
	}
	ctx := r.Context()
	// The project key doubles as the ticket-id prefix and must stay unique in
	// the target workspace.
	proj, _ := s.projectRow(r, id)
	conflict, _ := s.queryOne(ctx, `select name from project where workspace_id=$1 and lower(slug)=lower($2) and id<>$3 limit 1`, body.WorkspaceID, str(proj, "slug"), id)
	if conflict != nil {
		httpx.WriteError(w, httpx.NewError(409, `The target workspace already has a project using the key "`+str(proj, "slug")+`" (`+str(conflict, "name")+`). Change this project's key before moving it.`))
		return
	}
	var pos int
	_ = s.Pool.QueryRow(ctx, `select coalesce(max(position),-1)+1 from project where workspace_id=$1`, body.WorkspaceID).Scan(&pos)
	// Composite rows and per-member project grants point at the old workspace.
	// They must go before the project's workspace_id changes, or the foreign
	// keys cascade into an inconsistent pair.
	_, _ = s.Pool.Exec(ctx, `delete from user_notification_workspace_project where project_id=$1 and workspace_id=$2`, id, sourceWS)
	_, _ = s.Pool.Exec(ctx, `delete from workspace_member_project where project_id=$1`, id)
	if _, err := s.Pool.Exec(ctx, `update project set workspace_id=$2, position=$3 where id=$1`, id, body.WorkspaceID, pos); err != nil {
		httpx.WriteError(w, httpx.Internal("Could not move project"))
		return
	}
	// Task label copies and assets denormalize the project's workspace.
	_, _ = s.Pool.Exec(ctx, `update label set workspace_id=$2, workspace_label_id=null
		where task_id in (select id from task where project_id=$1)`, id, body.WorkspaceID)
	_, _ = s.Pool.Exec(ctx, `update asset set workspace_id=$2 where project_id=$1`, id, body.WorkspaceID)

	// Assignees who are not members of the target workspace (or who cannot
	// see the project there) lose the assignment.
	assignees, _ := s.query(ctx, `select distinct assignee_id from task where project_id=$1 and assignee_id is not null`, id)
	unassigned := 0
	for _, a := range assignees {
		uid := str(a, "assigneeId")
		if _, _, err := s.requireWorkspaceMembership(ctx, body.WorkspaceID, uid); err != nil ||
			s.projectAccessAllowed(ctx, id, uid) != nil {
			res, _ := s.Pool.Exec(ctx, `update task set assignee_id=null where project_id=$1 and assignee_id=$2`, id, uid)
			unassigned += int(res.RowsAffected())
		}
	}
	// Give the mover access when their membership is restricted.
	var restricted bool
	_ = s.Pool.QueryRow(ctx, `select exists(select 1 from workspace_member_access where workspace_id=$1 and user_id=$2 and project_access='selected')`, body.WorkspaceID, u.ID).Scan(&restricted)
	if restricted {
		_, _ = s.Pool.Exec(ctx, `insert into workspace_member_project (id, workspace_id, user_id, project_id, created_at) values($1,$2,$3,$4,now()) on conflict do nothing`, newID(), body.WorkspaceID, u.ID, id)
	}
	row, _ := s.projectRow(r, id)
	out := projectJSON(row)
	out["unassignedTaskCount"] = unassigned
	s.publishProject(sourceWS, id, "PROJECT_MOVED", map[string]any{"fromWorkspaceId": sourceWS, "toWorkspaceId": body.WorkspaceID})
	httpx.WriteJSON(w, 200, out)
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
	// The web client sends workspaceId as a query parameter and { projects } as
	// the JSON body; older clients included it in the body. Accept both.
	workspaceID := strings.TrimSpace(r.URL.Query().Get("workspaceId"))
	if workspaceID == "" {
		workspaceID = strings.TrimSpace(body.WorkspaceID)
	}
	if workspaceID == "" {
		httpx.WriteError(w, httpx.BadRequest("Workspace ID is required"))
		return
	}
	body.WorkspaceID = workspaceID
	if err := s.requireWorkspacePerm(r.Context(), body.WorkspaceID, u.ID, "project", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	ctx := r.Context()
	existing, _ := s.query(ctx, `select id, position from project where workspace_id=$1 order by position, created_at, id`, body.WorkspaceID)
	owned := map[string]bool{}
	for _, p := range existing {
		owned[str(p, "id")] = true
	}
	seen := map[string]bool{}
	requested := make([]string, 0, len(body.Projects))
	sorted := append([]struct {
		ID       string `json:"id"`
		Position int    `json:"position"`
	}{}, body.Projects...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Position < sorted[j].Position })
	for _, p := range sorted {
		if seen[p.ID] {
			httpx.WriteError(w, httpx.BadRequest("Duplicate project ids in reorder payload"))
			return
		}
		seen[p.ID] = true
		if !owned[p.ID] {
			httpx.WriteError(w, httpx.BadRequest("Project "+p.ID+" does not belong to this workspace"))
			return
		}
		requested = append(requested, p.ID)
	}
	// The payload only expresses relative order; renumber the whole workspace
	// to 0..n-1 so archived projects keep their slot.
	iter := 0
	requestedSet := map[string]bool{}
	for _, id := range requested {
		requestedSet[id] = true
	}
	for position, p := range existing {
		pid := str(p, "id")
		if requestedSet[pid] && iter < len(requested) {
			pid = requested[iter]
			iter++
		}
		if num(p, "position") != position || pid != str(p, "id") {
			_, _ = s.Pool.Exec(ctx, `update project set position=$2 where id=$1`, pid, position)
		}
	}
	rows, _ := s.query(ctx, `select `+projectColumns+` from project where workspace_id=$1 order by position, created_at, id`, body.WorkspaceID)
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, projectJSON(row))
	}
	httpx.WriteJSON(w, 200, out)
}

// workspaceActive reports whether a workspace is not archived. Public links
// pause while the workspace is archived.
func (s *Server) workspaceActive(ctx context.Context, workspaceID string) bool {
	var archived any
	_ = s.Pool.QueryRow(ctx, `select archived_at from workspace where id=$1`, workspaceID).Scan(&archived)
	return archived == nil
}

// ---- public project --------------------------------------------------------

func (s *Server) handlePublicProject(w http.ResponseWriter, r *http.Request) {
	id := param(r, "id")
	row, err := s.projectRow(r, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Project not found"))
		return
	}
	if !boolean(row, "isPublic") || !s.workspaceActive(r.Context(), str(row, "workspaceId")) {
		httpx.WriteError(w, httpx.NotFound("Project not found"))
		return
	}
	ctx := r.Context()
	page := httpx.QueryInt(r, "page", 1, 1, 1_000_000)
	limit := httpx.QueryInt(r, "limit", 50, 1, 100)
	offset := (page - 1) * limit
	var total int
	_ = s.Pool.QueryRow(ctx, `select count(*) from task where project_id=$1`, id).Scan(&total)
	rows, err := s.query(ctx, `select `+taskSelect+`, u.name as assignee_name, u.image as assignee_image
		from task t left join "user" u on u.id=t.assignee_id
		where t.project_id=$1 order by t.position, t.id limit `+strconv.Itoa(limit)+` offset `+strconv.Itoa(offset), id)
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
		links, _ := s.taskExternalLinks(r, str(t, "id"))
		publicLinks := make([]map[string]any, 0, len(links))
		for _, link := range links {
			publicLinks = append(publicLinks, publicExternalLink(link))
		}
		taskDesc, taskDeferred := deferDescription(t["description"])
		bt := map[string]any{
			"id":                  t["id"],
			"title":               t["title"],
			"number":              t["number"],
			"description":         taskDesc,
			"descriptionDeferred": taskDeferred,
			"status":              t["status"],
			"priority":            t["priority"],
			"startDate":           t["startDate"],
			"dueDate":             t["dueDate"],
			"recurrence":          t["recurrence"],
			"position":            t["position"],
			"createdAt":           t["createdAt"],
			"userId":              t["userId"],
			"assigneeName":        t["assigneeName"],
			"assigneeId":          t["userId"],
			"assigneeImage":       t["assigneeImage"],
			"projectId":           t["projectId"],
			"isSubtask":           false,
			"subtaskCounts":       map[string]any{"completed": 0, "total": 0},
			"labels":              obj(labels),
			"externalLinks":       publicLinks,
		}
		subDone, subTotal := s.publicSubtaskCounts(r.Context(), str(t, "id"))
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
	data["description"], data["descriptionDeferred"] = deferDescription(row["description"])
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
	if err != nil || !boolean(row, "isPublic") || !s.workspaceActive(r.Context(), str(row, "workspaceId")) {
		httpx.WriteError(w, httpx.NotFound("Project not found"))
		return
	}
	desc := str(row, "description")
	version := descriptionHash(desc)
	if v := r.URL.Query().Get("version"); v != "" && v != version {
		httpx.WriteError(w, httpx.NewError(409, "Description changed or is unavailable; refresh before loading it again"))
		return
	}
	chars := []rune(desc)
	offset := httpx.QueryInt(r, "offset", 0, 0, 2_000_000_000)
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
	httpx.WriteJSON(w, 200, map[string]any{"content": string(chars[offset:end]), "version": version, "nextOffset": next})
}

func descriptionHash(s string) string {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return strconv.FormatUint(h.Sum64(), 10)
}

func (s *Server) handlePublicTask(w http.ResponseWriter, r *http.Request) {
	taskID := param(r, "taskId")
	row, err := s.queryOne(r.Context(), `select t.*, p.is_public, p.workspace_id from task t join project p on p.id=t.project_id where t.id=$1`, taskID)
	if err != nil || !boolean(row, "isPublic") || !s.workspaceActive(r.Context(), str(row, "workspaceId")) {
		httpx.WriteError(w, httpx.NotFound("Task not found"))
		return
	}
	out := taskJSON(row)
	out["labels"], _ = s.taskLabels(r, taskID)
	out["comments"], _ = s.taskComments(r, taskID)
	httpx.WriteJSON(w, 200, out)
}

// publicExternalLink strips sync metadata from a link shown on a public
// board, keeping only display fields and state flags.
func publicExternalLink(link map[string]any) map[string]any {
	var metadata map[string]any
	if m, ok := link["metadata"].(map[string]any); ok {
		metadata = m
	}
	kept := map[string]any{}
	if state, ok := metadata["state"].(string); ok && (state == "open" || state == "opened" || state == "closed") {
		kept["state"] = state
	}
	for _, flag := range []string{"merged", "draft"} {
		if v, ok := metadata[flag].(bool); ok {
			kept[flag] = v
		}
	}
	var outMeta any
	if len(kept) > 0 {
		outMeta = kept
	}
	return map[string]any{
		"id": link["id"], "taskId": link["taskId"], "integrationId": nil,
		"resourceType": link["resourceType"], "externalId": link["externalId"],
		"url": link["url"], "title": link["title"], "metadata": outMeta,
		"createdAt": link["createdAt"], "updatedAt": link["updatedAt"],
	}
}

// publicSubtaskCounts counts only children that live in public projects.
func (s *Server) publicSubtaskCounts(ctx context.Context, taskID string) (int, int) {
	var total, completed int
	_ = s.Pool.QueryRow(ctx, `select count(*), coalesce(sum(case when exists (
			select 1 from "column" c where c.id=tt.column_id and c.is_final) then 1 else 0 end), 0)
		from task_relation r join task tt on tt.id=r.target_task_id join project tp on tp.id=tt.project_id
		where r.source_task_id=$1 and r.relation_type='subtask' and tp.is_public=true`, taskID).Scan(&total, &completed)
	return completed, total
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
	project, _ := s.queryOne(r.Context(), `select name, workspace_id from project where id=$1`, projectID)
	if project == nil || !s.workspaceActive(r.Context(), str(project, "workspaceId")) {
		httpx.WriteError(w, httpx.NotFound("Calendar feed not found"))
		return
	}
	loc := time.UTC
	if tz := str(feed, "timeZone"); tz != "" {
		if l, err := time.LoadLocation(tz); err == nil {
			loc = l
		}
	}
	labelIDs := jsonStringList(feed["labelIds"])
	tasks, _ := s.query(r.Context(), `select id, title, description, due_date, start_date, status, created_at, updated_at
		from task where project_id=$1 and (due_date is not null or start_date is not null) order by due_date, id`, projectID)
	// Label filters match any selected label.
	labelByTask := map[string][]map[string]any{}
	if len(labelIDs) > 0 {
		labels, _ := s.query(r.Context(), `select l.task_id, l.id, l.name, l.workspace_label_id from label l join task t on t.id=l.task_id where t.project_id=$1`, projectID)
		for _, l := range labels {
			labelByTask[str(l, "taskId")] = append(labelByTask[str(l, "taskId")], l)
		}
	}
	matches := func(taskID string) bool {
		if len(labelIDs) == 0 {
			return true
		}
		for _, l := range labelByTask[taskID] {
			for _, sel := range labelIDs {
				if strings.HasPrefix(sel, "project:") {
					if str(l, "workspaceLabelId") == "" && str(l, "name") == strings.TrimPrefix(sel, "project:") {
						return true
					}
				} else if str(l, "workspaceLabelId") == sel || str(l, "id") == sel {
					return true
				}
			}
		}
		return false
	}
	var lines []string
	lines = append(lines, "BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Kaneo//Calendar Feed//EN", "CALSCALE:GREGORIAN", "X-WR-CALNAME:"+escapeICS(str(project, "name")))
	for _, t := range tasks {
		if !matches(str(t, "id")) {
			continue
		}
		start := timeValue(t, "startDate")
		due := timeValue(t, "dueDate")
		scheduled := start
		if scheduled == nil {
			scheduled = due
		}
		if scheduled == nil {
			continue
		}
		startDate := scheduled.In(loc).Format("20060102")
		endBase := due
		if endBase == nil {
			endBase = scheduled
		}
		endDate := endBase.In(loc).Format("20060102")
		if endDate < startDate {
			endDate = startDate
		}
		stamp := scheduled.UTC().Format("20060102T150405Z")
		if updated := timeValue(t, "updatedAt"); updated != nil {
			stamp = updated.UTC().Format("20060102T150405Z")
		}
		lines = append(lines, "BEGIN:VEVENT", "UID:"+str(t, "id")+"@kaneo", "DTSTAMP:"+stamp)
		if created := timeValue(t, "createdAt"); created != nil {
			lines = append(lines, "CREATED:"+created.UTC().Format("20060102T150405Z"))
		}
		lines = append(lines, "DTSTART;VALUE=DATE:"+startDate, "DTEND;VALUE=DATE:"+nextCalendarDay(endDate), "SUMMARY:"+escapeICS(str(t, "title")))
		if d := str(t, "description"); d != "" {
			lines = append(lines, "DESCRIPTION:"+escapeICS(truncateRunes(d, 4096)))
		}
		lines = append(lines, "TRANSP:TRANSPARENT", "END:VEVENT")
	}
	lines = append(lines, "END:VCALENDAR")
	var b strings.Builder
	for _, line := range lines {
		b.WriteString(foldICSLine(line))
		b.WriteString("\r\n")
	}
	w.Header().Set("Content-Type", "text/calendar; charset=utf-8")
	w.Header().Set("Content-Disposition", `inline; filename="kaneo.ics"`)
	w.Header().Set("Cache-Control", "private, no-store")
	_, _ = w.Write([]byte(b.String()))
}

func nextCalendarDay(date string) string {
	d, err := time.Parse("20060102", date)
	if err != nil {
		return date
	}
	return d.AddDate(0, 0, 1).Format("20060102")
}

// foldICSLine keeps physical lines within RFC 5545's 75-octet limit.
func foldICSLine(line string) string {
	if len(line) <= 75 {
		return line
	}
	var b strings.Builder
	bytes := 0
	first := true
	for _, r := range line {
		size := len(string(r))
		limit := 75
		if !first {
			limit = 74
		}
		if bytes+size > limit {
			b.WriteString("\r\n ")
			bytes = 0
			first = false
		}
		b.WriteRune(r)
		bytes += size
	}
	return b.String()
}

func truncateRunes(s string, n int) string {
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n]) + "…"
}

func escapeICS(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.ReplaceAll(s, "\n", "\\n")
	s = strings.ReplaceAll(s, ";", "\\;")
	s = strings.ReplaceAll(s, ",", "\\,")
	return s
}

func (s *Server) calendarFeedJSON(row map[string]any) map[string]any {
	ids := jsonStringList(row["labelIds"])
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
	if err := s.requireProjectPerm(r.Context(), projectID, u.ID, "project", "share"); err != nil {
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
	if err := s.requireProjectPerm(r.Context(), projectID, u.ID, "project", "share"); err != nil {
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
	if body.TimeZone == "" {
		body.TimeZone = "UTC"
	}
	if _, err := time.LoadLocation(body.TimeZone); err != nil {
		httpx.WriteError(w, httpx.BadRequest("Invalid time zone"))
		return
	}
	wsID, _ := s.workspaceOfProject(r.Context(), projectID)
	for _, selector := range body.LabelIDs {
		var ok bool
		if strings.HasPrefix(selector, "project:") {
			name := strings.TrimPrefix(selector, "project:")
			_ = s.Pool.QueryRow(r.Context(), `select exists(select 1 from label l join task t on t.id=l.task_id
				where t.project_id=$1 and l.workspace_id=$2 and l.workspace_label_id is null and l.name=$3)`, projectID, wsID, name).Scan(&ok)
		} else {
			_ = s.Pool.QueryRow(r.Context(), `select exists(select 1 from label where workspace_id=$1 and id=$2 and task_id is null and deletion_started_at is null)`, wsID, selector).Scan(&ok)
		}
		if !ok {
			httpx.WriteError(w, httpx.BadRequest("Select labels available in this project"))
			return
		}
	}
	ids, _ := json.Marshal(body.LabelIDs)
	id := newID()
	token := httpx.NewToken(32)
	_, err := s.Pool.Exec(r.Context(), `insert into calendar_feed (id, project_id, token, label_ids, time_zone, created_at) values($1,$2,$3,$4,$5,now())`,
		id, projectID, token, string(ids), body.TimeZone)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not create calendar feed"))
		return
	}
	row, _ := s.queryOne(r.Context(), `select id, project_id, token, label_ids, time_zone, created_at from calendar_feed where id=$1`, id)
	httpx.WriteJSON(w, 201, s.calendarFeedJSON(row))
}

func (s *Server) handleCalendarFeedLabels(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	wsID, err := s.workspaceOfProject(r.Context(), projectID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.requireProjectPerm(r.Context(), projectID, u.ID, "project", "share"); err != nil {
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
	if err := s.requireProjectPerm(r.Context(), projectID, u.ID, "project", "share"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	res, err := s.Pool.Exec(r.Context(), `delete from calendar_feed where id=$1 and project_id=$2`, param(r, "id"), projectID)
	if err != nil || res.RowsAffected() == 0 {
		httpx.WriteError(w, httpx.NotFound("Calendar feed not found"))
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

var _ = dbx.ErrNoRows
