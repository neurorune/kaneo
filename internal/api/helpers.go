package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"

	"github.com/neurorune/kaneo/internal/dbx"
	"github.com/neurorune/kaneo/internal/httpx"
)

// ---- SQL helpers -----------------------------------------------------------

func (s *Server) query(ctx context.Context, sql string, args ...any) ([]map[string]any, error) {
	rows, err := s.Pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return rowsToMaps(rows)
}

func (s *Server) queryOne(ctx context.Context, sql string, args ...any) (map[string]any, error) {
	rows, err := s.query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, dbx.ErrNoRows
	}
	return rows[0], nil
}

func rowsToMaps(rows *dbx.Rows) ([]map[string]any, error) {
	fields := rows.FieldDescriptions()
	out := []map[string]any{}
	for rows.Next() {
		values, err := rows.Values()
		if err != nil {
			return nil, err
		}
		m := make(map[string]any, len(fields))
		for i, f := range fields {
			m[camel(string(f.Name))] = normalizeValue(values[i])
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func normalizeValue(v any) any {
	switch x := v.(type) {
	case time.Time:
		return x.UTC()
	case []byte:
		if json.Valid(x) && len(x) > 0 && (x[0] == '{' || x[0] == '[' || x[0] == '"') {
			return json.RawMessage(x)
		}
		return string(x)
	case pgtypeNumeric:
		return x
	default:
		return v
	}
}

type pgtypeNumeric interface{}

// camel converts snake_case identifiers to camelCase.
func camel(s string) string {
	if !strings.ContainsRune(s, '_') {
		return s
	}
	var b strings.Builder
	upper := false
	for _, r := range s {
		if r == '_' {
			upper = true
			continue
		}
		if upper {
			b.WriteRune(unicode.ToUpper(r))
			upper = false
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func obj(rows []map[string]any) []map[string]any {
	if rows == nil {
		return []map[string]any{}
	}
	return rows
}

func firstOrNil(rows []map[string]any) map[string]any {
	if len(rows) == 0 {
		return nil
	}
	return rows[0]
}

func str(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key]; ok && v != nil {
		switch x := v.(type) {
		case string:
			return x
		case json.RawMessage:
			// JSON columns come back from dbx as RawMessage; callers using
			// str() expect the JSON text (e.g. to re-parse or write it back).
			return string(x)
		default:
			return fmt.Sprint(x)
		}
	}
	return ""
}

func num(m map[string]any, key string) int {
	if m == nil {
		return 0
	}
	if v, ok := m[key]; ok && v != nil {
		switch x := v.(type) {
		case int32:
			return int(x)
		case int64:
			return int(x)
		case int:
			return x
		case float64:
			return int(x)
		case string:
			n, _ := strconv.Atoi(x)
			return n
		}
	}
	return 0
}

func boolean(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	if v, ok := m[key].(bool); ok {
		return v
	}
	return false
}

func timeValue(m map[string]any, key string) *time.Time {
	if m == nil {
		return nil
	}
	if v, ok := m[key].(time.Time); ok {
		t := v
		return &t
	}
	return nil
}

func strPtr(m map[string]any, key string) *string {
	if m == nil || m[key] == nil {
		return nil
	}
	v := str(m, key)
	return &v
}

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

// isUniqueViolation reports whether err is a SQLite unique constraint error.
func isUniqueViolation(err error) bool {
	return dbx.IsUniqueViolation(err)
}

func notFound(msg string) error { return httpx.NotFound(msg) }

func (s *Server) body(r *http.Request, v any) error {
	return httpx.ReadJSON(r, v)
}

func param(r *http.Request, key string) string { return chi.URLParam(r, key) }

// requireWorkspaceMembership returns the caller's role and the workspace row.
func (s *Server) requireWorkspaceMembership(ctx context.Context, workspaceID string, userID string) (string, map[string]any, error) {
	if workspaceID == "" {
		return "", nil, httpx.BadRequest("Workspace ID is required")
	}
	ws, err := s.queryOne(ctx, `select * from workspace where id=$1`, workspaceID)
	if errors.Is(err, dbx.ErrNoRows) {
		return "", nil, httpx.NotFound("Workspace not found")
	}
	if err != nil {
		return "", nil, err
	}
	row, err := s.queryOne(ctx, `select role from workspace_member where workspace_id=$1 and user_id=$2 limit 1`, workspaceID, userID)
	if errors.Is(err, dbx.ErrNoRows) {
		var admin bool
		_ = s.Pool.QueryRow(ctx, `select (','||coalesce(role,'')||',') like '%,admin,%' from "user" where id=$1`, userID).Scan(&admin)
		if admin {
			return "admin", ws, nil
		}
		return "", nil, httpx.NotFound("Workspace not found")
	}
	if err != nil {
		return "", nil, err
	}
	return str(row, "role"), ws, nil
}

// projectAccessAllowed checks workspace membership and per-project restrictions.
func (s *Server) projectAccessAllowed(ctx context.Context, projectID, userID string) error {
	row, err := s.queryOne(ctx, `select workspace_id, is_public, archived_at from project where id=$1`, projectID)
	if err != nil {
		return httpx.NotFound("Project not found")
	}
	role, ws, err := s.requireWorkspaceMembership(ctx, str(row, "workspaceId"), userID)
	if err != nil {
		return err
	}
	if ws["archivedAt"] != nil && role != "owner" && role != "admin" {
		return httpx.NewError(403, "Workspace is archived").WithCode("WORKSPACE_ARCHIVED")
	}
	access, err := s.queryOne(ctx, `select project_access from workspace_member_access where workspace_id=$1 and user_id=$2`, str(row, "workspaceId"), userID)
	if err == nil && str(access, "projectAccess") == "selected" {
		var n int
		_ = s.Pool.QueryRow(ctx, `select count(*) from workspace_member_project where workspace_id=$1 and user_id=$2 and project_id=$3`, str(row, "workspaceId"), userID, projectID).Scan(&n)
		if n == 0 {
			return httpx.Forbidden("You do not have access to this project")
		}
	}
	return nil
}

// workspaceOfProject returns the workspace id for a project (404 if missing).
func (s *Server) workspaceOfProject(ctx context.Context, projectID string) (string, error) {
	var ws string
	err := s.Pool.QueryRow(ctx, `select workspace_id from project where id=$1`, projectID).Scan(&ws)
	if errors.Is(err, dbx.ErrNoRows) {
		return "", httpx.NotFound("Project not found")
	}
	return ws, err
}

// taskWorkspace resolves the workspace a task belongs to.
func (s *Server) workspaceOfTask(ctx context.Context, taskID string) (string, error) {
	var ws string
	err := s.Pool.QueryRow(ctx, `select p.workspace_id from task t join project p on p.id=t.project_id where t.id=$1`, taskID).Scan(&ws)
	if errors.Is(err, dbx.ErrNoRows) {
		return "", httpx.NotFound("Task not found")
	}
	return ws, err
}

func (s *Server) projectOfTask(ctx context.Context, taskID string) (string, error) {
	var pid string
	err := s.Pool.QueryRow(ctx, `select project_id from task where id=$1`, taskID).Scan(&pid)
	if errors.Is(err, dbx.ErrNoRows) {
		return "", httpx.NotFound("Task not found")
	}
	return pid, err
}

// canWorkspace checks whether the caller's role grants one of the permissions.
// Reads the editable workspace_role rows, falling back to built-in role names.
func (s *Server) hasPermission(ctx context.Context, workspaceID, userID, resource, action string) bool {
	row, err := s.queryOne(ctx, `select role from workspace_member where workspace_id=$1 and user_id=$2`, workspaceID, userID)
	if err != nil {
		var admin bool
		_ = s.Pool.QueryRow(ctx, `select (','||coalesce(role,'')||',') like '%,admin,%' from "user" where id=$1`, userID).Scan(&admin)
		if admin {
			return true
		}
		return false
	}
	roles := strings.Split(str(row, "role"), ",")
	for _, name := range roles {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		var perm string
		err := s.Pool.QueryRow(ctx, `select permission from workspace_role where workspace_id=$1 and role=$2 limit 1`, workspaceID, name).Scan(&perm)
		if err == nil {
			var parsed map[string][]string
			if json.Unmarshal([]byte(perm), &parsed) == nil {
				for _, a := range parsed[resource] {
					if a == action {
						return true
					}
				}
			}
			continue
		}
		if builtinAllows(name, resource, action) {
			return true
		}
	}
	// Instance administrators can do everything even in a workspace where
	// their explicit workspace role is narrower.
	return s.isInstanceAdmin(ctx, userID)
}

func builtinAllows(role, resource, action string) bool {
	switch role {
	case "owner":
		return true
	case "admin":
		return !(resource == "workspace" && action == "delete")
	case "member":
		switch resource {
		case "project":
			return action == "create" || action == "read"
		case "task":
			return action == "create" || action == "read" || action == "update"
		case "label":
			return true
		case "workspace":
			return action == "read"
		case "member":
			return false
		}
	case "viewer":
		switch resource {
		case "project", "task", "label", "workspace":
			return action == "read"
		}
	}
	return false
}

func capabilitiesFor(perms map[string]map[string]bool) map[string]bool {
	return map[string]bool{
		"manageProjects":  perms["project"]["update"],
		"createProjects":  perms["project"]["create"],
		"updateProjects":  perms["project"]["update"],
		"shareProjects":   perms["project"]["share"],
		"deleteProjects":  perms["project"]["delete"],
		"updateTasks":     perms["task"]["update"],
		"createTasks":     perms["task"]["create"],
		"deleteTasks":     perms["task"]["delete"],
		"assignTasks":     perms["task"]["assign"],
		"createLabels":    perms["label"]["create"],
		"updateLabels":    perms["label"]["update"],
		"deleteLabels":    perms["label"]["delete"],
		"manageWorkspace": perms["workspace"]["update"],
		"manageSettings":  perms["workspace"]["manage_settings"],
		"deleteWorkspace": perms["workspace"]["delete"],
		"inviteUsers":     perms["member"]["create"] || perms["invitation"]["create"],
		"manageTeam":      perms["member"]["update"],
		"updateMembers":   perms["member"]["update"],
		"removeMembers":   perms["member"]["delete"],
	}
}

// ---- misc shared helpers ----------------------------------------------------

type jsonRaw = json.RawMessage

func newID() string { return httpx.NewID() }

func itoa(i int) string { return strconv.Itoa(i) }

func jsonBytes(v any) ([]byte, error) { return json.Marshal(v) }

func jsonUnmarshal(data []byte, v any) error { return json.Unmarshal(data, v) }

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastDash := false
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			lastDash = false
		case r == ' ' || r == '-' || r == '_' || r == '.':
			if !lastDash && b.Len() > 0 {
				b.WriteByte('-')
				lastDash = true
			}
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		out = httpx.NewID()[:8]
	}
	return out
}

// splitRoles splits a stored comma separated instance/workspace role list.
func splitRoles(role string) []string {
	out := []string{}
	for _, name := range strings.Split(role, ",") {
		if name = strings.TrimSpace(name); name != "" {
			out = append(out, name)
		}
	}
	return out
}

// instanceAdminRole reports whether a role list contains the built-in admin
// role. Matching the exact list entry avoids treating "superadmin" as admin.
func instanceAdminRole(role string) bool {
	for _, name := range splitRoles(role) {
		if name == "admin" {
			return true
		}
	}
	return false
}

// roleListContains reports whether a comma separated role list has name.
func roleListContains(role, name string) bool {
	for _, candidate := range splitRoles(role) {
		if candidate == name {
			return true
		}
	}
	return false
}

// isInstanceAdmin reads the caller's instance role fresh from the database.
func (s *Server) isInstanceAdmin(ctx context.Context, userID string) bool {
	var role *string
	if err := s.Pool.QueryRow(ctx, `select role from "user" where id=$1`, userID).Scan(&role); err != nil {
		return false
	}
	return role != nil && instanceAdminRole(*role)
}

// hasPendingInvitation reports whether invitationID is a usable invitation:
// pending, unexpired and for a workspace that is not archived.
func (s *Server) hasPendingInvitation(ctx context.Context, invitationID string) bool {
	if strings.TrimSpace(invitationID) == "" {
		return false
	}
	row, err := s.queryOne(ctx, `select i.id from invitation i join workspace w on w.id=i.workspace_id
		where i.id=$1 and i.status='pending' and i.expires_at > now() and w.archived_at is null`, invitationID)
	return err == nil && row != nil
}

// registrationEnabled mirrors the upstream registration policy: the first
// real account always bootstraps the instance, a valid invitation bypasses a
// closed registration, and password registration also needs the login form.
func (s *Server) registrationEnabled(r *http.Request) bool {
	ctx := r.Context()
	var realUsers int
	if err := s.Pool.QueryRow(ctx, `select count(*) from "user" where coalesce(is_anonymous,0)=0`).Scan(&realUsers); err == nil && realUsers == 0 {
		return true
	}
	st := s.instanceSettings(ctx)
	if !boolean(st, "registrationEnabled") {
		headerID := r.Header.Get("x-invitation-id")
		return s.hasPendingInvitation(ctx, r.URL.Query().Get("invitationId")) || s.hasPendingInvitation(ctx, headerID)
	}
	if !boolean(st, "passwordRegistrationEnabled") {
		return false
	}
	return !s.Cfg.DisableLoginForm
}

// workspaceCreationAllowed reports whether userID may create a workspace:
// always unless creation is restricted, in which case only instance admins.
func (s *Server) workspaceCreationAllowed(ctx context.Context, userID string) bool {
	if !boolean(s.instanceSettings(ctx), "workspaceCreationRestricted") {
		return true
	}
	return s.isInstanceAdmin(ctx, userID)
}

// escapeLike escapes LIKE wildcards so user search text is matched literally.
func escapeLike(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	return strings.ReplaceAll(s, `_`, `\_`)
}

func (s *Server) handleGithubAppInfo(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, 200, map[string]any{
		"accountConnected":        false,
		"accountLinkingAvailable": false,
		"appName":                 nil,
	})
}

func (s *Server) handleEmptyIntegration(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, 200, nil)
}

// handleGithubRepositories answers with an empty repository page because this
// build runs without a GitHub App installation.
func (s *Server) handleGithubRepositories(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, 200, map[string]any{
		"repositories":  []any{},
		"nextPage":      nil,
		"installations": []any{},
	})
}

// stringSlice normalizes a text[] column or JSON array value.
func stringSlice(m map[string]any, key string) []string {
	out := []string{}
	if m == nil {
		return out
	}
	switch v := m[key].(type) {
	case []string:
		return append(out, v...)
	case []any:
		for _, item := range v {
			out = append(out, fmt.Sprint(item))
		}
	case json.RawMessage:
		_ = json.Unmarshal(v, &out)
	case string:
		if strings.HasPrefix(strings.TrimSpace(v), "[") {
			_ = json.Unmarshal([]byte(v), &out)
		} else if v != "" {
			out = append(out, v)
		}
	}
	return out
}

// taskSubtaskMeta reports whether a task is a subtask of another task and its
// own completed/total subtask counts.
func (s *Server) taskSubtaskMeta(ctx context.Context, taskID string) (bool, int, int) {
	var isSub bool
	_ = s.Pool.QueryRow(ctx, `select exists(select 1 from task_relation where target_task_id=$1 and relation_type='subtask')`, taskID).Scan(&isSub)
	var total, completed int
	_ = s.Pool.QueryRow(ctx, `select count(*), coalesce(sum(case when exists (
			select 1 from "column" c where c.id=tt.column_id and c.is_final) then 1 else 0 end), 0)
		from task_relation r join task tt on tt.id=r.target_task_id
		where r.source_task_id=$1 and r.relation_type='subtask'`, taskID).Scan(&total, &completed)
	return isSub, completed, total
}
