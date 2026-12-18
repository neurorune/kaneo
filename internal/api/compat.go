package api

import (
	"context"
	"encoding/json"
	"hash/fnv"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/neurorune/kaneo/internal/httpx"
)

// ---- instance status / oauth -------------------------------------------------

func (s *Server) handleInstanceStatus(w http.ResponseWriter, r *http.Request) {
	var users, admins int
	_ = s.Pool.QueryRow(r.Context(), `select count(*) from "user" where coalesce(is_anonymous,0)=0`).Scan(&users)
	_ = s.Pool.QueryRow(r.Context(), `select count(*) from "user" where coalesce(role,'') like '%admin%'`).Scan(&admins)
	httpx.WriteJSON(w, 200, map[string]any{"hasUsers": users > 0, "hasAdmin": admins > 0})
}

func (s *Server) handleOAuthIDToken(w http.ResponseWriter, r *http.Request) {
	if identityFrom(r.Context()).APIKeyID != "" {
		httpx.WriteError(w, httpx.Forbidden("A browser cookie session is required"))
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{"idToken": nil})
}

// ---- project archive ---------------------------------------------------------

func (s *Server) handleArchiveProject(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id := param(r, "projectId")
	if err := s.requireProjectAdmin(r.Context(), id, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, err := s.Pool.Exec(r.Context(), `update project set archived_at=now() where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not archive project"))
		return
	}
	row, _ := s.projectRow(r, id)
	s.publishProject("", id, "PROJECT_UPDATED", nil)
	httpx.WriteJSON(w, 200, projectJSON(row))
}

func (s *Server) handleUnarchiveProject(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id := param(r, "projectId")
	if err := s.requireProjectAdmin(r.Context(), id, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	row, err := s.projectRow(r, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Project not found"))
		return
	}
	var conflictName string
	_ = s.Pool.QueryRow(r.Context(), `select name from project where workspace_id=$1 and lower(slug)=lower($2) and id<>$3 limit 1`,
		str(row, "workspaceId"), str(row, "slug"), id).Scan(&conflictName)
	if conflictName != "" {
		httpx.WriteError(w, httpx.Conflict("This workspace already has a project using the key \""+str(row, "slug")+"\" ("+conflictName+"). Change one of the keys before unarchiving this project."))
		return
	}
	_, err = s.Pool.Exec(r.Context(), `update project set archived_at=null where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not unarchive project"))
		return
	}
	row, _ = s.projectRow(r, id)
	s.publishProject("", id, "PROJECT_UPDATED", nil)
	httpx.WriteJSON(w, 200, projectJSON(row))
}

// ---- task description pages --------------------------------------------------

const descriptionChunkRunes = 32 * 1024

// descriptionVersion is a short decimal fingerprint of the content. The web
// client passes it back when reading the next page, so an edit between pages
// is reported as a conflict instead of returning mismatched text.
func descriptionVersion(content string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(content))
	return strconv.FormatUint(uint64(h.Sum32()), 10)
}

func descriptionPage(content string, offset int, version string) (map[string]any, bool) {
	total := utf8.RuneCountInString(content)
	if offset < 0 {
		offset = 0
	}
	if offset > total {
		offset = total
	}
	current := descriptionVersion(content)
	if version != "" && version != current {
		return nil, false
	}
	end := offset + descriptionChunkRunes
	var next any
	if end < total {
		next = end
	} else {
		end = total
	}
	return map[string]any{
		"content":    content[byteIndexForRune(content, offset):byteIndexForRune(content, end)],
		"version":    current,
		"nextOffset": next,
	}, true
}

// byteIndexForRune returns the byte offset of a rune index without allocating
// a full []rune copy of the content.
func byteIndexForRune(content string, runeIndex int) int {
	if runeIndex <= 0 {
		return 0
	}
	count := 0
	for i := range content {
		if count == runeIndex {
			return i
		}
		count++
	}
	return len(content)
}

func (s *Server) handleTaskDescription(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	taskID := param(r, "id")
	projectID, err := s.projectOfTask(r.Context(), taskID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	row, err := s.queryOne(r.Context(), `select description from task where id=$1`, taskID)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Task not found"))
		return
	}
	page, ok := descriptionPage(str(row, "description"), httpx.QueryInt(r, "offset", 0, 0, 2_000_000_000), r.URL.Query().Get("version"))
	if !ok {
		httpx.WriteError(w, httpx.Conflict("Description changed; reload from offset zero"))
		return
	}
	httpx.WriteJSON(w, 200, page)
}

func (s *Server) handlePublicTaskDescription(w http.ResponseWriter, r *http.Request) {
	row, err := s.queryOne(r.Context(), `select t.description, p.is_public, w.archived_at as workspace_archived_at
		from task t join project p on p.id=t.project_id
		join workspace w on w.id=p.workspace_id where t.id=$1 and t.project_id=$2`, param(r, "taskId"), param(r, "id"))
	if err != nil || !boolean(row, "isPublic") || row["workspaceArchivedAt"] != nil {
		httpx.WriteError(w, httpx.NotFound("Task not found"))
		return
	}
	page, ok := descriptionPage(str(row, "description"), httpx.QueryInt(r, "offset", 0, 0, 2_000_000_000), r.URL.Query().Get("version"))
	if !ok {
		httpx.WriteError(w, httpx.Conflict("Description changed; reload from offset zero"))
		return
	}
	httpx.WriteJSON(w, 200, page)
}

// ---- generic activity --------------------------------------------------------

func (s *Server) handleCreateActivity(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var body struct {
		TaskID    string         `json:"taskId"`
		Message   *string        `json:"message"`
		Type      string         `json:"type"`
		EventData map[string]any `json:"eventData"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if strings.TrimSpace(body.TaskID) == "" {
		httpx.WriteError(w, httpx.BadRequest("taskId is required"))
		return
	}
	if body.Type == "comment" {
		httpx.WriteError(w, httpx.BadRequest("Use the comment endpoint to create comments"))
		return
	}
	projectID, err := s.projectOfTask(r.Context(), body.TaskID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	id := newID()
	// dbx only converts scalars, []string and json.RawMessage: encode the map
	// as JSON text so it is stored exactly as pgx stored it in jsonb.
	eventData, _ := json.Marshal(body.EventData)
	_, err = s.Pool.Exec(r.Context(), `insert into activity (id, task_id, type, created_at, updated_at, content, user_id, event_data)
		values($1,$2,$3,now(),now(),$4,$5,$6)`, id, body.TaskID, body.Type, body.Message, u.ID, json.RawMessage(eventData))
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not record activity"))
		return
	}
	s.publishProjectTask(projectID, body.TaskID, "TASK_UPDATED", "")
	row, _ := s.activityRow(r, id)
	httpx.WriteJSON(w, 200, row)
}

// ---- integrations that are configured out of this build -----------------------

// handleIntegrationGet answers with the same "no integration configured"
// shape as upstream: JSON null for provider settings endpoints, and a 404 for
// the sync-rules endpoint, which has no meaningful empty representation.
func (s *Server) handleIntegrationGet(w http.ResponseWriter, r *http.Request) {
	if projectID := param(r, "projectId"); projectID != "" {
		u := userFrom(r.Context())
		if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
			httpx.WriteError(w, err)
			return
		}
	}
	if strings.Contains(r.URL.Path, "/integration-sync/") {
		httpx.WriteError(w, httpx.NotFound("Integration not found"))
		return
	}
	httpx.WriteJSON(w, 200, json.RawMessage("null"))
}

func (s *Server) handleIntegrationMutation(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/mcp/authorize") {
		httpx.WriteJSON(w, 400, map[string]any{
			"error":             "invalid_request",
			"error_description": "MCP authorization is not enabled on this instance.",
		})
		return
	}
	if projectID := param(r, "projectId"); projectID != "" {
		u := userFrom(r.Context())
		if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
			httpx.WriteError(w, err)
			return
		}
		wsID, err := s.workspaceOfProject(r.Context(), projectID)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		if !s.hasPermission(r.Context(), wsID, u.ID, "workspace", "manage_settings") {
			httpx.WriteError(w, httpx.Forbidden("Missing workspace:manage_settings permission").WithMissing("workspace:manage_settings"))
			return
		}
	}
	httpx.WriteError(w, httpx.NewError(502, "This integration is not configured on this server").WithCode("INTEGRATION_NOT_CONFIGURED"))
}

// ---- labels ------------------------------------------------------------------

func (s *Server) handleGetLabel(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	row, err := s.queryOne(r.Context(), `select id, name, color, created_at, updated_at, deletion_started_at, task_id, workspace_id, workspace_label_id from label where id=$1`, param(r, "id"))
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Label not found"))
		return
	}
	if wsID := str(row, "workspaceId"); wsID != "" {
		if _, _, err := s.requireWorkspaceMembership(r.Context(), wsID, u.ID); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if !s.hasPermission(r.Context(), wsID, u.ID, "label", "read") {
			httpx.WriteError(w, httpx.Forbidden("Missing label:read permission").WithMissing("label:read"))
			return
		}
	} else if str(row, "taskId") == "" {
		httpx.WriteError(w, httpx.NotFound("Label not found"))
		return
	}
	if taskID := str(row, "taskId"); taskID != "" {
		projectID, err := s.projectOfTask(r.Context(), taskID)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
			httpx.WriteError(w, err)
			return
		}
	}
	httpx.WriteJSON(w, 200, row)
}

// requireProjectAdmin allows project settings changes for workspace owners and
// admins only.
func (s *Server) requireProjectAdmin(ctx context.Context, projectID, userID string) error {
	if err := s.projectAccessAllowed(ctx, projectID, userID); err != nil {
		return err
	}
	wsID, err := s.workspaceOfProject(ctx, projectID)
	if err != nil {
		return err
	}
	role, _, err := s.requireWorkspaceMembership(ctx, wsID, userID)
	if err != nil {
		return err
	}
	if role != "owner" && role != "admin" && !s.hasPermission(ctx, wsID, userID, "project", "update") {
		return httpx.Forbidden("You do not have permission to manage this project").WithMissing("project:update")
	}
	return nil
}

// ---- helpers used by compat and spec_extra -----------------------------------

func jsonNull(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("null\n"))
}
