package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/neurorune/kaneo/internal/httpx"
)

const notificationCols = `id, user_id, title, content, type, is_read, resource_id, resource_type, created_at, updated_at, event_data`

func notificationJSON(row map[string]any) map[string]any {
	if row == nil {
		return nil
	}
	var eventData any
	if raw, ok := row["eventData"].(json.RawMessage); ok {
		_ = json.Unmarshal(raw, &eventData)
	} else if s, ok := row["eventData"].(string); ok && s != "" {
		_ = json.Unmarshal([]byte(s), &eventData)
	}
	return map[string]any{
		"id":           row["id"],
		"userId":       row["userId"],
		"title":        row["title"],
		"content":      row["content"],
		"type":         row["type"],
		"eventData":    eventData,
		"isRead":       row["isRead"],
		"resourceId":   row["resourceId"],
		"resourceType": row["resourceType"],
		"createdAt":    row["createdAt"],
		"updatedAt":    row["updatedAt"],
	}
}

func (s *Server) handleListNotifications(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	query := `select ` + notificationCols + ` from notification where user_id=$1`
	args := []any{u.ID}
	if ws := r.URL.Query().Get("workspaceId"); ws != "" {
		// User-wide notifications without a resource belong to every workspace;
		// resource notifications follow the resource's current workspace.
		query += ` and ((resource_id is null and resource_type is null)
			or (resource_type='workspace' and resource_id=$2)
			or (resource_type='task' and exists (select 1 from task nt join project np on np.id=nt.project_id where nt.id=notification.resource_id and np.workspace_id=$2)))`
		args = append(args, ws)
	}
	query += ` order by created_at desc limit 50`
	rows, err := s.query(r.Context(), query, args...)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, notificationJSON(row))
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleCreateNotification(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var body struct {
		Title             *string         `json:"title"`
		Message           *string         `json:"message"`
		Type              string          `json:"type"`
		EventData         json.RawMessage `json:"eventData"`
		RelatedEntityID   *string         `json:"relatedEntityId"`
		RelatedEntityType *string         `json:"relatedEntityType"`
		ResourceType      *string         `json:"resourceType"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	typ := body.Type
	if typ == "" {
		typ = "info"
	}
	// Respect the user's global mute for this category.
	preferenceKey := ""
	switch typ {
	case "task_assignee_changed", "task_created":
		preferenceKey = "task_assignment_enabled"
	case "task_comment", "task_mention":
		preferenceKey = "task_comment_enabled"
	case "task_status_changed":
		preferenceKey = "task_status_change_enabled"
	case "due_date_reminder", "task_overdue":
		preferenceKey = "due_date_reminder_enabled"
	}
	if preferenceKey != "" {
		var enabled bool
		if err := s.Pool.QueryRow(r.Context(), `select `+preferenceKey+` from user_notification_preference where user_id=$1`, u.ID).Scan(&enabled); err == nil && !enabled {
			httpx.WriteJSON(w, 200, nil)
			return
		}
	}
	resourceType := body.ResourceType
	if body.RelatedEntityType != nil {
		resourceType = body.RelatedEntityType
	}
	id := newID()
	var event any
	if len(body.EventData) > 0 && string(body.EventData) != "null" {
		event = string(body.EventData)
	}
	_, err := s.Pool.Exec(r.Context(), `insert into notification (id, user_id, title, content, type, is_read, resource_id, resource_type, created_at, updated_at, event_data)
		values($1,$2,$3,$4,$5,false,$6,$7,now(),now(),$8)`,
		id, u.ID, body.Title, body.Message, typ, body.RelatedEntityID, resourceType, event)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not create notification"))
		return
	}
	row, _ := s.queryOne(r.Context(), `select `+notificationCols+` from notification where id=$1`, id)
	s.Hub.PublishUser(u.ID, map[string]any{"type": "NOTIFICATION_CREATED", "notificationId": id})
	httpx.WriteJSON(w, 200, notificationJSON(row))
}

func (s *Server) notificationOwned(w http.ResponseWriter, r *http.Request, id string) (map[string]any, bool) {
	u := userFrom(r.Context())
	row, err := s.queryOne(r.Context(), `select `+notificationCols+` from notification where id=$1 and user_id=$2`, id, u.ID)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Notification not found"))
		return nil, false
	}
	// Resource notifications require current read access to the resource.
	switch str(row, "resourceType") {
	case "task":
		projectID, err := s.projectOfTask(r.Context(), str(row, "resourceId"))
		if err != nil || s.projectAccessAllowed(r.Context(), projectID, u.ID) != nil {
			httpx.WriteError(w, httpx.NotFound("Notification not found"))
			return nil, false
		}
	case "workspace":
		if _, _, err := s.requireWorkspaceMembership(r.Context(), str(row, "resourceId"), u.ID); err != nil {
			httpx.WriteError(w, httpx.NotFound("Notification not found"))
			return nil, false
		}
	}
	return row, true
}

func (s *Server) handleReadNotification(w http.ResponseWriter, r *http.Request) {
	id := param(r, "id")
	if _, ok := s.notificationOwned(w, r, id); !ok {
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `update notification set is_read=true, updated_at=now() where id=$1`, id)
	row, _ := s.queryOne(r.Context(), `select `+notificationCols+` from notification where id=$1`, id)
	httpx.WriteJSON(w, 200, notificationJSON(row))
}

func (s *Server) handleUnreadNotification(w http.ResponseWriter, r *http.Request) {
	id := param(r, "id")
	if _, ok := s.notificationOwned(w, r, id); !ok {
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `update notification set is_read=false, updated_at=now() where id=$1`, id)
	row, _ := s.queryOne(r.Context(), `select `+notificationCols+` from notification where id=$1`, id)
	httpx.WriteJSON(w, 200, notificationJSON(row))
}

func (s *Server) handleReadAllNotifications(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	_, _ = s.Pool.Exec(r.Context(), `update notification set is_read=true, updated_at=now() where user_id=$1 and is_read=false`, u.ID)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleClearAllNotifications(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	_, _ = s.Pool.Exec(r.Context(), `delete from notification where user_id=$1`, u.ID)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleClearReadNotifications(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	_, _ = s.Pool.Exec(r.Context(), `delete from notification where user_id=$1 and is_read=true`, u.ID)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleDeleteNotification(w http.ResponseWriter, r *http.Request) {
	id := param(r, "id")
	if _, ok := s.notificationOwned(w, r, id); !ok {
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `delete from notification where id=$1`, id)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

// notificationPreferenceKey maps a notification type to the global mute
// setting that controls it.
func notificationPreferenceKey(typ string) string {
	switch typ {
	case "task_assignee_changed", "task_created":
		return "task_assignment_enabled"
	case "task_comment", "task_mention":
		return "task_comment_enabled"
	case "task_status_changed":
		return "task_status_change_enabled"
	case "due_date_reminder", "task_overdue":
		return "due_date_reminder_enabled"
	}
	return ""
}

// pushNotification stores an in-app notification unless the recipient muted
// its category.
func (s *Server) pushNotification(ctx context.Context, userID, typ, title string, eventData map[string]any, resourceID, resourceType string) {
	s.pushNotificationResult(ctx, userID, typ, title, eventData, resourceID, resourceType)
}

// pushNotificationResult is pushNotification with the outcome reported, so
// callers such as the due-date scheduler can roll back work when a recipient's
// preferences suppress the notification.
func (s *Server) pushNotificationResult(ctx context.Context, userID, typ, title string, eventData map[string]any, resourceID, resourceType string) bool {
	if userID == "" {
		return false
	}
	if key := notificationPreferenceKey(typ); key != "" {
		var enabled bool
		if err := s.Pool.QueryRow(ctx, `select `+key+` from user_notification_preference where user_id=$1`, userID).Scan(&enabled); err == nil && !enabled {
			return false
		}
	}
	var event any
	if eventData != nil {
		if raw, err := json.Marshal(eventData); err == nil {
			event = string(raw)
		}
	}
	var titleValue any
	if title != "" {
		titleValue = title
	}
	id := newID()
	if _, err := s.Pool.Exec(ctx, `insert into notification (id, title, content, type, is_read, resource_id, resource_type, created_at, updated_at, user_id, event_data)
		values($1,$2,null,$3,false,$4,$5,now(),now(),$6,$7)`,
		id, titleValue, typ, resourceID, resourceType, userID, event); err != nil {
		return false
	}
	s.Hub.PublishUser(userID, map[string]any{"type": "NOTIFICATION_CREATED", "notificationId": id})
	// Outbound channels mirror the in-app notification; delivery runs outside
	// the request path and re-reads the row so it can apply recipient rules.
	s.dispatchNotification(id)
	return true
}

// ---- notification preferences ---------------------------------------------

func (s *Server) notificationPreferencesJSON(r *http.Request, userID, email string) map[string]any {
	row, err := s.queryOne(r.Context(), `select * from user_notification_preference where user_id=$1`, userID)
	if err != nil {
		row = map[string]any{}
	}
	rules, _ := s.query(r.Context(), `select r.*, w.name as workspace_name from user_notification_workspace_rule r
		left join workspace w on w.id=r.workspace_id where r.user_id=$1 order by r.created_at`, userID)
	workspaces := make([]map[string]any, 0, len(rules))
	for _, rule := range rules {
		projects, _ := s.query(r.Context(), `select project_id from user_notification_workspace_project where workspace_rule_id=$1`, str(rule, "id"))
		ids := make([]string, 0, len(projects))
		for _, p := range projects {
			ids = append(ids, str(p, "projectId"))
		}
		workspaces = append(workspaces, map[string]any{
			"id":                 rule["id"],
			"workspaceId":        rule["workspaceId"],
			"workspaceName":      rule["workspaceName"],
			"isActive":           booleanDefault(rule, "isActive", true),
			"emailEnabled":       boolean(rule, "emailEnabled"),
			"ntfyEnabled":        boolean(rule, "ntfyEnabled"),
			"gotifyEnabled":      boolean(rule, "gotifyEnabled"),
			"webhookEnabled":     boolean(rule, "webhookEnabled"),
			"projectMode":        str(rule, "projectMode"),
			"selectedProjectIds": ids,
			"createdAt":          rule["createdAt"],
			"updatedAt":          rule["updatedAt"],
		})
	}
	return map[string]any{
		"emailAddress":                   email,
		"emailEnabled":                   boolean(row, "emailEnabled"),
		"ntfyEnabled":                    boolean(row, "ntfyEnabled"),
		"ntfyConfigured":                 str(row, "ntfyServerUrl") != "" && str(row, "ntfyTopic") != "",
		"ntfyServerUrl":                  row["ntfyServerUrl"],
		"ntfyTopic":                      row["ntfyTopic"],
		"ntfyTokenConfigured":            str(row, "ntfyToken") != "",
		"maskedNtfyToken":                mask(str(row, "ntfyToken")),
		"gotifyEnabled":                  boolean(row, "gotifyEnabled"),
		"gotifyConfigured":               str(row, "gotifyServerUrl") != "" && str(row, "gotifyToken") != "",
		"gotifyServerUrl":                row["gotifyServerUrl"],
		"gotifyTokenConfigured":          str(row, "gotifyToken") != "",
		"maskedGotifyToken":              mask(str(row, "gotifyToken")),
		"webhookEnabled":                 boolean(row, "webhookEnabled"),
		"webhookConfigured":              str(row, "webhookUrl") != "",
		"webhookUrl":                     row["webhookUrl"],
		"webhookSecretConfigured":        str(row, "webhookSecret") != "",
		"maskedWebhookSecret":            mask(str(row, "webhookSecret")),
		"taskAssignmentEnabled":          booleanDefault(row, "taskAssignmentEnabled", true),
		"taskCommentEnabled":             booleanDefault(row, "taskCommentEnabled", true),
		"taskStatusChangeEnabled":        booleanDefault(row, "taskStatusChangeEnabled", true),
		"dueDateReminderEnabled":         booleanDefault(row, "dueDateReminderEnabled", true),
		"dueDateReminderLeadTimeMinutes": numDefault(row, "dueDateReminderLeadTimeMinutes", 1440),
		"workspaces":                     workspaces,
		"createdAt":                      row["createdAt"],
		"updatedAt":                      row["updatedAt"],
	}
}

func (s *Server) handleGetNotificationPreferences(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	httpx.WriteJSON(w, 200, s.notificationPreferencesJSON(r, u.ID, u.Email))
}

func mask(v string) any {
	if v == "" {
		return nil
	}
	if len(v) <= 4 {
		return "••••"
	}
	return "••••" + v[len(v)-4:]
}

func booleanDefault(m map[string]any, key string, def bool) bool {
	if m == nil || m[key] == nil {
		return def
	}
	return boolean(m, key)
}

func numDefault(m map[string]any, key string, def int) int {
	if m == nil || m[key] == nil {
		return def
	}
	return num(m, key)
}

func (s *Server) handleUpdateNotificationPreferences(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var body map[string]any
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	existing, _ := s.queryOne(r.Context(), `select * from user_notification_preference where user_id=$1`, u.ID)
	// Omitted fields keep their value; an explicit null clears a secret/URL.
	nullableString := func(key, column string) any {
		if v, ok := body[key]; ok {
			if v == nil {
				return nil
			}
			if sv, ok := v.(string); ok {
				if strings.TrimSpace(sv) == "" {
					return nil
				}
				return sv
			}
		}
		return existing[column]
	}
	getBool := func(key, column string, fallback bool) bool {
		if v, ok := body[key].(bool); ok {
			return v
		}
		return booleanDefault(existing, column, fallback)
	}
	leadTime := numDefault(existing, "dueDateReminderLeadTimeMinutes", 1440)
	if v, ok := body["dueDateReminderLeadTimeMinutes"]; ok {
		n, ok := v.(float64)
		if !ok || int(n) < 5 || int(n) > 43_200 {
			httpx.WriteError(w, httpx.BadRequest("dueDateReminderLeadTimeMinutes must be between 5 and 43200"))
			return
		}
		leadTime = int(n)
	}
	_, _ = s.Pool.Exec(r.Context(), `insert into user_notification_preference
		(id, user_id, email_enabled, ntfy_enabled, ntfy_server_url, ntfy_topic, ntfy_token,
		 gotify_enabled, gotify_server_url, gotify_token, webhook_enabled, webhook_url, webhook_secret,
		 task_assignment_enabled, task_comment_enabled, task_status_change_enabled, due_date_reminder_enabled,
		 due_date_reminder_lead_time_minutes, created_at, updated_at)
		values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,now(),now())
		on conflict (user_id) do update set email_enabled=excluded.email_enabled, ntfy_enabled=excluded.ntfy_enabled,
		ntfy_server_url=excluded.ntfy_server_url, ntfy_topic=excluded.ntfy_topic, ntfy_token=excluded.ntfy_token,
		gotify_enabled=excluded.gotify_enabled, gotify_server_url=excluded.gotify_server_url, gotify_token=excluded.gotify_token,
		webhook_enabled=excluded.webhook_enabled, webhook_url=excluded.webhook_url, webhook_secret=excluded.webhook_secret,
		task_assignment_enabled=excluded.task_assignment_enabled, task_comment_enabled=excluded.task_comment_enabled,
		task_status_change_enabled=excluded.task_status_change_enabled, due_date_reminder_enabled=excluded.due_date_reminder_enabled,
		due_date_reminder_lead_time_minutes=excluded.due_date_reminder_lead_time_minutes, updated_at=now()`,
		func() string {
			if id := str(existing, "id"); id != "" {
				return id
			}
			return newID()
		}(), u.ID,
		getBool("emailEnabled", "emailEnabled", false),
		getBool("ntfyEnabled", "ntfyEnabled", false),
		nullableString("ntfyServerUrl", "ntfyServerUrl"),
		nullableString("ntfyTopic", "ntfyTopic"),
		nullableString("ntfyToken", "ntfyToken"),
		getBool("gotifyEnabled", "gotifyEnabled", false),
		nullableString("gotifyServerUrl", "gotifyServerUrl"),
		nullableString("gotifyToken", "gotifyToken"),
		getBool("webhookEnabled", "webhookEnabled", false),
		nullableString("webhookUrl", "webhookUrl"),
		nullableString("webhookSecret", "webhookSecret"),
		getBool("taskAssignmentEnabled", "taskAssignmentEnabled", true),
		getBool("taskCommentEnabled", "taskCommentEnabled", true),
		getBool("taskStatusChangeEnabled", "taskStatusChangeEnabled", true),
		getBool("dueDateReminderEnabled", "dueDateReminderEnabled", true),
		leadTime,
	)
	s.handleGetNotificationPreferences(w, r)
}

func (s *Server) handleUpdateWorkspaceNotificationPreferences(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	workspaceID := param(r, "workspaceId")
	if _, _, err := s.requireWorkspaceMembership(r.Context(), workspaceID, u.ID); err != nil {
		httpx.WriteError(w, httpx.Forbidden("You don't have access to this workspace"))
		return
	}
	var body struct {
		IsActive           *bool    `json:"isActive"`
		EmailEnabled       *bool    `json:"emailEnabled"`
		NtfyEnabled        *bool    `json:"ntfyEnabled"`
		GotifyEnabled      *bool    `json:"gotifyEnabled"`
		WebhookEnabled     *bool    `json:"webhookEnabled"`
		ProjectMode        *string  `json:"projectMode"`
		SelectedProjectIDs []string `json:"selectedProjectIds"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	mode := "all"
	if body.ProjectMode != nil && *body.ProjectMode != "" {
		mode = *body.ProjectMode
	}
	if mode != "all" && mode != "selected" {
		httpx.WriteError(w, httpx.BadRequest("Invalid project mode"))
		return
	}
	if mode == "selected" {
		if len(body.SelectedProjectIDs) == 0 {
			httpx.WriteError(w, httpx.BadRequest("Select at least one project for selected project mode"))
			return
		}
		for _, projectID := range body.SelectedProjectIDs {
			var ok bool
			_ = s.Pool.QueryRow(r.Context(), `select exists(select 1 from project where id=$1 and workspace_id=$2)`, projectID, workspaceID).Scan(&ok)
			if !ok {
				httpx.WriteError(w, httpx.BadRequest("One or more selected projects are invalid"))
				return
			}
		}
	}
	var id string
	_ = s.Pool.QueryRow(r.Context(), `select id from user_notification_workspace_rule where user_id=$1 and workspace_id=$2`, u.ID, workspaceID).Scan(&id)
	if id == "" {
		id = newID()
		_, err := s.Pool.Exec(r.Context(), `insert into user_notification_workspace_rule (id, user_id, workspace_id, is_active, email_enabled, ntfy_enabled, gotify_enabled, webhook_enabled, project_mode, created_at, updated_at)
			values($1,$2,$3,true,false,false,false,false,'all',now(),now())`, id, u.ID, workspaceID)
		if err != nil {
			httpx.WriteError(w, httpx.Internal("Could not create notification rule"))
			return
		}
	}
	_, err := s.Pool.Exec(r.Context(), `update user_notification_workspace_rule set
		is_active=coalesce($3,is_active), email_enabled=coalesce($4,email_enabled),
		ntfy_enabled=coalesce($5,ntfy_enabled), gotify_enabled=coalesce($6,gotify_enabled),
		webhook_enabled=coalesce($7,webhook_enabled), project_mode=$8, updated_at=now()
		where id=$1 and user_id=$2`,
		id, u.ID, body.IsActive, body.EmailEnabled, body.NtfyEnabled, body.GotifyEnabled, body.WebhookEnabled, mode)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not update notification rule"))
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `delete from user_notification_workspace_project where workspace_rule_id=$1`, id)
	for _, projectID := range body.SelectedProjectIDs {
		_, _ = s.Pool.Exec(r.Context(), `insert into user_notification_workspace_project (id, workspace_id, workspace_rule_id, project_id, created_at, updated_at)
			values($1,$2,$3,$4,now(),now()) on conflict do nothing`, newID(), workspaceID, id, projectID)
	}
	httpx.WriteJSON(w, 200, s.notificationPreferencesJSON(r, u.ID, u.Email))
}

func (s *Server) handleDeleteWorkspaceNotificationPreferences(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	workspaceID := param(r, "workspaceId")
	if _, _, err := s.requireWorkspaceMembership(r.Context(), workspaceID, u.ID); err != nil {
		httpx.WriteError(w, httpx.Forbidden("You don't have access to this workspace"))
		return
	}
	var id string
	_ = s.Pool.QueryRow(r.Context(), `select id from user_notification_workspace_rule where user_id=$1 and workspace_id=$2`, u.ID, workspaceID).Scan(&id)
	if id == "" {
		httpx.WriteError(w, httpx.NotFound("Workspace rule not found"))
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `delete from user_notification_workspace_project where workspace_rule_id=$1`, id)
	_, _ = s.Pool.Exec(r.Context(), `delete from user_notification_workspace_rule where id=$1`, id)
	httpx.WriteJSON(w, 200, s.notificationPreferencesJSON(r, u.ID, u.Email))
}
