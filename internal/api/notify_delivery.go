package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Outbound notification delivery. The in-app notification row is the source of
// truth: delivery re-reads it, resolves the task/workspace context, applies the
// recipient's global preferences and per-workspace rule, then fans out to the
// enabled channels (email, ntfy, Gotify, generic webhook).

const outboundRequestTimeout = 10 * time.Second

var (
	// notificationHTTPClient is shared by outbound channel requests. Tests
	// point channels at httptest servers through the stored preference URL.
	notificationHTTPClient = &http.Client{
		Timeout: outboundRequestTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("too many redirects")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("redirect to unsupported scheme")
			}
			return nil
		},
	}

	// notificationMailer is the email transport. It stays injectable so tests
	// never need a real SMTP server.
	notificationMailer = func(s *Server, to, subject, body string) error {
		return s.sendMail(to, subject, body)
	}

	// notificationDispatchSync makes dispatch inline. Production leaves it
	// false so SMTP/HTTP never blocks the API request that created the row.
	notificationDispatchSync = false
)

// dispatchNotification hands a stored notification to the delivery pipeline.
// Failures are logged with the notification id and channel only: channel URLs
// can embed tokens (Gotify), so raw errors are never logged.
func (s *Server) dispatchNotification(notificationID string) {
	if notificationID == "" {
		return
	}
	run := func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				log.Printf("notification delivery panic: notification=%s", notificationID)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		s.deliverNotification(ctx, notificationID)
	}
	if notificationDispatchSync {
		run()
		return
	}
	go run()
}

// notificationDeliveryContext is the resource context used for workspace
// rules, channel payloads and the task link.
type notificationDeliveryContext struct {
	workspaceID   string
	workspaceName string
	projectID     string
	projectName   string
	taskID        string
	taskTitle     string
	taskURL       string
}

// deliveryContent is the human-readable title/body shared by all channels.
type deliveryContent struct {
	title string
	body  string
}

func (s *Server) deliverNotification(ctx context.Context, notificationID string) {
	row, err := s.queryOne(ctx, `select `+notificationCols+` from notification where id=$1`, notificationID)
	if err != nil {
		return
	}
	userID := str(row, "userId")
	if userID == "" {
		return
	}
	resourceID, resourceType := str(row, "resourceId"), str(row, "resourceType")
	nctx, ok := s.resolveNotificationDeliveryContext(ctx, resourceType, resourceID)
	if !ok {
		return
	}
	if !s.notificationRecipientAllowed(ctx, userID, nctx) {
		return
	}

	user, err := s.queryOne(ctx, `select id, email, name from "user" where id=$1`, userID)
	if err != nil {
		return
	}
	preference, err := s.queryOne(ctx, `select * from user_notification_preference where user_id=$1`, userID)
	if err != nil {
		// No preference row means the recipient never opted into any channel.
		return
	}
	rule, err := s.queryOne(ctx, `select * from user_notification_workspace_rule where user_id=$1 and workspace_id=$2`, userID, nctx.workspaceID)
	if err != nil || !booleanDefault(rule, "isActive", true) {
		return
	}
	if strings.EqualFold(str(rule, "projectMode"), "selected") {
		if nctx.projectID == "" {
			return
		}
		var selected int
		_ = s.Pool.QueryRow(ctx, `select count(*) from user_notification_workspace_project where workspace_rule_id=$1 and project_id=$2`,
			str(rule, "id"), nctx.projectID).Scan(&selected)
		if selected == 0 {
			return
		}
	}

	typ := str(row, "type")
	if key := notificationPreferenceKey(typ); key != "" && !booleanDefault(preference, key, true) {
		return
	}
	// A recipient is never notified about their own action. Callers already
	// exclude the actor, and eventData may carry actorId for newer events.
	if actorID := eventDataString(row, "actorId"); actorID != "" && actorID == userID {
		return
	}

	content := notificationDeliveryContent(row)
	recipientEmail := strings.TrimSpace(str(user, "email"))
	eventData := eventDataValue(row)

	var wg sync.WaitGroup
	failures := make([]string, 0, 4)
	var failuresMu sync.Mutex
	run := func(channel string, fn func(context.Context) error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := fn(ctx); err != nil {
				failuresMu.Lock()
				failures = append(failures, channel)
				failuresMu.Unlock()
			}
		}()
	}

	if booleanDefault(preference, "emailEnabled", false) && booleanDefault(rule, "emailEnabled", false) && recipientEmail != "" && s.Cfg.HasSMTP() {
		run("email", func(ctx context.Context) error {
			subject := content.title
			body := content.body
			if nctx.taskURL != "" {
				body += "\n\nView task: " + nctx.taskURL
			}
			body += "\n\n-- \n" + s.instanceName(ctx) + " notifications"
			return notificationMailer(s, recipientEmail, subject, body)
		})
	}

	if booleanDefault(preference, "ntfyEnabled", false) && booleanDefault(rule, "ntfyEnabled", false) &&
		str(preference, "ntfyServerUrl") != "" && str(preference, "ntfyTopic") != "" {
		run("ntfy", func(ctx context.Context) error {
			return sendNtfyNotification(ctx, ntfyTarget{
				serverURL: str(preference, "ntfyServerUrl"),
				topic:     str(preference, "ntfyTopic"),
				token:     str(preference, "ntfyToken"),
				title:     content.title,
				body:      content.body,
				clickURL:  nctx.taskURL,
			})
		})
	}

	if booleanDefault(preference, "gotifyEnabled", false) && booleanDefault(rule, "gotifyEnabled", false) &&
		str(preference, "gotifyServerUrl") != "" && str(preference, "gotifyToken") != "" {
		run("gotify", func(ctx context.Context) error {
			return sendGotifyNotification(ctx, gotifyTarget{
				serverURL: str(preference, "gotifyServerUrl"),
				token:     str(preference, "gotifyToken"),
				title:     content.title,
				body:      content.body,
				clickURL:  nctx.taskURL,
			})
		})
	}

	if booleanDefault(preference, "webhookEnabled", false) && booleanDefault(rule, "webhookEnabled", false) &&
		str(preference, "webhookUrl") != "" {
		run("webhook", func(ctx context.Context) error {
			payload := notificationWebhookPayload(row, content, nctx, user, eventData)
			return sendWebhookNotification(ctx, str(preference, "webhookUrl"), str(preference, "webhookSecret"), payload)
		})
	}

	wg.Wait()
	for _, channel := range failures {
		log.Printf("notification delivery failed: notification=%s channel=%s", notificationID, channel)
	}
}

// resolveNotificationDeliveryContext loads the workspace/project/task behind a
// notification resource. Unsupported or deleted resources skip delivery.
func (s *Server) resolveNotificationDeliveryContext(ctx context.Context, resourceType, resourceID string) (notificationDeliveryContext, bool) {
	switch resourceType {
	case "task":
		row, err := s.queryOne(ctx, `select t.id as task_id, t.title as task_title,
			p.id as project_id, p.name as project_name,
			w.id as workspace_id, w.name as workspace_name
			from task t join project p on p.id=t.project_id join workspace w on w.id=p.workspace_id
			where t.id=$1`, resourceID)
		if err != nil {
			return notificationDeliveryContext{}, false
		}
		out := notificationDeliveryContext{
			workspaceID:   str(row, "workspaceId"),
			workspaceName: str(row, "workspaceName"),
			projectID:     str(row, "projectId"),
			projectName:   str(row, "projectName"),
			taskID:        str(row, "taskId"),
			taskTitle:     str(row, "taskTitle"),
		}
		out.taskURL = s.taskWebURL(out.workspaceID, out.projectID, out.taskID)
		return out, true
	case "workspace":
		row, err := s.queryOne(ctx, `select id, name from workspace where id=$1`, resourceID)
		if err != nil {
			return notificationDeliveryContext{}, false
		}
		return notificationDeliveryContext{workspaceID: str(row, "id"), workspaceName: str(row, "name")}, true
	default:
		return notificationDeliveryContext{}, false
	}
}

// taskWebURL builds the client link for a task, mirroring upstream's
// KANEO_CLIENT_URL/dashboard path.
func (s *Server) taskWebURL(workspaceID, projectID, taskID string) string {
	base := strings.TrimRight(s.Cfg.ClientURL, "/")
	if base == "" || workspaceID == "" || projectID == "" || taskID == "" {
		return ""
	}
	return fmt.Sprintf("%s/dashboard/workspace/%s/project/%s/task/%s", base, workspaceID, projectID, taskID)
}

// notificationRecipientAllowed re-checks current access so a notification
// created before a removal cannot leak through an outbound channel.
func (s *Server) notificationRecipientAllowed(ctx context.Context, userID string, nctx notificationDeliveryContext) bool {
	var archived any
	if err := s.Pool.QueryRow(ctx, `select archived_at from workspace where id=$1`, nctx.workspaceID).Scan(&archived); err != nil || archived != nil {
		return false
	}
	if _, _, err := s.requireWorkspaceMembership(ctx, nctx.workspaceID, userID); err != nil {
		return false
	}
	if nctx.projectID != "" && s.projectAccessAllowed(ctx, nctx.projectID, userID) != nil {
		return false
	}
	return true
}

// notificationDeliveryContent prefers stored title/content and falls back to
// the event type, matching upstream delivery-copy wording.
func notificationDeliveryContent(row map[string]any) deliveryContent {
	title, content := str(row, "title"), str(row, "content")
	if title != "" && content != "" {
		return deliveryContent{title: title, body: content}
	}
	get := func(key string) string { return eventDataString(row, key) }
	switch str(row, "type") {
	case "task_created":
		if taskTitle := get("taskTitle"); taskTitle != "" {
			return deliveryContent{title: "New task created", body: "A new task was created: " + taskTitle}
		}
		return deliveryContent{title: "New task created", body: "A new task was created in Kaneo."}
	case "workspace_created":
		if name := get("workspaceName"); name != "" {
			return deliveryContent{title: "Workspace created", body: "Workspace created: " + name}
		}
		return deliveryContent{title: "Workspace created", body: "A new workspace was created in Kaneo."}
	case "task_status_changed":
		taskTitle, oldStatus, newStatus := get("taskTitle"), get("oldStatus"), get("newStatus")
		if taskTitle != "" && oldStatus != "" && newStatus != "" {
			return deliveryContent{title: "Task status changed", body: fmt.Sprintf("%s moved from %s to %s.", taskTitle, oldStatus, newStatus)}
		}
		return deliveryContent{title: "Task status changed", body: "A task status changed in Kaneo."}
	case "task_assignee_changed":
		if taskTitle := get("taskTitle"); taskTitle != "" {
			return deliveryContent{title: "Task assigned to you", body: "You were assigned to " + taskTitle + "."}
		}
		return deliveryContent{title: "Task assigned to you", body: "A task was assigned to you in Kaneo."}
	case "time_entry_created":
		if taskTitle := get("taskTitle"); taskTitle != "" {
			return deliveryContent{title: "Time entry created", body: "A time entry was created for " + taskTitle + "."}
		}
		return deliveryContent{title: "Time entry created", body: "A time entry was created in Kaneo."}
	case "due_date_reminder":
		taskTitle := get("taskTitle")
		label := "soon"
		if minutes := eventDataNumber(row, "leadTimeMinutes"); minutes > 0 {
			label = "in " + formatReminderLeadTime(minutes)
		}
		if taskTitle != "" {
			return deliveryContent{title: "Task due soon", body: fmt.Sprintf("%q is due %s.", taskTitle, label)}
		}
		return deliveryContent{title: "Task due soon", body: "A task is due " + label + "."}
	case "task_overdue":
		if taskTitle := get("taskTitle"); taskTitle != "" {
			return deliveryContent{title: "Task overdue", body: fmt.Sprintf("%q is past its due date.", taskTitle)}
		}
		return deliveryContent{title: "Task overdue", body: "A task is past its due date."}
	case "task_mention":
		taskTitle, mentioner := get("taskTitle"), get("mentionerName")
		title := "You were mentioned"
		if mentioner != "" {
			title = mentioner + " mentioned you"
		}
		if taskTitle != "" {
			return deliveryContent{title: title, body: "You were mentioned in " + taskTitle + "."}
		}
		return deliveryContent{title: title, body: "You were mentioned in a Kaneo task."}
	case "task_comment":
		taskTitle, commenter := get("taskTitle"), get("commenterName")
		title := "New task comment"
		if commenter != "" {
			title = commenter + " commented on your task"
		}
		if taskTitle != "" {
			return deliveryContent{title: title, body: "A new comment was added to " + taskTitle + "."}
		}
		return deliveryContent{title: title, body: "A new comment was added to a Kaneo task."}
	}
	out := deliveryContent{title: "New Kaneo notification", body: "You have a new notification in Kaneo."}
	if title != "" {
		out.title = title
	}
	if content != "" {
		out.body = content
	}
	return out
}

// formatReminderLeadTime renders minutes the way a person reads a due window.
func formatReminderLeadTime(minutes int) string {
	if minutes <= 0 {
		return ""
	}
	if minutes%1440 == 0 {
		days := minutes / 1440
		if days == 1 {
			return "1 day"
		}
		return fmt.Sprintf("%d days", days)
	}
	if minutes%60 == 0 {
		hours := minutes / 60
		if hours == 1 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", hours)
	}
	return fmt.Sprintf("%d minutes", minutes)
}

func notificationWebhookPayload(row map[string]any, content deliveryContent, nctx notificationDeliveryContext, user map[string]any, eventData any) map[string]any {
	var project any
	if nctx.projectID != "" {
		project = map[string]any{"id": nctx.projectID, "name": nctx.projectName}
	}
	var task any
	if nctx.taskID != "" {
		task = map[string]any{"id": nctx.taskID, "title": nctx.taskTitle, "url": nctx.taskURL}
	}
	return map[string]any{
		"notification": map[string]any{
			"id":           row["id"],
			"type":         row["type"],
			"title":        content.title,
			"content":      content.body,
			"createdAt":    row["createdAt"],
			"eventData":    eventData,
			"resourceId":   row["resourceId"],
			"resourceType": row["resourceType"],
		},
		"workspace": map[string]any{"id": nctx.workspaceID, "name": nctx.workspaceName},
		"project":   project,
		"task":      task,
		"user": map[string]any{
			"id":    str(user, "id"),
			"email": str(user, "email"),
			"name":  str(user, "name"),
		},
	}
}

// eventDataValue parses the stored event_data JSON for payloads.
func eventDataValue(row map[string]any) any {
	raw, ok := row["eventData"].(json.RawMessage)
	if !ok {
		if text, ok := row["eventData"].(string); ok && text != "" {
			raw = json.RawMessage(text)
		} else {
			return nil
		}
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

func eventDataMap(row map[string]any) map[string]any {
	if m, ok := eventDataValue(row).(map[string]any); ok {
		return m
	}
	return nil
}

func eventDataString(row map[string]any, key string) string {
	if v, ok := eventDataMap(row)[key].(string); ok {
		return v
	}
	return ""
}

func eventDataNumber(row map[string]any, key string) int {
	switch v := eventDataMap(row)[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case json.Number:
		n, _ := v.Int64()
		return int(n)
	}
	return 0
}

// validateOutboundURL applies the basic SSRF guard shared by every channel:
// only absolute http(s) URLs with a host are fetched.
func validateOutboundURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid outbound URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("outbound URL must use http or https")
	}
	if u.Host == "" {
		return nil, fmt.Errorf("outbound URL is missing a host")
	}
	return u, nil
}

func doOutboundRequest(req *http.Request) error {
	resp, err := notificationHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("outbound request returned status %d", resp.StatusCode)
	}
	return nil
}

type ntfyTarget struct {
	serverURL string
	topic     string
	token     string
	title     string
	body      string
	clickURL  string
}

func sendNtfyNotification(ctx context.Context, target ntfyTarget) error {
	base, err := validateOutboundURL(target.serverURL)
	if err != nil {
		return err
	}
	endpoint := strings.TrimRight(base.String(), "/") + "/" + url.PathEscape(target.topic)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(target.body))
	if err != nil {
		return err
	}
	req.Header.Set("Title", asciiHeaderValue(target.title))
	if target.clickURL != "" {
		req.Header.Set("Click", target.clickURL)
	}
	if target.token != "" {
		req.Header.Set("Authorization", "Bearer "+target.token)
	}
	return doOutboundRequest(req)
}

// asciiHeaderValue keeps header values Latin-1 safe. ntfy decodes RFC 2047
// encoded words, so non-ASCII titles are base64 encoded instead of dropped.
func asciiHeaderValue(v string) string {
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return "=?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte(v)) + "?="
		}
	}
	return v
}

type gotifyTarget struct {
	serverURL string
	token     string
	title     string
	body      string
	clickURL  string
}

func sendGotifyNotification(ctx context.Context, target gotifyTarget) error {
	base, err := validateOutboundURL(target.serverURL)
	if err != nil {
		return err
	}
	// Gotify takes the app token as a query parameter, which is why callers
	// never log the request URL or raw errors.
	endpoint := strings.TrimRight(base.String(), "/") + "/message?token=" + url.QueryEscape(target.token)
	payload := map[string]any{"title": target.title, "message": target.body, "priority": 5}
	if target.clickURL != "" {
		payload["extras"] = map[string]any{
			"client::notification": map[string]any{"click": map[string]any{"url": target.clickURL}},
			"client::display":      map[string]any{"contentType": "text/plain"},
		}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return doOutboundRequest(req)
}

func sendWebhookNotification(ctx context.Context, webhookURL, secret string, payload map[string]any) error {
	endpoint, err := validateOutboundURL(webhookURL)
	if err != nil {
		return err
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write(body)
		req.Header.Set("X-Kaneo-Signature", hex.EncodeToString(mac.Sum(nil)))
	}
	return doOutboundRequest(req)
}
