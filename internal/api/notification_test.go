package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncNotificationDispatch makes channel delivery inline so assertions do not
// race the fire-and-forget goroutine. Tests are sequential, so the global hook
// is restored afterwards.
func syncNotificationDispatch(t *testing.T) {
	t.Helper()
	previous := notificationDispatchSync
	notificationDispatchSync = true
	t.Cleanup(func() { notificationDispatchSync = previous })
}

type capturedRequest struct {
	method  string
	path    string
	headers http.Header
	body    []byte
}

func captureRequests(t *testing.T) (*httptest.Server, func() []capturedRequest) {
	t.Helper()
	var mu sync.Mutex
	var captured []capturedRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		captured = append(captured, capturedRequest{
			method:  r.Method,
			path:    r.URL.Path,
			headers: r.Header.Clone(),
			body:    body,
		})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	return server, func() []capturedRequest {
		mu.Lock()
		defer mu.Unlock()
		out := make([]capturedRequest, len(captured))
		copy(out, captured)
		return out
	}
}

func TestNotificationDeliveryNtfyRespectsWorkspaceRuleAndProjectFilter(t *testing.T) {
	syncNotificationDispatch(t)
	env := newStorageTestEnv(t)
	ntfy, requests := captureRequests(t)

	env.exec(`insert into user_notification_preference (id, user_id, ntfy_enabled, ntfy_server_url, ntfy_topic)
		values ('np1','u2',1,$1,'topic')`, ntfy.URL)
	env.exec(`insert into user_notification_workspace_rule (id, user_id, workspace_id, is_active, ntfy_enabled, project_mode)
		values ('r1','u2','w1',1,1,'selected')`)

	push := func() {
		env.s.pushNotification(context.Background(), "u2", "task_assignee_changed", "You were assigned a task",
			map[string]any{"taskTitle": "Task"}, "t1", "task")
	}

	// Selected project mode with no selected projects sends nothing.
	push()
	if got := requests(); len(got) != 0 {
		t.Fatalf("delivered %d requests before project selection", len(got))
	}

	env.exec(`insert into user_notification_workspace_project (id, workspace_id, workspace_rule_id, project_id)
		values ('np1','w1','r1','p1')`)
	push()
	got := requests()
	if len(got) != 1 {
		t.Fatalf("delivered %d requests, want 1", len(got))
	}
	if got[0].method != http.MethodPost || got[0].path != "/topic" {
		t.Fatalf("request = %s %s", got[0].method, got[0].path)
	}
	if title := got[0].headers.Get("Title"); title != "Task assigned to you" {
		t.Fatalf("ntfy title = %q", title)
	}
	if body := string(got[0].body); body != "You were assigned to Task." {
		t.Fatalf("ntfy body = %q", body)
	}

	// Disabling the workspace channel stops delivery even though the global
	// preference stays enabled.
	env.exec(`update user_notification_workspace_rule set ntfy_enabled=0 where id='r1'`)
	push()
	if got := requests(); len(got) != 1 {
		t.Fatalf("delivered %d requests after rule disable, want 1", len(got))
	}
}

func TestNotificationDeliveryWebhookPayloadAndSignature(t *testing.T) {
	syncNotificationDispatch(t)
	env := newStorageTestEnv(t)
	hook, requests := captureRequests(t)

	env.exec(`insert into user_notification_preference (id, user_id, webhook_enabled, webhook_url, webhook_secret)
		values ('np1','u2',1,$1,'topsecret')`, hook.URL)
	env.exec(`insert into user_notification_workspace_rule (id, user_id, workspace_id, is_active, webhook_enabled)
		values ('r1','u2','w1',1,1)`)

	env.s.pushNotification(context.Background(), "u2", "task_status_changed", "",
		map[string]any{"taskTitle": "Ship it", "oldStatus": "to-do", "newStatus": "done"}, "t1", "task")

	got := requests()
	if len(got) != 1 {
		t.Fatalf("delivered %d webhook requests, want 1", len(got))
	}
	mac := hmac.New(sha256.New, []byte("topsecret"))
	_, _ = mac.Write(got[0].body)
	if want, have := hex.EncodeToString(mac.Sum(nil)), got[0].headers.Get("X-Kaneo-Signature"); want != have {
		t.Fatalf("signature = %q, want %q", have, want)
	}
	var payload map[string]any
	if err := json.Unmarshal(got[0].body, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	notification, _ := payload["notification"].(map[string]any)
	if notification["type"] != "task_status_changed" || notification["content"] != "Ship it moved from to-do to done." {
		t.Fatalf("notification payload = %#v", notification)
	}
	workspace, _ := payload["workspace"].(map[string]any)
	if workspace["id"] != "w1" {
		t.Fatalf("workspace payload = %#v", workspace)
	}
	task, _ := payload["task"].(map[string]any)
	if task["id"] != "t1" || task["title"] != "Task" {
		t.Fatalf("task payload = %#v", task)
	}
}

func TestNotificationDeliverySkipsDisabledCategory(t *testing.T) {
	syncNotificationDispatch(t)
	env := newStorageTestEnv(t)
	ntfy, requests := captureRequests(t)

	env.exec(`insert into user_notification_preference (id, user_id, ntfy_enabled, ntfy_server_url, ntfy_topic, task_comment_enabled)
		values ('np1','u2',1,$1,'topic',0)`, ntfy.URL)
	env.exec(`insert into user_notification_workspace_rule (id, user_id, workspace_id, is_active, ntfy_enabled)
		values ('r1','u2','w1',1,1)`)

	env.s.pushNotification(context.Background(), "u2", "task_comment", "", map[string]any{"taskTitle": "Task"}, "t1", "task")
	if got := requests(); len(got) != 0 {
		t.Fatalf("delivered %d requests for a muted category", len(got))
	}
}

func TestNotificationDeliveryEmailRequiresGlobalAndWorkspaceOptIn(t *testing.T) {
	syncNotificationDispatch(t)
	env := newStorageTestEnv(t)
	env.s.Cfg.SMTPHost = "smtp.example.com"

	var mu sync.Mutex
	var sent []string
	previousMailer := notificationMailer
	notificationMailer = func(_ *Server, to, subject, body string) error {
		mu.Lock()
		sent = append(sent, to+"|"+subject+"|"+body)
		mu.Unlock()
		return nil
	}
	t.Cleanup(func() { notificationMailer = previousMailer })

	env.exec(`insert into user_notification_preference (id, user_id, email_enabled) values ('np1','u2',1)`)
	env.exec(`insert into user_notification_workspace_rule (id, user_id, workspace_id, is_active, email_enabled)
		values ('r1','u2','w1',1,1)`)

	env.s.pushNotification(context.Background(), "u2", "task_assignee_changed", "You were assigned a task",
		map[string]any{"taskTitle": "Task"}, "t1", "task")
	mu.Lock()
	got := append([]string(nil), sent...)
	mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("sent %d emails, want 1", len(got))
	}
	if !strings.HasPrefix(got[0], "two@example.com|Task assigned to you|") || !strings.Contains(got[0], "You were assigned to Task.") {
		t.Fatalf("email = %q", got[0])
	}

	// The per-workspace rule is an additional gate.
	env.exec(`update user_notification_workspace_rule set email_enabled=0 where id='r1'`)
	env.s.pushNotification(context.Background(), "u2", "task_assignee_changed", "You were assigned a task",
		map[string]any{"taskTitle": "Task"}, "t1", "task")
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 1 {
		t.Fatalf("sent %d emails after workspace opt-out, want 1", len(sent))
	}
}

func TestDueDateRemindersFireOnce(t *testing.T) {
	syncNotificationDispatch(t)
	env := newStorageTestEnv(t)
	now := time.Now().UTC()

	env.exec(`insert into user_notification_preference (id, user_id, due_date_reminder_lead_time_minutes)
		values ('np1','u2',60)`)
	// Due 23.5 hours ago: the reminder target for a 60 minute lead is 30
	// minutes in the past and the due day has not ended yet. The task must
	// predate its reminder target, as a real task would.
	env.exec(`update task set assignee_id='u2', due_date=$1, created_at=$2 where id='t1'`,
		now.Add(-23*time.Hour-30*time.Minute), now.Add(-72*time.Hour))

	env.s.checkDueDateReminders(context.Background())

	var notifications int
	if err := env.db.Pool.QueryRow(context.Background(), `select count(*) from notification where user_id='u2' and type='due_date_reminder'`).Scan(&notifications); err != nil {
		t.Fatal(err)
	}
	if notifications != 1 {
		t.Fatalf("notifications = %d, want 1", notifications)
	}
	var sent int
	if err := env.db.Pool.QueryRow(context.Background(), `select count(*) from task_reminder_sent where task_id='t1' and reminder_type='configured_before'`).Scan(&sent); err != nil {
		t.Fatal(err)
	}
	if sent != 1 {
		t.Fatalf("task_reminder_sent rows = %d, want 1", sent)
	}

	// A second tick must not duplicate the reminder.
	env.s.checkDueDateReminders(context.Background())
	if err := env.db.Pool.QueryRow(context.Background(), `select count(*) from notification where user_id='u2' and type='due_date_reminder'`).Scan(&notifications); err != nil {
		t.Fatal(err)
	}
	if notifications != 1 {
		t.Fatalf("notifications after second tick = %d, want 1", notifications)
	}
}

func TestDueDateRemindersSkipFinalAndArchived(t *testing.T) {
	syncNotificationDispatch(t)
	env := newStorageTestEnv(t)
	now := time.Now().UTC()

	env.exec(`insert into user_notification_preference (id, user_id, due_date_reminder_lead_time_minutes)
		values ('np1','u2',60)`)
	env.exec(`insert into "column" (id, project_id, name, slug, position, is_final) values ('c1','p1','Done','done',0,1)`)
	env.exec(`update task set assignee_id='u2', due_date=$1, created_at=$2, status='done', column_id='c1' where id='t1'`,
		now.Add(-23*time.Hour-30*time.Minute), now.Add(-72*time.Hour))

	env.s.checkDueDateReminders(context.Background())
	var notifications int
	if err := env.db.Pool.QueryRow(context.Background(), `select count(*) from notification where user_id='u2'`).Scan(&notifications); err != nil {
		t.Fatal(err)
	}
	if notifications != 0 {
		t.Fatalf("notifications for a final task = %d, want 0", notifications)
	}

	// Reopen the task but archive its workspace: still no reminder.
	env.exec(`update task set status='to-do', column_id=null where id='t1'`)
	env.exec(`update workspace set archived_at=now() where id='w1'`)
	env.s.checkDueDateReminders(context.Background())
	if err := env.db.Pool.QueryRow(context.Background(), `select count(*) from notification where user_id='u2'`).Scan(&notifications); err != nil {
		t.Fatal(err)
	}
	if notifications != 0 {
		t.Fatalf("notifications for an archived workspace = %d, want 0", notifications)
	}
}

func TestReminderDueWindow(t *testing.T) {
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	task := reminderTask{due: now.Add(-23*time.Hour - 30*time.Minute), createdAt: now.Add(-48 * time.Hour)}

	if !reminderDue(now, task, 60, false) {
		t.Fatal("expected configured reminder to be due")
	}
	if reminderDue(now, task, 0, true) {
		t.Fatal("overdue must wait until the due day ends")
	}
	task.due = now.Add(-25 * time.Hour)
	if reminderDue(now, task, 60, false) {
		t.Fatal("configured reminder should not fire after the due day ended")
	}
	if !reminderDue(now, task, 0, true) {
		t.Fatal("expected overdue reminder to be due")
	}
	// Too early: target is still in the future.
	task.due = now.Add(-22 * time.Hour)
	if reminderDue(now, task, 60, false) {
		t.Fatal("reminder fired before its lead time")
	}
}

func TestValidateOutboundURL(t *testing.T) {
	if _, err := validateOutboundURL("https://example.com/hook"); err != nil {
		t.Fatalf("https URL rejected: %v", err)
	}
	for _, raw := range []string{"ftp://example.com", "file:///etc/passwd", "javascript:alert(1)", "http://", ""} {
		if _, err := validateOutboundURL(raw); err == nil {
			t.Fatalf("%q accepted, want rejection", raw)
		}
	}
}
