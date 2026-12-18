package api

import (
	"context"
	"log"
	"os"
	"sync"
	"time"
)

// Due-date reminders. One ticker per Server scans assigned tasks whose due date
// enters the user's lead-time window (or passes it), claims a row in
// task_reminder_sent to guarantee at-most-once delivery, and creates the
// in-app notification that also fans out to outbound channels.

const (
	reminderTickInterval = time.Minute
	// A due date is a calendar day, so reminders count back from the end of
	// that day (upstream DUE_DATE_DURATION_MS).
	reminderDueDay = 24 * time.Hour
	// Reminder jobs run in a 24 hour catch-up window so a restart does not
	// lose reminders, while stale tasks do not notify forever.
	reminderWindow = 24 * time.Hour
)

// reminderSchedulers keeps one sync.Once per Server without adding fields to
// the shared Server struct.
var reminderSchedulers sync.Map // map[*Server]*sync.Once

// StartNotificationScheduler launches the due-date reminder loop once per
// Server. It returns immediately; the loop stops when ctx is canceled.
// KANEO_DISABLE_SCHEDULER=1 disables it (used by tests and local tooling).
func (s *Server) StartNotificationScheduler(ctx context.Context) {
	if os.Getenv("KANEO_DISABLE_SCHEDULER") == "1" {
		return
	}
	once, _ := reminderSchedulers.LoadOrStore(s, &sync.Once{})
	once.(*sync.Once).Do(func() {
		go s.runNotificationScheduler(ctx)
	})
}

func (s *Server) runNotificationScheduler(ctx context.Context) {
	s.checkDueDateReminders(ctx)
	ticker := time.NewTicker(reminderTickInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.checkDueDateReminders(ctx)
		}
	}
}

// reminderTask is one assigned, open task with a due date.
type reminderTask struct {
	id        string
	title     string
	userID    string
	projectID string
	due       time.Time
	createdAt time.Time
	leadTime  int
}

// checkDueDateReminders processes both reminder kinds once. Exported errors are
// swallowed per task so one bad row cannot stop the batch.
func (s *Server) checkDueDateReminders(ctx context.Context) {
	now := time.Now().UTC()
	// Broad SQL window: lead times are capped at 30 days and the catch-up
	// window is a day on either side of the due day.
	rows, err := s.query(ctx, `select t.id, t.title, t.assignee_id, t.due_date, t.project_id, t.created_at,
			coalesce(up.due_date_reminder_lead_time_minutes, 1440) as lead_time
		from task t
		join project p on p.id=t.project_id
		join workspace w on w.id=p.workspace_id
		left join user_notification_preference up on up.user_id=t.assignee_id
		where t.assignee_id is not null and t.due_date is not null
			and t.status <> 'archived'
			and w.archived_at is null
			and exists (select 1 from workspace_member m where m.workspace_id=p.workspace_id and m.user_id=t.assignee_id)
			and not coalesce(
				(select c.is_final from "column" c where c.id=t.column_id and c.project_id=t.project_id),
				exists (select 1 from "column" c where c.project_id=t.project_id and c.slug=t.status and c.is_final),
				0)
			and (up.id is null or up.due_date_reminder_enabled = 1)
			and t.due_date >= $1 and t.due_date <= $2`,
		now.Add(-48*time.Hour), now.Add(30*24*time.Hour))
	if err != nil {
		log.Printf("due-date reminders: query failed")
		return
	}
	for _, row := range rows {
		task := reminderTask{
			id:        str(row, "id"),
			title:     str(row, "title"),
			userID:    str(row, "assigneeId"),
			projectID: str(row, "projectId"),
			leadTime:  numDefault(row, "leadTime", 1440),
		}
		if task.userID == "" {
			continue
		}
		if due := timeValue(row, "dueDate"); due != nil {
			task.due = due.UTC()
		} else if parsed, ok := parseReminderTime(str(row, "dueDate")); ok {
			task.due = parsed
		} else {
			continue
		}
		if created := timeValue(row, "createdAt"); created != nil {
			task.createdAt = created.UTC()
		}
		if task.leadTime < 0 {
			task.leadTime = 0
		}
		if reminderDue(now, task, task.leadTime, false) {
			s.processReminder(ctx, task, "configured_before", "due_date_reminder", now)
		}
		if reminderDue(now, task, 0, true) {
			s.processReminder(ctx, task, "overdue", "task_overdue", now)
		}
	}
}

// reminderDue applies upstream's window: a reminder becomes eligible leadTime
// before the end of the due day and stays eligible for one day. Overdue uses a
// zero lead time and only fires after the due day ends.
func reminderDue(now time.Time, task reminderTask, leadTime int, overdue bool) bool {
	if task.due.IsZero() {
		return false
	}
	if overdue {
		leadTime = 0
	}
	target := task.due.Add(reminderDueDay).Add(-time.Duration(leadTime) * time.Minute)
	elapsed := now.Sub(target)
	if elapsed < 0 || elapsed > reminderWindow {
		return false
	}
	// A task created after the reminder target should not immediately remind.
	if !task.createdAt.IsZero() && task.createdAt.After(target) {
		return false
	}
	if leadTime != 0 && !now.Before(task.due.Add(reminderDueDay)) {
		return false
	}
	return true
}

// parseReminderTime accepts the timestamp shapes SQLite stores for due_date.
func parseReminderTime(raw string) (time.Time, bool) {
	if raw == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05.999999999Z07:00",
		"2006-01-02T15:04:05.999999999Z07:00",
		time.RFC3339Nano,
		"2006-01-02",
	} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// processReminder claims the (task, reminder type) pair before creating the
// notification, so concurrent ticks or multiple instances cannot duplicate it.
func (s *Server) processReminder(ctx context.Context, task reminderTask, reminderType, notificationType string, now time.Time) {
	tag, err := s.Pool.Exec(ctx, `insert into task_reminder_sent (id, task_id, reminder_type, created_at, updated_at)
		values($1,$2,$3,now(),now()) on conflict (task_id, reminder_type) do nothing`,
		newID(), task.id, reminderType)
	if err != nil || tag.RowsAffected() == 0 {
		return
	}
	remaining := 0
	if reminderType != "overdue" {
		remaining = int(task.due.Add(reminderDueDay).Sub(now).Minutes())
		if remaining < 0 {
			remaining = 0
		}
	}
	eventData := map[string]any{
		"taskTitle":       task.title,
		"reminderType":    reminderType,
		"leadTimeMinutes": remaining,
		"dueDate":         task.due.Format(time.RFC3339),
	}
	if !s.pushNotificationResult(ctx, task.userID, notificationType, "", eventData, task.id, "task") {
		// Preference suppressed the notification: release the claim so it can
		// be retried if the recipient re-enables the category.
		_, _ = s.Pool.Exec(ctx, `delete from task_reminder_sent where task_id=$1 and reminder_type=$2`, task.id, reminderType)
	}
}
