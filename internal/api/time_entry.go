package api

import (
	"net/http"
	"time"

	"github.com/neurorune/kaneo/internal/httpx"
)

const timeEntryCols = `e.id, e.task_id, e.user_id, e.description, e.start_time, e.end_time, e.duration, e.created_at, e.updated_at`

const maxDurationSeconds = 2_147_483_647

func timeEntryJSON(row map[string]any, withUser bool) map[string]any {
	if row == nil {
		return nil
	}
	out := map[string]any{
		"id":          row["id"],
		"taskId":      row["taskId"],
		"userId":      row["userId"],
		"description": row["description"],
		"startTime":   row["startTime"],
		"endTime":     row["endTime"],
		"duration":    row["duration"],
		"createdAt":   row["createdAt"],
		"updatedAt":   row["updatedAt"],
	}
	if withUser {
		out["userName"] = row["userName"]
	}
	return out
}

// resolveDuration mirrors upstream: a running entry has a null duration, an
// inverted range is rejected, and huge ranges are refused.
func resolveDuration(start time.Time, end *time.Time) (*int, error) {
	if end == nil {
		return nil, nil
	}
	if start.After(*end) {
		return nil, httpx.BadRequest("Start time cannot be after end time. Please adjust the time range.")
	}
	d := int(end.Sub(start).Seconds())
	if d > maxDurationSeconds {
		return nil, httpx.BadRequest("The time range is too long to record.")
	}
	return &d, nil
}

// timeEntryAccess enforces project access plus the task permission the
// upstream route needs: task:read for reads, task:update for writes.
func (s *Server) timeEntryAccess(w http.ResponseWriter, r *http.Request, taskID, action string) (string, bool) {
	u := userFrom(r.Context())
	projectID, err := s.projectOfTask(r.Context(), taskID)
	if err != nil {
		httpx.WriteError(w, err)
		return "", false
	}
	if err := s.requireProjectPerm(r.Context(), projectID, u.ID, "task", action); err != nil {
		httpx.WriteError(w, err)
		return "", false
	}
	return projectID, true
}

func (s *Server) handleCreateTimeEntry(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var body struct {
		TaskID      string  `json:"taskId"`
		Description *string `json:"description"`
		StartTime   string  `json:"startTime"`
		EndTime     *string `json:"endTime"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	projectID, ok := s.timeEntryAccess(w, r, body.TaskID, "update")
	if !ok {
		return
	}
	start, err := httpx.ParseTime(body.StartTime)
	if err != nil || start == nil {
		httpx.WriteError(w, httpx.BadRequest("Invalid startTime"))
		return
	}
	var end *time.Time
	if body.EndTime != nil && *body.EndTime != "" {
		end, err = httpx.ParseTime(*body.EndTime)
		if err != nil || end == nil {
			httpx.WriteError(w, httpx.BadRequest("Invalid endTime"))
			return
		}
	}
	duration, err := resolveDuration(*start, end)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	description := ""
	if body.Description != nil {
		description = *body.Description
	}
	id := newID()
	_, err = s.Pool.Exec(r.Context(), `insert into time_entry (id, task_id, user_id, description, start_time, end_time, duration, created_at, updated_at)
		values($1,$2,$3,$4,$5,$6,$7,now(),now())`, id, body.TaskID, u.ID, description, start, end, duration)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not create time entry"))
		return
	}
	row, _ := s.queryOne(r.Context(), `select `+timeEntryCols+` from time_entry e where e.id=$1`, id)
	s.publishProjectTask(projectID, body.TaskID, "TASK_UPDATED", "")
	httpx.WriteJSON(w, 200, timeEntryJSON(row, false))
}

func (s *Server) handleGetTimeEntry(w http.ResponseWriter, r *http.Request) {
	id := param(r, "id")
	row, err := s.queryOne(r.Context(), `select `+timeEntryCols+` from time_entry e where e.id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Time entry not found"))
		return
	}
	if _, ok := s.timeEntryAccess(w, r, str(row, "taskId"), "read"); !ok {
		return
	}
	httpx.WriteJSON(w, 200, timeEntryJSON(row, false))
}

func (s *Server) handleListTimeEntries(w http.ResponseWriter, r *http.Request) {
	taskID := param(r, "taskId")
	if _, ok := s.timeEntryAccess(w, r, taskID, "read"); !ok {
		return
	}
	rows, err := s.query(r.Context(), `select `+timeEntryCols+`, u.name as user_name from time_entry e
		left join "user" u on u.id=e.user_id where e.task_id=$1 order by e.start_time`, taskID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, timeEntryJSON(row, true))
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleUpdateTimeEntry(w http.ResponseWriter, r *http.Request) {
	id := param(r, "id")
	row, err := s.queryOne(r.Context(), `select * from time_entry where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Time entry not found"))
		return
	}
	projectID, ok := s.timeEntryAccess(w, r, str(row, "taskId"), "update")
	if !ok {
		return
	}
	var body struct {
		StartTime   string  `json:"startTime"`
		EndTime     *string `json:"endTime"`
		Description *string `json:"description"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	start, err := httpx.ParseTime(body.StartTime)
	if err != nil || start == nil {
		httpx.WriteError(w, httpx.BadRequest("Invalid startTime"))
		return
	}
	// Omitting endTime keeps the stored one, so editing a description does not
	// silently stop a running timer.
	end := timeValue(row, "endTime")
	if body.EndTime != nil {
		if *body.EndTime == "" {
			end = nil
		} else {
			end, err = httpx.ParseTime(*body.EndTime)
			if err != nil || end == nil {
				httpx.WriteError(w, httpx.BadRequest("Invalid endTime"))
				return
			}
		}
	}
	duration, err := resolveDuration(*start, end)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, err = s.Pool.Exec(r.Context(), `update time_entry set start_time=$2, end_time=$3, description=coalesce($4,description), duration=$5, updated_at=now() where id=$1`,
		id, start, end, body.Description, duration)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not update time entry"))
		return
	}
	fresh, _ := s.queryOne(r.Context(), `select `+timeEntryCols+` from time_entry e where e.id=$1`, id)
	s.publishProjectTask(projectID, str(row, "taskId"), "TASK_UPDATED", "")
	httpx.WriteJSON(w, 200, timeEntryJSON(fresh, false))
}

func (s *Server) handleDeleteTimeEntry(w http.ResponseWriter, r *http.Request) {
	id := param(r, "id")
	row, err := s.queryOne(r.Context(), `select * from time_entry where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Time entry not found"))
		return
	}
	projectID, ok := s.timeEntryAccess(w, r, str(row, "taskId"), "update")
	if !ok {
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `delete from time_entry where id=$1`, id)
	s.publishProjectTask(projectID, str(row, "taskId"), "TASK_UPDATED", "")
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}
