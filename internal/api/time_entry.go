package api

import (
	"net/http"
	"time"

	"github.com/neurorune/kaneo/internal/httpx"
)

const timeEntryCols = `e.id, e.task_id, e.user_id, e.description, e.start_time, e.end_time, e.duration, e.created_at, e.updated_at`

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

func (s *Server) timeEntryAccess(w http.ResponseWriter, r *http.Request, taskID string) (string, bool) {
	u := userFrom(r.Context())
	projectID, err := s.projectOfTask(r.Context(), taskID)
	if err != nil {
		httpx.WriteError(w, err)
		return "", false
	}
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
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
	projectID, ok := s.timeEntryAccess(w, r, body.TaskID)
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
		end, _ = httpx.ParseTime(*body.EndTime)
	}
	duration := 0
	if end != nil {
		duration = int(end.Sub(*start).Seconds())
		if duration < 0 {
			duration = 0
		}
	}
	id := newID()
	_, err = s.Pool.Exec(r.Context(), `insert into time_entry (id, task_id, user_id, description, start_time, end_time, duration, created_at, updated_at)
		values($1,$2,$3,$4,$5,$6,$7,now(),now())`, id, body.TaskID, u.ID, body.Description, start, end, duration)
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
	if _, ok := s.timeEntryAccess(w, r, str(row, "taskId")); !ok {
		return
	}
	httpx.WriteJSON(w, 200, timeEntryJSON(row, false))
}

func (s *Server) handleListTimeEntries(w http.ResponseWriter, r *http.Request) {
	taskID := param(r, "taskId")
	if _, ok := s.timeEntryAccess(w, r, taskID); !ok {
		return
	}
	rows, err := s.query(r.Context(), `select `+timeEntryCols+`, u.name as user_name from time_entry e
		left join "user" u on u.id=e.user_id where e.task_id=$1 order by e.start_time desc`, taskID)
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
	u := userFrom(r.Context())
	id := param(r, "id")
	row, err := s.queryOne(r.Context(), `select * from time_entry where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Time entry not found"))
		return
	}
	projectID, ok := s.timeEntryAccess(w, r, str(row, "taskId"))
	if !ok {
		return
	}
	if str(row, "userId") != u.ID {
		httpx.WriteError(w, httpx.Forbidden("You can only edit your own time entries"))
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
	var end *time.Time
	if body.EndTime != nil && *body.EndTime != "" {
		end, _ = httpx.ParseTime(*body.EndTime)
	}
	duration := 0
	if end != nil {
		duration = int(end.Sub(*start).Seconds())
		if duration < 0 {
			duration = 0
		}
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
	u := userFrom(r.Context())
	id := param(r, "id")
	row, err := s.queryOne(r.Context(), `select * from time_entry where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Time entry not found"))
		return
	}
	projectID, ok := s.timeEntryAccess(w, r, str(row, "taskId"))
	if !ok {
		return
	}
	if str(row, "userId") != u.ID {
		httpx.WriteError(w, httpx.Forbidden("You can only delete your own time entries"))
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `delete from time_entry where id=$1`, id)
	s.publishProjectTask(projectID, str(row, "taskId"), "TASK_UPDATED", "")
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}
