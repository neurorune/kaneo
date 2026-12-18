package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/neurorune/kaneo/internal/httpx"
)

const customFieldCols = `id, project_id, name, type, required, default_value, options, position, hidden_options, created_at, updated_at`

func customFieldJSON(row map[string]any) map[string]any {
	if row == nil {
		return nil
	}
	var options, hidden any
	if raw, ok := row["options"].(json.RawMessage); ok {
		_ = json.Unmarshal(raw, &options)
	} else {
		options = row["options"]
	}
	if raw, ok := row["hiddenOptions"].(json.RawMessage); ok {
		_ = json.Unmarshal(raw, &hidden)
	} else {
		hidden = row["hiddenOptions"]
	}
	if hidden == nil {
		hidden = []any{}
	}
	return map[string]any{
		"id":            row["id"],
		"projectId":     row["projectId"],
		"name":          row["name"],
		"type":          row["type"],
		"required":      row["required"],
		"defaultValue":  row["defaultValue"],
		"options":       options,
		"hiddenOptions": hidden,
		"position":      row["position"],
		"createdAt":     row["createdAt"],
		"updatedAt":     row["updatedAt"],
	}
}

func (s *Server) handleListCustomFields(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	rows, err := s.query(r.Context(), `select `+customFieldCols+` from custom_field_definition where project_id=$1 order by position, created_at`, projectID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, customFieldJSON(row))
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleCreateCustomField(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var body struct {
		ProjectID    string          `json:"projectId"`
		Name         string          `json:"name"`
		Type         string          `json:"type"`
		Required     bool            `json:"required"`
		DefaultValue *string         `json:"defaultValue"`
		Options      json.RawMessage `json:"options"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.projectAccessAllowed(r.Context(), body.ProjectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		httpx.WriteError(w, httpx.BadRequest("Name is required"))
		return
	}
	typ := body.Type
	if typ == "" {
		typ = "text"
	}
	var pos int
	_ = s.Pool.QueryRow(r.Context(), `select coalesce(max(position),-1)+1 from custom_field_definition where project_id=$1`, body.ProjectID).Scan(&pos)
	id := newID()
	options := "null"
	if len(body.Options) > 0 {
		options = string(body.Options)
	}
	_, err := s.Pool.Exec(r.Context(), `insert into custom_field_definition (id, project_id, name, type, required, default_value, options, position, hidden_options, created_at, updated_at)
		values($1,$2,$3,$4,$5,$6,$7,$8,'[]',now(),now())`,
		id, body.ProjectID, name, typ, body.Required, body.DefaultValue, options, pos)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not create custom field"))
		return
	}
	row, _ := s.queryOne(r.Context(), `select `+customFieldCols+` from custom_field_definition where id=$1`, id)
	s.publishProject("", body.ProjectID, "PROJECT_UPDATED", nil)
	httpx.WriteJSON(w, 200, customFieldJSON(row))
}

func (s *Server) handleUpdateCustomField(w http.ResponseWriter, r *http.Request) {
	id := param(r, "id")
	row, err := s.queryOne(r.Context(), `select * from custom_field_definition where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Custom field not found"))
		return
	}
	u := userFrom(r.Context())
	projectID := str(row, "projectId")
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		Name          *string         `json:"name"`
		Type          *string         `json:"type"`
		Required      *bool           `json:"required"`
		DefaultValue  *string         `json:"defaultValue"`
		Options       json.RawMessage `json:"options"`
		HiddenOptions json.RawMessage `json:"hiddenOptions"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	options := str(row, "options")
	if len(body.Options) > 0 {
		options = string(body.Options)
	}
	hidden := str(row, "hiddenOptions")
	if len(body.HiddenOptions) > 0 {
		hidden = string(body.HiddenOptions)
	}
	_, err = s.Pool.Exec(r.Context(), `update custom_field_definition set name=coalesce($2,name), type=coalesce($3,type),
		required=coalesce($4,required), default_value=$5, options=$6, hidden_options=$7, updated_at=now() where id=$1`,
		id, body.Name, body.Type, body.Required, body.DefaultValue, options, hidden)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not update custom field"))
		return
	}
	fresh, _ := s.queryOne(r.Context(), `select `+customFieldCols+` from custom_field_definition where id=$1`, id)
	s.publishProject("", projectID, "PROJECT_UPDATED", nil)
	httpx.WriteJSON(w, 200, customFieldJSON(fresh))
}

func (s *Server) handleDeleteCustomField(w http.ResponseWriter, r *http.Request) {
	id := param(r, "id")
	row, err := s.queryOne(r.Context(), `select * from custom_field_definition where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Custom field not found"))
		return
	}
	u := userFrom(r.Context())
	projectID := str(row, "projectId")
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `delete from custom_field_value where field_id=$1`, id)
	_, _ = s.Pool.Exec(r.Context(), `delete from custom_field_definition where id=$1`, id)
	s.publishProject("", projectID, "PROJECT_UPDATED", nil)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleReorderCustomFields(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		Fields []struct {
			ID       string `json:"id"`
			Position int    `json:"position"`
		} `json:"fields"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	for _, f := range body.Fields {
		_, _ = s.Pool.Exec(r.Context(), `update custom_field_definition set position=$2, updated_at=now() where id=$1 and project_id=$3`, f.ID, f.Position, projectID)
	}
	s.publishProject("", projectID, "PROJECT_UPDATED", nil)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleSetCustomFieldValue(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var body struct {
		TaskID  string  `json:"taskId"`
		FieldID string  `json:"fieldId"`
		Value   *string `json:"value"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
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
	err = s.Pool.QueryRow(r.Context(), `insert into custom_field_value (id, task_id, field_id, value, created_at, updated_at)
		values($1,$2,$3,$4,now(),now())
		on conflict (task_id, field_id) do update set value=excluded.value, updated_at=now()
		returning id`, id, body.TaskID, body.FieldID, body.Value).Scan(&id)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not save custom field value"))
		return
	}
	s.publishProjectTask(projectID, body.TaskID, "TASK_UPDATED", "")
	httpx.WriteJSON(w, 200, map[string]any{"id": id, "taskId": body.TaskID, "fieldId": body.FieldID, "value": body.Value})
}

func (s *Server) customFieldValues(r *http.Request, where string, args ...any) ([]map[string]any, error) {
	rows, err := s.query(r.Context(), `select v.id, v.task_id, v.field_id, v.value, d.name as field_name, d.position as field_position,
		d.type as field_type, d.options as field_options
		from custom_field_value v join custom_field_definition d on d.id=v.field_id where `+where+` order by d.position, d.created_at`, args...)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		var options any
		if raw, ok := row["fieldOptions"].(json.RawMessage); ok {
			_ = json.Unmarshal(raw, &options)
		}
		out = append(out, map[string]any{
			"id":            row["id"],
			"taskId":        row["taskId"],
			"fieldId":       row["fieldId"],
			"value":         row["value"],
			"fieldName":     row["fieldName"],
			"fieldPosition": row["fieldPosition"],
			"fieldType":     row["fieldType"],
			"fieldOptions":  options,
		})
	}
	return out, nil
}

func (s *Server) handleTaskCustomFieldValues(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	taskID := param(r, "taskId")
	projectID, err := s.projectOfTask(r.Context(), taskID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	out, err := s.customFieldValues(r, "v.task_id=$1", taskID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleProjectCustomFieldValues(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	out, err := s.customFieldValues(r, `v.task_id in (select id from task where project_id=$1)`, projectID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleCustomFieldFilterValues(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	rows, err := s.query(r.Context(), `select d.id as field_id, d.name as field_name, d.type as field_type,
		coalesce((select json_group_array(distinct v.value order by v.value) from custom_field_value v join task t on t.id=v.task_id
			where v.field_id=d.id and t.project_id=$1 and v.value is not null), '[]') as "values"
		from custom_field_definition d where d.project_id=$1 order by d.position`, projectID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		var vals []string
		if raw, ok := row["values"].(json.RawMessage); ok {
			_ = json.Unmarshal(raw, &vals)
		}
		out = append(out, map[string]any{
			"fieldId":   row["fieldId"],
			"fieldName": row["fieldName"],
			"fieldType": row["fieldType"],
			"values":    vals,
		})
	}
	httpx.WriteJSON(w, 200, out)
}
