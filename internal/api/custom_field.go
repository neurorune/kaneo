package api

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/neurorune/kaneo/internal/httpx"
)

const customFieldCols = `id, project_id, name, type, required, default_value, options, position, hidden_options, created_at, updated_at`

var customFieldTypes = map[string]bool{
	"text": true, "number": true, "date": true, "dropdown": true, "boolean": true, "multiselect": true,
}

func isChoiceType(t string) bool { return t == "dropdown" || t == "multiselect" }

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

func normalizeOptions(options []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, option := range options {
		option = strings.TrimSpace(option)
		if option == "" || seen[option] {
			continue
		}
		seen[option] = true
		out = append(out, option)
	}
	return out
}

func optionsJSON(options []string) string {
	if options == nil {
		return "null"
	}
	raw, _ := json.Marshal(options)
	return string(raw)
}

// validateCustomFieldValue checks a stored value against its type and options.
func validateCustomFieldValue(fieldType, name, value string, options []string) error {
	switch fieldType {
	case "number":
		n, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
			return httpx.BadRequest(`Custom field "` + name + `" expects a finite number, got "` + value + `".`)
		}
	case "boolean":
		if value != "true" && value != "false" {
			return httpx.BadRequest(`Custom field "` + name + `" expects "true" or "false", got "` + value + `".`)
		}
	case "date":
		if _, err := httpx.ParseTime(value); err != nil {
			return httpx.BadRequest(`Custom field "` + name + `" expects a valid date, got "` + value + `".`)
		}
	case "dropdown":
		if !listContains(options, value) {
			return httpx.BadRequest(`Custom field "` + name + `" expects one of: ` + strings.Join(options, ", ") + `, got "` + value + `".`)
		}
	case "multiselect":
		var picked []string
		if err := json.Unmarshal([]byte(value), &picked); err != nil || len(picked) == 0 {
			return httpx.BadRequest(`Custom field "` + name + `" expects a JSON array of selected options.`)
		}
		for _, p := range picked {
			if !listContains(options, p) {
				return httpx.BadRequest(`Custom field "` + name + `" got an invalid option "` + p + `".`)
			}
		}
	}
	return nil
}

func emptyCustomValue(fieldType, value string) bool {
	if strings.TrimSpace(value) == "" {
		return true
	}
	if fieldType == "multiselect" {
		var picked []string
		if json.Unmarshal([]byte(value), &picked) == nil && len(picked) == 0 {
			return true
		}
	}
	return false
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

// fillCustomFieldDefault stores a definition's default on tasks that have no
// value yet.
func (s *Server) fillCustomFieldDefault(ctx context.Context, projectID, fieldID, value string) {
	tasks, _ := s.query(ctx, `select id from task where project_id=$1 and not exists (select 1 from custom_field_value v where v.task_id=task.id and v.field_id=$2)`, projectID, fieldID)
	for _, t := range tasks {
		_, _ = s.Pool.Exec(ctx, `insert into custom_field_value (id, task_id, field_id, value, created_at, updated_at)
			values($1,$2,$3,$4,now(),now()) on conflict do nothing`, newID(), str(t, "id"), fieldID, value)
	}
}

func (s *Server) handleCreateCustomField(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var body struct {
		ProjectID    string   `json:"projectId"`
		Name         string   `json:"name"`
		Type         string   `json:"type"`
		Required     bool     `json:"required"`
		DefaultValue *string  `json:"defaultValue"`
		Options      []string `json:"options"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.requireProjectPerm(r.Context(), body.ProjectID, u.ID, "project", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		httpx.WriteError(w, httpx.BadRequest("Name cannot be empty"))
		return
	}
	typ := body.Type
	if !customFieldTypes[typ] {
		httpx.WriteError(w, httpx.BadRequest("Invalid custom field type"))
		return
	}
	var options []string
	if isChoiceType(typ) {
		options = normalizeOptions(body.Options)
		if typ == "dropdown" && len(options) < 1 {
			httpx.WriteError(w, httpx.BadRequest("Dropdown fields must have at least one option"))
			return
		}
		if typ == "multiselect" && len(options) < 2 {
			httpx.WriteError(w, httpx.BadRequest("Multiselect fields must have at least 2 options"))
			return
		}
	}
	var defaultValue *string
	if body.DefaultValue != nil && strings.TrimSpace(*body.DefaultValue) != "" {
		v := *body.DefaultValue
		if typ != "text" {
			v = strings.TrimSpace(v)
		}
		if err := validateCustomFieldValue(typ, name, v, options); err != nil {
			httpx.WriteError(w, err)
			return
		}
		defaultValue = &v
	}
	if body.Required && defaultValue == nil {
		httpx.WriteError(w, httpx.BadRequest("Required fields must have a default value"))
		return
	}
	var pos int
	_ = s.Pool.QueryRow(r.Context(), `select coalesce(max(position),0)+1 from custom_field_definition where project_id=$1`, body.ProjectID).Scan(&pos)
	id := newID()
	var opts any
	if isChoiceType(typ) {
		opts = optionsJSON(options)
	}
	_, err := s.Pool.Exec(r.Context(), `insert into custom_field_definition (id, project_id, name, type, required, default_value, options, position, hidden_options, created_at, updated_at)
		values($1,$2,$3,$4,$5,$6,$7,$8,'[]',now(),now())`,
		id, body.ProjectID, name, typ, body.Required, defaultValue, opts, pos)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not create custom field"))
		return
	}
	if defaultValue != nil {
		s.fillCustomFieldDefault(r.Context(), body.ProjectID, id, *defaultValue)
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
	if err := s.requireProjectPerm(r.Context(), projectID, u.ID, "project", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		Name          *string   `json:"name"`
		Type          *string   `json:"type"`
		Required      *bool     `json:"required"`
		DefaultValue  *string   `json:"defaultValue"`
		Options       *[]string `json:"options"`
		HiddenOptions *[]string `json:"hiddenOptions"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	oldType := str(row, "type")
	newType := oldType
	if body.Type != nil {
		if !customFieldTypes[*body.Type] {
			httpx.WriteError(w, httpx.BadRequest("Invalid custom field type"))
			return
		}
		if *body.Type != oldType {
			if !(isChoiceType(*body.Type) && isChoiceType(oldType)) {
				httpx.WriteError(w, httpx.BadRequest("Only dropdown and multiselect can switch between each other"))
				return
			}
			if *body.Type == "dropdown" {
				var multi int
				_ = s.Pool.QueryRow(r.Context(), `select count(*) from custom_field_value where field_id=$1 and value like '[%' and json_array_length(value)>1`, id).Scan(&multi)
				if multi > 0 {
					httpx.WriteError(w, httpx.BadRequest("A task has more than one option picked; cannot switch to dropdown"))
					return
				}
			}
		}
		newType = *body.Type
	}
	options := jsonStringList(row["options"])
	if body.Options != nil {
		options = normalizeOptions(*body.Options)
	} else if !isChoiceType(newType) {
		options = nil
	}
	if isChoiceType(newType) {
		if newType == "dropdown" && len(options) < 1 {
			httpx.WriteError(w, httpx.BadRequest("Dropdown fields must have at least one option"))
			return
		}
		if newType == "multiselect" && len(options) < 2 {
			httpx.WriteError(w, httpx.BadRequest("Multiselect fields must have at least 2 options"))
			return
		}
	}
	hidden := jsonStringList(row["hiddenOptions"])
	if body.HiddenOptions != nil {
		hidden = []string{}
		for _, h := range *body.HiddenOptions {
			if listContains(options, h) {
				hidden = append(hidden, h)
			}
		}
	} else {
		kept := []string{}
		for _, h := range hidden {
			if listContains(options, h) {
				kept = append(kept, h)
			}
		}
		hidden = kept
	}
	required := boolean(row, "required")
	if body.Required != nil {
		required = *body.Required
	}
	defaultValue := row["defaultValue"]
	if body.DefaultValue != nil {
		if strings.TrimSpace(*body.DefaultValue) == "" {
			defaultValue = nil
		} else {
			defaultValue = strings.TrimSpace(*body.DefaultValue)
		}
	}
	if required {
		if dv, ok := defaultValue.(string); !ok || emptyCustomValue(newType, dv) {
			httpx.WriteError(w, httpx.BadRequest("Required fields must have a default value"))
			return
		}
	}
	if dv, ok := defaultValue.(string); ok && !emptyCustomValue(newType, dv) {
		if err := validateCustomFieldValue(newType, str(row, "name"), dv, options); err != nil {
			httpx.WriteError(w, err)
			return
		}
		for _, choice := range choiceValues(newType, dv) {
			if listContains(hidden, choice) {
				httpx.WriteError(w, httpx.BadRequest("The default can't be a hidden option"))
				return
			}
		}
	}
	if isChoiceType(newType) && isChoiceType(oldType) && newType != oldType {
		// Convert stored dropdown values to one-element arrays and back.
		if newType == "multiselect" {
			_, _ = s.Pool.Exec(r.Context(), `update custom_field_value set value=json_array(value) where field_id=$1 and value is not null and value<>'' and value not like '[%'`, id)
		} else {
			_, _ = s.Pool.Exec(r.Context(), `update custom_field_value set value=json_extract(value,'$[0]') where field_id=$1 and value like '[%'`, id)
		}
	}
	_, err = s.Pool.Exec(r.Context(), `update custom_field_definition set name=coalesce($2,name), type=$3,
		required=$4, default_value=$5, options=$6, hidden_options=$7, updated_at=now() where id=$1`,
		id, body.Name, newType, required, defaultValue, optionsJSONOrNull(newType, options), optionsJSON(hidden))
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not update custom field"))
		return
	}
	if dv, ok := defaultValue.(string); ok && dv != "" {
		s.fillCustomFieldDefault(r.Context(), projectID, id, dv)
	}
	fresh, _ := s.queryOne(r.Context(), `select `+customFieldCols+` from custom_field_definition where id=$1`, id)
	s.publishProject("", projectID, "PROJECT_UPDATED", nil)
	httpx.WriteJSON(w, 200, customFieldJSON(fresh))
}

func optionsJSONOrNull(fieldType string, options []string) any {
	if !isChoiceType(fieldType) {
		return nil
	}
	return optionsJSON(options)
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
	if err := s.requireProjectPerm(r.Context(), projectID, u.ID, "project", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `delete from custom_field_value where field_id=$1`, id)
	_, _ = s.Pool.Exec(r.Context(), `delete from custom_field_definition where id=$1`, id)
	s.publishProject("", projectID, "PROJECT_UPDATED", nil)
	httpx.WriteJSON(w, 200, customFieldJSON(row))
}

func (s *Server) handleReorderCustomFields(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if err := s.requireProjectPerm(r.Context(), projectID, u.ID, "project", "update"); err != nil {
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
		res, err := s.Pool.Exec(r.Context(), `update custom_field_definition set position=$2, updated_at=now() where id=$1 and project_id=$3`, f.ID, f.Position, projectID)
		if err != nil || res.RowsAffected() == 0 {
			httpx.WriteError(w, httpx.BadRequest("Custom field "+f.ID+" does not belong to this project"))
			return
		}
	}
	rows, _ := s.query(r.Context(), `select `+customFieldCols+` from custom_field_definition where project_id=$1 order by position`, projectID)
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, customFieldJSON(row))
	}
	s.publishProject("", projectID, "PROJECT_UPDATED", nil)
	httpx.WriteJSON(w, 200, out)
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
	ctx := r.Context()
	projectID, err := s.projectOfTask(ctx, body.TaskID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.requireProjectPerm(ctx, projectID, u.ID, "task", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	field, err := s.queryOne(ctx, `select * from custom_field_definition where id=$1`, body.FieldID)
	if err != nil || str(field, "projectId") != projectID {
		httpx.WriteError(w, httpx.NotFound("Custom field not found"))
		return
	}
	fieldType := str(field, "type")
	name := str(field, "name")
	options := jsonStringList(field["options"])
	value := ""
	if body.Value != nil {
		value = strings.TrimSpace(*body.Value)
	}
	if boolean(field, "required") && emptyCustomValue(fieldType, value) {
		httpx.WriteError(w, httpx.BadRequest("This custom field is required"))
		return
	}
	if value != "" {
		if err := validateCustomFieldValue(fieldType, name, value, options); err != nil {
			httpx.WriteError(w, err)
			return
		}
	}
	// Hidden options stay on tasks that already use them but cannot be newly picked.
	hidden := jsonStringList(field["hiddenOptions"])
	if isChoiceType(fieldType) && len(hidden) > 0 {
		current, _ := s.queryOne(ctx, `select value from custom_field_value where task_id=$1 and field_id=$2`, body.TaskID, body.FieldID)
		kept := map[string]bool{}
		for _, v := range choiceValues(fieldType, str(current, "value")) {
			kept[v] = true
		}
		for _, v := range choiceValues(fieldType, value) {
			if listContains(hidden, v) && !kept[v] {
				httpx.WriteError(w, httpx.BadRequest("Hidden options can't be selected"))
				return
			}
		}
	}
	id := newID()
	err = s.Pool.QueryRow(ctx, `insert into custom_field_value (id, task_id, field_id, value, created_at, updated_at)
		values($1,$2,$3,$4,now(),now())
		on conflict (task_id, field_id) do update set value=excluded.value, updated_at=now()
		returning id`, id, body.TaskID, body.FieldID, value).Scan(&id)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not save custom field value"))
		return
	}
	s.publishProjectTask(projectID, body.TaskID, "TASK_UPDATED", "")
	httpx.WriteJSON(w, 200, map[string]any{"id": id, "taskId": body.TaskID, "fieldId": body.FieldID, "value": value})
}

func choiceValues(fieldType, value string) []string {
	if value == "" {
		return nil
	}
	if fieldType == "dropdown" {
		return []string{value}
	}
	var picked []string
	_ = json.Unmarshal([]byte(value), &picked)
	return picked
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
	fields, err := s.query(r.Context(), `select id, name, type from custom_field_definition where project_id=$1 order by position`, projectID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(fields))
	for _, f := range fields {
		rows, _ := s.query(r.Context(), `select distinct v.value from custom_field_value v join task t on t.id=v.task_id
			where v.field_id=$1 and t.project_id=$2 and v.value is not null and v.value<>'' order by v.value`, str(f, "id"), projectID)
		values := make([]string, 0, len(rows))
		for _, row := range rows {
			values = append(values, str(row, "value"))
		}
		out = append(out, map[string]any{
			"fieldId":   f["id"],
			"fieldName": f["name"],
			"fieldType": f["type"],
			"values":    values,
		})
	}
	httpx.WriteJSON(w, 200, out)
}
