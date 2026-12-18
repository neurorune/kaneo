package api

import (
	"net/http"

	"github.com/neurorune/kaneo/internal/httpx"
)

// workflowEventTypes mirrors the upstream rule schema. Tangled only emits
// branch pushes, so it cannot be configured for pull request or issue events.
var workflowEventTypes = map[string]bool{
	"branch_push":    true,
	"pr_opened":      true,
	"pr_merged":      true,
	"issue_opened":   true,
	"issue_closed":   true,
	"issue_reopened": true,
}

const workflowRuleCols = `id, project_id, integration_type, event_type, column_id, created_at, updated_at`

func (s *Server) handleListWorkflowRules(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	// A rule outlives a deleted column in upstream's left join; keep it visible
	// so the settings UI can show and repair it.
	rows, err := s.query(r.Context(), `select w.id, w.project_id, w.integration_type, w.event_type, w.column_id,
		c.name as column_name, c.slug as column_slug, w.created_at, w.updated_at
		from workflow_rule w left join "column" c on c.id=w.column_id where w.project_id=$1 order by w.created_at`, projectID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, 200, obj(rows))
}

func (s *Server) handleUpsertWorkflowRule(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if err := s.requireProjectPerm(r.Context(), projectID, u.ID, "project", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		IntegrationType string `json:"integrationType"`
		EventType       string `json:"eventType"`
		ColumnID        string `json:"columnId"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if body.IntegrationType == "" || body.EventType == "" || body.ColumnID == "" {
		httpx.WriteError(w, httpx.BadRequest("integrationType, eventType and columnId are required"))
		return
	}
	if !workflowEventTypes[body.EventType] {
		httpx.WriteError(w, httpx.BadRequest("Invalid workflow event type"))
		return
	}
	if body.IntegrationType == "tangled" && body.EventType != "branch_push" {
		httpx.WriteError(w, httpx.BadRequest("Tangled supports only branch push workflow rules"))
		return
	}
	var ok bool
	_ = s.Pool.QueryRow(r.Context(), `select exists(select 1 from "column" where id=$1 and project_id=$2)`, body.ColumnID, projectID).Scan(&ok)
	if !ok {
		httpx.WriteError(w, httpx.BadRequest("Column does not belong to the provided project"))
		return
	}
	var existing string
	_ = s.Pool.QueryRow(r.Context(), `select id from workflow_rule where project_id=$1 and integration_type=$2 and event_type=$3`,
		projectID, body.IntegrationType, body.EventType).Scan(&existing)
	id := existing
	if id == "" {
		id = newID()
		_, err := s.Pool.Exec(r.Context(), `insert into workflow_rule (id, project_id, integration_type, event_type, column_id, created_at, updated_at)
			values($1,$2,$3,$4,$5,now(),now())`, id, projectID, body.IntegrationType, body.EventType, body.ColumnID)
		if err != nil {
			httpx.WriteError(w, httpx.Internal("Could not create workflow rule"))
			return
		}
	} else {
		_, err := s.Pool.Exec(r.Context(), `update workflow_rule set column_id=$2, updated_at=now() where id=$1`, id, body.ColumnID)
		if err != nil {
			httpx.WriteError(w, httpx.Internal("Could not update workflow rule"))
			return
		}
	}
	row, _ := s.queryOne(r.Context(), `select `+workflowRuleCols+` from workflow_rule where id=$1`, id)
	s.publishProject("", projectID, "PROJECT_UPDATED", nil)
	httpx.WriteJSON(w, 200, row)
}

// handleDeleteWorkflowRule serves DELETE /workflow-rule/{projectId}/{id}.
func (s *Server) handleDeleteWorkflowRule(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if err := s.requireProjectPerm(r.Context(), projectID, u.ID, "project", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	id := param(r, "id")
	row, err := s.queryOne(r.Context(), `select `+workflowRuleCols+` from workflow_rule where id=$1 and project_id=$2`, id, projectID)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Workflow rule not found"))
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `delete from workflow_rule where id=$1`, id)
	s.publishProject("", projectID, "PROJECT_UPDATED", nil)
	httpx.WriteJSON(w, 200, row)
}

// handleDeleteWorkflowRuleByID serves the flat DELETE /workflow-rule/{id}.
func (s *Server) handleDeleteWorkflowRuleByID(w http.ResponseWriter, r *http.Request) {
	id := param(r, "id")
	row, err := s.queryOne(r.Context(), `select `+workflowRuleCols+` from workflow_rule where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Workflow rule not found"))
		return
	}
	u := userFrom(r.Context())
	if err := s.requireProjectPerm(r.Context(), str(row, "projectId"), u.ID, "project", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `delete from workflow_rule where id=$1`, id)
	httpx.WriteJSON(w, 200, row)
}
