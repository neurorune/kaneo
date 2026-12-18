package api

import (
	"net/http"
	"strings"

	"github.com/neurorune/kaneo/internal/httpx"
)

func (s *Server) handleInvitationDetails(w http.ResponseWriter, r *http.Request) {
	id := param(r, "id")
	row, err := s.queryOne(r.Context(), `select i.*, w.name as workspace_name, u.name as inviter_name
		from invitation i join workspace w on w.id=i.workspace_id and w.archived_at is null
		left join "user" u on u.id=i.inviter_id where i.id=$1`, id)
	if err != nil {
		httpx.WriteJSON(w, 200, map[string]any{"valid": false, "error": "Invitation not found"})
		return
	}
	status := str(row, "status")
	exp := timeValue(row, "expiresAt")
	expired := exp != nil && exp.Before(now())
	valid := status == "pending" && !expired
	if !valid {
		reason := "This invitation is no longer valid"
		if status == "accepted" {
			reason = "This invitation has already been accepted"
		} else if status == "canceled" || status == "rejected" {
			reason = "This invitation was canceled"
		} else if expired {
			reason = "This invitation has expired"
		}
		httpx.WriteJSON(w, 200, map[string]any{"valid": false, "error": reason})
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{
		"valid": true,
		"invitation": map[string]any{
			"id":            row["id"],
			"email":         row["email"],
			"workspaceName": row["workspaceName"],
			"inviterName":   row["inviterName"],
			"expiresAt":     row["expiresAt"],
			"status":        status,
			"expired":       expired,
		},
	})
}

func (s *Server) handlePendingInvitations(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	rows, err := s.query(r.Context(), `select i.id, i.email, i.workspace_id, w.name as workspace_name,
		u.name as inviter_name, i.expires_at, i.created_at, i.status
		from invitation i join workspace w on w.id=i.workspace_id and w.archived_at is null
		left join "user" u on u.id=i.inviter_id
		where lower(i.email)=lower($1) and i.status='pending' and i.expires_at > now()
		order by i.created_at desc`, u.Email)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, map[string]any{
			"id":            row["id"],
			"email":         row["email"],
			"workspaceId":   row["workspaceId"],
			"workspaceName": row["workspaceName"],
			"inviterName":   row["inviterName"],
			"expiresAt":     row["expiresAt"],
			"createdAt":     row["createdAt"],
			"status":        row["status"],
		})
	}
	httpx.WriteJSON(w, 200, out)
}

// handleAdminTrelloAuthorize is a placeholder for the Trello import flow.
func (s *Server) handleTrelloAuthorize(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, 200, map[string]any{"url": nil, "configured": false})
}

var _ = strings.TrimSpace
