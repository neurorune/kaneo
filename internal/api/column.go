package api

import (
	"net/http"
	"strings"

	"github.com/neurorune/kaneo/internal/httpx"
)

const columnCols = `id, project_id, name, slug, position, icon, color, is_final, created_at, updated_at`

func (s *Server) handleListColumns(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	rows, err := s.query(r.Context(), `select `+columnCols+` from "column" where project_id=$1 order by position, id`, projectID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, 200, obj(rows))
}

func (s *Server) handleCreateColumn(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		Name    string  `json:"name"`
		Icon    *string `json:"icon"`
		Color   *string `json:"color"`
		IsFinal bool    `json:"isFinal"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		httpx.WriteError(w, httpx.BadRequest("Name is required"))
		return
	}
	slug := slugify(name)
	base := slug
	for i := 2; ; i++ {
		var exists bool
		_ = s.Pool.QueryRow(r.Context(), `select exists(select 1 from "column" where project_id=$1 and slug=$2)`, projectID, slug).Scan(&exists)
		if !exists {
			break
		}
		slug = base + "-" + itoa(i)
	}
	var pos int
	_ = s.Pool.QueryRow(r.Context(), `select coalesce(max(position),-1)+1 from "column" where project_id=$1`, projectID).Scan(&pos)
	id := newID()
	_, err := s.Pool.Exec(r.Context(), `insert into "column" (id, project_id, name, slug, position, icon, color, is_final, created_at, updated_at)
		values($1,$2,$3,$4,$5,$6,$7,$8,now(),now())`, id, projectID, name, slug, pos, body.Icon, body.Color, body.IsFinal)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not create column"))
		return
	}
	row, _ := s.queryOne(r.Context(), `select `+columnCols+` from "column" where id=$1`, id)
	s.publishProject("", projectID, "PROJECT_UPDATED", nil)
	httpx.WriteJSON(w, 200, row)
}

func (s *Server) handleUpdateColumn(w http.ResponseWriter, r *http.Request) {
	id := param(r, "id")
	row, err := s.queryOne(r.Context(), `select * from "column" where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Column not found"))
		return
	}
	u := userFrom(r.Context())
	if err := s.projectAccessAllowed(r.Context(), str(row, "projectId"), u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		Name    *string `json:"name"`
		Icon    *string `json:"icon"`
		Color   *string `json:"color"`
		IsFinal *bool   `json:"isFinal"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	slug := str(row, "slug")
	if body.Name != nil && strings.TrimSpace(*body.Name) != "" {
		slug = slugify(*body.Name)
	}
	_, err = s.Pool.Exec(r.Context(), `update "column" set name=coalesce($2,name), icon=$3, color=$4, is_final=coalesce($5,is_final), slug=$6, updated_at=now() where id=$1`,
		id, body.Name, body.Icon, body.Color, body.IsFinal, slug)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not update column"))
		return
	}
	if body.Name != nil {
		// Tasks store the column slug as their status.
		_, _ = s.Pool.Exec(r.Context(), `update task set status=$2, updated_at=now() where column_id=$1`, id, slug)
	}
	fresh, _ := s.queryOne(r.Context(), `select `+columnCols+` from "column" where id=$1`, id)
	s.publishProject("", str(row, "projectId"), "PROJECT_UPDATED", nil)
	httpx.WriteJSON(w, 200, fresh)
}

func (s *Server) handleDeleteColumn(w http.ResponseWriter, r *http.Request) {
	id := param(r, "id")
	row, err := s.queryOne(r.Context(), `select * from "column" where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Column not found"))
		return
	}
	u := userFrom(r.Context())
	projectID := str(row, "projectId")
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var remaining int
	_ = s.Pool.QueryRow(r.Context(), `select count(*) from "column" where project_id=$1`, projectID).Scan(&remaining)
	if remaining <= 1 {
		httpx.WriteError(w, httpx.BadRequest("A project needs at least one column"))
		return
	}
	// Move tasks to the first remaining column before removing this one.
	var fallbackID, fallbackSlug string
	_ = s.Pool.QueryRow(r.Context(), `select id, slug from "column" where project_id=$1 and id<>$2 order by position, id limit 1`, projectID, id).Scan(&fallbackID, &fallbackSlug)
	_, _ = s.Pool.Exec(r.Context(), `update task set column_id=$2, status=$3 where column_id=$1`, id, fallbackID, fallbackSlug)
	_, err = s.Pool.Exec(r.Context(), `delete from "column" where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not delete column"))
		return
	}
	s.publishProject("", projectID, "PROJECT_UPDATED", nil)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleReorderColumns(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		Columns []struct {
			ID       string `json:"id"`
			Position int    `json:"position"`
		} `json:"columns"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	for _, c := range body.Columns {
		_, _ = s.Pool.Exec(r.Context(), `update "column" set position=$2, updated_at=now() where id=$1 and project_id=$3`, c.ID, c.Position, projectID)
	}
	rows, _ := s.query(r.Context(), `select `+columnCols+` from "column" where project_id=$1 order by position, id`, projectID)
	s.publishProject("", projectID, "PROJECT_UPDATED", nil)
	httpx.WriteJSON(w, 200, obj(rows))
}
