package api

import (
	"net/http"
	"strings"

	"github.com/neurorune/kaneo/internal/httpx"
)

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	row, err := s.queryOne(r.Context(), `select id, name, email, image, role from "user" where id=$1`, u.ID)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("User not found"))
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{
		"id":                   row["id"],
		"name":                 row["name"],
		"email":                row["email"],
		"image":                row["image"],
		"role":                 row["role"],
		"managedProfileFields": []string{},
	})
}

func parseUserAgent(ua string) (browser, os string) {
	lower := strings.ToLower(ua)
	switch {
	case strings.Contains(lower, "edg/"):
		browser = "Edge"
	case strings.Contains(lower, "chrome/"):
		browser = "Chrome"
	case strings.Contains(lower, "firefox/"):
		browser = "Firefox"
	case strings.Contains(lower, "safari/") && !strings.Contains(lower, "chrome"):
		browser = "Safari"
	case ua == "":
		browser = ""
	default:
		browser = "Unknown"
	}
	switch {
	case strings.Contains(lower, "windows"):
		os = "Windows"
	case strings.Contains(lower, "iphone"):
		os = "iOS"
	case strings.Contains(lower, "ipad"):
		os = "iPadOS"
	case strings.Contains(lower, "android"):
		os = "Android"
	case strings.Contains(lower, "mac os"):
		os = "macOS"
	case strings.Contains(lower, "linux"):
		os = "Linux"
	case ua == "":
		os = ""
	default:
		os = "Unknown"
	}
	return browser, os
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	current := identityFrom(r.Context()).Session
	rows, err := s.query(r.Context(), `select id, ip_address, user_agent, created_at, updated_at, expires_at
		from session where user_id=$1 and expires_at > now() order by updated_at desc`, u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		browser, os := parseUserAgent(str(row, "userAgent"))
		out = append(out, map[string]any{
			"id":           row["id"],
			"browser":      nullableString(browser),
			"os":           nullableString(os),
			"ipAddress":    row["ipAddress"],
			"createdAt":    row["createdAt"],
			"lastActiveAt": row["updatedAt"],
			"expiresAt":    row["expiresAt"],
			"current":      current != nil && current.ID == str(row, "id"),
		})
	}
	httpx.WriteJSON(w, 200, map[string]any{"sessions": out})
}

func nullableString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (s *Server) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	id := param(r, "sessionId")
	tag, _ := s.Pool.Exec(r.Context(), `delete from session where id=$1 and user_id=$2`, id, u.ID)
	if tag.RowsAffected() == 0 {
		httpx.WriteError(w, httpx.NotFound("Session not found"))
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

// handleUserAvatarByID serves a stored avatar image for a user id.
func (s *Server) handleUserAvatarByID(w http.ResponseWriter, r *http.Request) {
	id := param(r, "id")
	var image *string
	if err := s.Pool.QueryRow(r.Context(), `select image from "user" where id=$1`, id).Scan(&image); err != nil {
		httpx.WriteError(w, httpx.NotFound("Avatar not found"))
		return
	}
	if image == nil || *image == "" {
		httpx.WriteError(w, httpx.NotFound("Avatar not found"))
		return
	}
	url := *image
	if idx := strings.Index(url, "/api/upload/"); idx >= 0 {
		key := url[idx+len("/api/upload/"):]
		if q := strings.IndexAny(key, "?#"); q >= 0 {
			key = key[:q]
		}
		if data, err := s.getObject(key); err == nil {
			w.Header().Set("Content-Type", "image/*")
			w.Header().Set("Cache-Control", "private, max-age=3600")
			w.Write(data)
			return
		}
	}
	http.Redirect(w, r, url, http.StatusTemporaryRedirect)
}
