package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/neurorune/kaneo/internal/httpx"
)

// stagedUpload tracks a presigned upload between signing and finalize.
type stagedUpload struct {
	UserID      string
	Key         string
	Kind        string // "task", "background", "avatar"
	TaskID      string
	ProjectID   string
	Filename    string
	ContentType string
	Surface     string
	Expires     time.Time
}

func (s *Server) objectPath(key string) string {
	clean := filepath.Clean("/" + key)
	return filepath.Join(s.Cfg.UploadDir, "objects", clean)
}

func (s *Server) putObject(key string, data []byte) error {
	path := s.objectPath(key)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *Server) getObject(key string) ([]byte, error) {
	return os.ReadFile(s.objectPath(key))
}

func (s *Server) deleteObject(key string) {
	_ = os.Remove(s.objectPath(key))
}

func (s *Server) signUploadKey(key string, expires time.Time) string {
	mac := hmac.New(sha256.New, []byte(s.Cfg.AuthSecret))
	mac.Write([]byte(key + "|" + expires.UTC().Format(time.RFC3339)))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Server) verifiedUploadKey(r *http.Request) (string, bool) {
	key := strings.TrimPrefix(r.URL.Path, "/api/upload/")
	expRaw := r.URL.Query().Get("exp")
	sig := r.URL.Query().Get("sig")
	if key == "" || expRaw == "" || sig == "" {
		return "", false
	}
	exp, err := time.Parse(time.RFC3339, expRaw)
	if err != nil || exp.Before(time.Now()) {
		return "", false
	}
	if !hmac.Equal([]byte(sig), []byte(s.signUploadKey(key, exp))) {
		return "", false
	}
	return key, true
}

// handleUpload accepts the raw PUT body for a presigned object key.
// handleObjectGet serves avatar objects at a stable, non-expiring URL.
// Only the avatars/ namespace is exposed; task images use /api/asset/{id} and
// project backgrounds use /api/project/{id}/background.
func (s *Server) handleObjectGet(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimPrefix(r.URL.Path, "/api/upload/")
	if !strings.HasPrefix(key, "avatars/") {
		httpx.WriteError(w, httpx.NotFound("Object not found"))
		return
	}
	data, err := s.getObject(key)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Object not found"))
		return
	}
	ct := mime.TypeByExtension(filepath.Ext(key))
	if ct == "" {
		ct = http.DetectContentType(data)
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write(data)
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	key, ok := s.verifiedUploadKey(r)
	if !ok {
		httpx.WriteError(w, httpx.Forbidden("Invalid or expired upload URL"))
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, httpx.MaxBody+1))
	if err != nil {
		httpx.WriteError(w, httpx.BadRequest("Could not read upload"))
		return
	}
	if len(body) > httpx.MaxBody {
		httpx.WriteError(w, httpx.NewError(413, "File too large"))
		return
	}
	if err := s.putObject(key, body); err != nil {
		logErr("storage", err)
		httpx.WriteError(w, httpx.Internal("Could not store file"))
		return
	}
	w.WriteHeader(200)
}

func (s *Server) presign(key string) string {
	exp := time.Now().Add(30 * time.Minute).UTC()
	return "/api/upload/" + key + "?exp=" + exp.Format(time.RFC3339) + "&sig=" + s.signUploadKey(key, exp)
}

// handleAsset serves an uploaded asset by its asset row id.
func (s *Server) handleAsset(w http.ResponseWriter, r *http.Request) {
	id := param(r, "id")
	row, err := s.queryOne(r.Context(), `select a.*, p.is_public, p.workspace_id from asset a join project p on p.id=a.project_id where a.id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Asset not found"))
		return
	}
	if !boolean(row, "isPublic") && userFrom(r.Context()) == nil {
		httpx.WriteError(w, httpx.Unauthorized("Unauthorized"))
		return
	}
	data, err := s.getObject(str(row, "objectKey"))
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Asset not found"))
		return
	}
	ct := str(row, "mimeType")
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "private, max-age=3600")
	if !strings.HasPrefix(ct, "image/") {
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": str(row, "filename")}))
	}
	w.Write(data)
}

func (s *Server) handleImageUpload(w http.ResponseWriter, r *http.Request) {
	taskID := param(r, "id")
	u := userFrom(r.Context())
	projectID, err := s.projectOfTask(r.Context(), taskID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		Filename    string `json:"filename"`
		ContentType string `json:"contentType"`
		Size        int    `json:"size"`
		Surface     string `json:"surface"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if body.Size > httpx.MaxBody {
		httpx.WriteError(w, httpx.NewError(413, "File is too large"))
		return
	}
	key := "tasks/" + taskID + "/" + newID() + extFor(body.Filename)
	httpx.WriteJSON(w, 200, map[string]any{
		"key":       key,
		"uploadUrl": s.presign(key),
		"headers":   map[string]string{},
		"expiresIn": 1800,
	})
}

func extFor(name string) string {
	ext := filepath.Ext(name)
	if len(ext) > 12 {
		return ""
	}
	return ext
}

func (s *Server) handleImageFinalize(w http.ResponseWriter, r *http.Request) {
	taskID := param(r, "id")
	u := userFrom(r.Context())
	projectID, err := s.projectOfTask(r.Context(), taskID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		Key         string `json:"key"`
		Filename    string `json:"filename"`
		ContentType string `json:"contentType"`
		Size        int    `json:"size"`
		Surface     string `json:"surface"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if !strings.HasPrefix(body.Key, "tasks/"+taskID+"/") {
		httpx.WriteError(w, httpx.BadRequest("Invalid upload key"))
		return
	}
	if _, err := os.Stat(s.objectPath(body.Key)); err != nil {
		httpx.WriteError(w, httpx.BadRequest("Upload not found"))
		return
	}
	wsID, _ := s.workspaceOfProject(r.Context(), projectID)
	surface := body.Surface
	if surface == "" {
		surface = "description"
	}
	kind := "image"
	if !strings.HasPrefix(body.ContentType, "image/") {
		kind = "attachment"
	}
	id := newID()
	_, err = s.Pool.Exec(r.Context(), `insert into asset (id, workspace_id, project_id, task_id, object_key, filename, mime_type, size, kind, surface, created_by, created_at)
		values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,now())`,
		id, wsID, projectID, taskID, body.Key, body.Filename, body.ContentType, body.Size, kind, surface, u.ID)
	if err != nil {
		logErr("asset", err)
		httpx.WriteError(w, httpx.Internal("Could not record asset"))
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{
		"id":          id,
		"url":         "/api/asset/" + id,
		"key":         body.Key,
		"filename":    body.Filename,
		"contentType": body.ContentType,
		"size":        body.Size,
		"surface":     surface,
		"kind":        kind,
	})
}

func (s *Server) handleDraftUpload(w http.ResponseWriter, r *http.Request) {
	projectID := param(r, "projectId")
	u := userFrom(r.Context())
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		Filename    string `json:"filename"`
		ContentType string `json:"contentType"`
		Size        int    `json:"size"`
		Surface     string `json:"surface"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	key := "drafts/" + u.ID + "/" + newID() + extFor(body.Filename)
	httpx.WriteJSON(w, 200, map[string]any{"key": key, "uploadUrl": s.presign(key), "headers": map[string]string{}})
}

// ---- project background ----------------------------------------------------

func (s *Server) handleBackgroundUpload(w http.ResponseWriter, r *http.Request) {
	projectID := param(r, "projectId")
	u := userFrom(r.Context())
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		ContentType string `json:"contentType"`
		Size        int    `json:"size"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if body.Size > httpx.MaxBody {
		httpx.WriteError(w, httpx.NewError(413, "File is too large"))
		return
	}
	key := "backgrounds/" + projectID + "/" + newID() + extFor("."+strings.TrimPrefix(body.ContentType, "image/"))
	version := newID()
	httpx.WriteJSON(w, 200, map[string]any{
		"key":       key,
		"uploadUrl": s.presign(key),
		"version":   version,
		"headers":   map[string]string{},
	})
}

func (s *Server) handleBackgroundFinalize(w http.ResponseWriter, r *http.Request) {
	projectID := param(r, "projectId")
	u := userFrom(r.Context())
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		Key         string `json:"key"`
		ContentType string `json:"contentType"`
		Size        int    `json:"size"`
		Version     string `json:"version"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if !strings.HasPrefix(body.Key, "backgrounds/"+projectID+"/") {
		httpx.WriteError(w, httpx.BadRequest("Invalid upload key"))
		return
	}
	if _, err := os.Stat(s.objectPath(body.Key)); err != nil {
		httpx.WriteError(w, httpx.BadRequest("Upload not found"))
		return
	}
	version := body.Version
	if version == "" {
		version = newID()
	}
	_, err := s.Pool.Exec(r.Context(), `update project set background_object_key=$2, background_mime_type=$3, background_version=$4 where id=$1`,
		projectID, body.Key, body.ContentType, version)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not save background"))
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{"url": "/api/project/" + projectID + "/background?v=" + version})
}

func (s *Server) handleProjectBackground(w http.ResponseWriter, r *http.Request) {
	projectID := param(r, "projectId")
	row, err := s.queryOne(r.Context(), `select background_object_key, background_mime_type from project where id=$1`, projectID)
	if err != nil || row["backgroundObjectKey"] == nil {
		httpx.WriteError(w, httpx.NotFound("Background not found"))
		return
	}
	if userFrom(r.Context()) == nil {
		var isPublic bool
		_ = s.Pool.QueryRow(r.Context(), `select coalesce(is_public,false) from project where id=$1`, projectID).Scan(&isPublic)
		if !isPublic {
			httpx.WriteError(w, httpx.Unauthorized("Unauthorized"))
			return
		}
	}
	data, err := s.getObject(str(row, "backgroundObjectKey"))
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Background not found"))
		return
	}
	w.Header().Set("Content-Type", str(row, "backgroundMimeType"))
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Write(data)
}

func (s *Server) handleRemoveBackground(w http.ResponseWriter, r *http.Request) {
	projectID := param(r, "projectId")
	u := userFrom(r.Context())
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var key *string
	_ = s.Pool.QueryRow(r.Context(), `select background_object_key from project where id=$1`, projectID).Scan(&key)
	_, _ = s.Pool.Exec(r.Context(), `update project set background_object_key=null, background_mime_type=null, background_version=null where id=$1`, projectID)
	if key != nil {
		s.deleteObject(*key)
	}
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

// handleUploadAvatar stores the caller's avatar and returns its URL.
func (s *Server) handleUploadAvatar(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	data, err := httpx.ReadBody(r)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	ct := r.Header.Get("Content-Type")
	key := "avatars/" + u.ID + "/" + newID()
	if err := s.putObject(key, data); err != nil {
		httpx.WriteError(w, httpx.Internal("Could not store avatar"))
		return
	}
	stable := "/api/upload/" + key
	_, _ = s.Pool.Exec(r.Context(), `update "user" set image=$2, updated_at=now() where id=$1`, u.ID, stable)
	httpx.WriteJSON(w, 200, map[string]any{"url": stable, "contentType": ct})
}

func (s *Server) handleDeleteAvatar(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	_, _ = s.Pool.Exec(r.Context(), `update "user" set image=null, updated_at=now() where id=$1`, u.ID)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

var errNotConfigured = errors.New("storage not configured")

var _ = json.Marshal

func (s *Server) handleDraftFinalize(w http.ResponseWriter, r *http.Request) {
	projectID := param(r, "projectId")
	u := userFrom(r.Context())
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		Key         string `json:"key"`
		Filename    string `json:"filename"`
		ContentType string `json:"contentType"`
		Size        int    `json:"size"`
		Surface     string `json:"surface"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if !strings.HasPrefix(body.Key, "drafts/"+u.ID+"/") {
		httpx.WriteError(w, httpx.BadRequest("Invalid upload key"))
		return
	}
	if _, err := os.Stat(s.objectPath(body.Key)); err != nil {
		httpx.WriteError(w, httpx.BadRequest("Upload not found"))
		return
	}
	wsID, _ := s.workspaceOfProject(r.Context(), projectID)
	kind := "image"
	if !strings.HasPrefix(body.ContentType, "image/") {
		kind = "attachment"
	}
	id := newID()
	_, err := s.Pool.Exec(r.Context(), `insert into asset (id, workspace_id, project_id, task_id, object_key, filename, mime_type, size, kind, surface, created_by, created_at)
		values($1,$2,$3,null,$4,$5,$6,$7,$8,$9,$10,now())`,
		id, wsID, projectID, body.Key, body.Filename, body.ContentType, body.Size, kind, "description", u.ID)
	if err != nil {
		logErr("draft asset", err)
		httpx.WriteError(w, httpx.Internal("Could not record asset"))
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{"id": id, "url": "/api/asset/" + id})
}
