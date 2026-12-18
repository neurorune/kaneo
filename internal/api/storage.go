package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/neurorune/kaneo/internal/httpx"
)

const (
	uploadURLTTL        = 30 * time.Minute
	maxAvatarBytes      = 512 * 1024
	maxAvatarBase64Size = (maxAvatarBytes/3)*4 + 4
)

// safeInlineAssetTypes are the only types served inline from /api/asset and
// /api/upload. Anything else is an attachment with a generic content type so
// an uploaded HTML or SVG file can never execute on the API origin.
var safeInlineAssetTypes = map[string]bool{
	"image/apng": true,
	"image/avif": true,
	"image/gif":  true,
	"image/heic": true,
	"image/heif": true,
	"image/jpeg": true,
	"image/jpg":  true,
	"image/png":  true,
	"image/webp": true,
}

var backgroundImageExtensions = map[string]string{
	"image/apng": ".apng",
	"image/avif": ".avif",
	"image/gif":  ".gif",
	"image/heic": ".heic",
	"image/heif": ".heif",
	"image/jpeg": ".jpg",
	"image/jpg":  ".jpg",
	"image/png":  ".png",
	"image/webp": ".webp",
}

func normalizeContentType(raw string) string {
	ct := strings.ToLower(strings.TrimSpace(raw))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	if ct == "image/jpg" {
		return "image/jpeg"
	}
	return ct
}

func isBackgroundImageType(ct string) bool {
	_, ok := backgroundImageExtensions[normalizeContentType(ct)]
	return ok
}

// requireStoragePermission checks a workspace permission after the caller has
// already passed project access.
func (s *Server) requireStoragePermission(ctx context.Context, projectID, userID, resource, action string) error {
	workspaceID, err := s.workspaceOfProject(ctx, projectID)
	if err != nil {
		return err
	}
	if !s.hasPermission(ctx, workspaceID, userID, resource, action) {
		return httpx.Forbidden("Missing " + resource + ":" + action + " permission").WithMissing(resource + ":" + action)
	}
	if id := identityFrom(ctx); id.APIKeyID != "" && !apiKeyAllows(id.APIKeyPerm, resource, action) {
		return httpx.Forbidden("Insufficient API key permissions")
	}
	return nil
}

// sanitizeObjectKey normalizes a storage key and rejects traversal segments.
// The returned key only contains clean relative path components.
func sanitizeObjectKey(key string) (string, bool) {
	key = strings.TrimSpace(strings.TrimPrefix(key, "/"))
	if key == "" {
		return "", false
	}
	parts := strings.Split(key, "/")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if part == ".." || strings.ContainsAny(part, "\\\x00") {
			return "", false
		}
		out = append(out, part)
	}
	if len(out) == 0 {
		return "", false
	}
	return strings.Join(out, "/"), true
}

// objectPath maps a storage key below the upload directory. An invalid key
// maps to an empty path so reads and writes fail instead of escaping.
func (s *Server) objectPath(key string) string {
	clean, ok := sanitizeObjectKey(key)
	if !ok {
		return ""
	}
	return filepath.Join(s.Cfg.UploadDir, "objects", filepath.FromSlash(clean))
}

func (s *Server) putObject(key string, data []byte) error {
	path := s.objectPath(key)
	if path == "" {
		return errors.New("invalid object key")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *Server) getObject(key string) ([]byte, error) {
	path := s.objectPath(key)
	if path == "" {
		return nil, os.ErrNotExist
	}
	return os.ReadFile(path)
}

func (s *Server) deleteObject(key string) {
	path := s.objectPath(key)
	if path == "" {
		return
	}
	_ = os.Remove(path)
}

func (s *Server) signUploadKey(key string, expires time.Time) string {
	mac := hmac.New(sha256.New, []byte(s.Cfg.AuthSecret))
	mac.Write([]byte(key + "|" + expires.UTC().Format(time.RFC3339)))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Server) signUploadMeta(key string, expires time.Time, contentType string, size int) string {
	mac := hmac.New(sha256.New, []byte(s.Cfg.AuthSecret))
	fmt.Fprintf(mac, "v2|%s|%s|%s|%d", key, expires.UTC().Format(time.RFC3339), normalizeContentType(contentType), size)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func escapeObjectKey(key string) string {
	parts := strings.Split(key, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}

// presign is the legacy key-only signature used by admin avatar uploads.
func (s *Server) presign(key string) string {
	exp := time.Now().Add(uploadURLTTL).UTC()
	return "/api/upload/" + escapeObjectKey(key) + "?exp=" + url.QueryEscape(exp.Format(time.RFC3339)) + "&sig=" + s.signUploadKey(key, exp)
}

// presignUpload signs the key together with the expected content type and
// size, so a presigned URL cannot be reused to store different bytes.
func (s *Server) presignUpload(key, contentType string, size int) string {
	exp := time.Now().Add(uploadURLTTL).UTC()
	ct := normalizeContentType(contentType)
	q := url.Values{}
	q.Set("exp", exp.Format(time.RFC3339))
	q.Set("ct", ct)
	if size > 0 {
		q.Set("size", strconv.Itoa(size))
	}
	q.Set("sig", s.signUploadMeta(key, exp, ct, size))
	return "/api/upload/" + escapeObjectKey(key) + "?" + q.Encode()
}

// verifiedUpload checks the signature and returns the signed metadata.
func (s *Server) verifiedUpload(r *http.Request) (key, contentType string, size int, ok bool) {
	key = strings.TrimPrefix(r.URL.Path, "/api/upload/")
	if _, valid := sanitizeObjectKey(key); !valid {
		return "", "", 0, false
	}
	q := r.URL.Query()
	expRaw := q.Get("exp")
	sig := q.Get("sig")
	if key == "" || expRaw == "" || sig == "" {
		return "", "", 0, false
	}
	exp, err := time.Parse(time.RFC3339, expRaw)
	if err != nil || exp.Before(time.Now()) {
		return "", "", 0, false
	}
	if q.Has("ct") || q.Has("size") {
		contentType = normalizeContentType(q.Get("ct"))
		if raw := q.Get("size"); raw != "" {
			size, err = strconv.Atoi(raw)
			if err != nil || size < 0 {
				return "", "", 0, false
			}
		}
		if !hmac.Equal([]byte(sig), []byte(s.signUploadMeta(key, exp, contentType, size))) {
			return "", "", 0, false
		}
		return key, contentType, size, true
	}
	if !hmac.Equal([]byte(sig), []byte(s.signUploadKey(key, exp))) {
		return "", "", 0, false
	}
	return key, "", 0, true
}

// handleObjectGet serves avatar objects at a stable, non-expiring URL.
// Only the avatars/ namespace is exposed; task images use /api/asset/{id} and
// project backgrounds use /api/project/{id}/background.
func (s *Server) handleObjectGet(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimPrefix(r.URL.Path, "/api/upload/")
	key, ok := sanitizeObjectKey(raw)
	if !ok || !strings.HasPrefix(key, "avatars/") {
		httpx.WriteError(w, httpx.NotFound("Object not found"))
		return
	}
	data, err := s.getObject(key)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Object not found"))
		return
	}
	ct := normalizeContentType(mime.TypeByExtension(filepath.Ext(key)))
	if ct == "" {
		ct = normalizeContentType(http.DetectContentType(data))
	}
	if !safeInlineAssetTypes[ct] {
		ct = "application/octet-stream"
		w.Header().Set("Content-Disposition", contentDisposition(filepath.Base(key), false))
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Write(data)
}

// handleUpload accepts the raw PUT body for a presigned object key.
func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	key, signedType, signedSize, ok := s.verifiedUpload(r)
	if !ok {
		httpx.WriteError(w, httpx.Forbidden("Invalid or expired upload URL"))
		return
	}
	limit := int64(httpx.MaxBody)
	if signedSize > 0 {
		limit = int64(signedSize)
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		httpx.WriteError(w, httpx.BadRequest("Could not read upload"))
		return
	}
	if int64(len(body)) > limit || len(body) > httpx.MaxBody {
		httpx.WriteError(w, httpx.NewError(413, "File too large"))
		return
	}
	if signedSize > 0 && len(body) != signedSize {
		httpx.WriteError(w, httpx.BadRequest("Upload size does not match the signed URL"))
		return
	}
	if signedType != "" {
		if got := normalizeContentType(r.Header.Get("Content-Type")); got != signedType {
			httpx.WriteError(w, httpx.BadRequest("Upload content type does not match the signed URL"))
			return
		}
	}
	if err := s.putObject(key, body); err != nil {
		logErr("storage", err)
		httpx.WriteError(w, httpx.Internal("Could not store file"))
		return
	}
	w.WriteHeader(http.StatusOK)
}

func contentDisposition(filename string, inline bool) string {
	disposition := "attachment"
	if inline {
		disposition = "inline"
	}
	filename = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(filename))
	if filename == "" {
		filename = "file"
	}
	return mime.FormatMediaType(disposition, map[string]string{"filename": filename})
}

func cleanFilename(name string) string {
	name = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return -1
		}
		return r
	}, name))
	if name == "" {
		return "file"
	}
	runes := []rune(name)
	if len(runes) > 255 {
		name = string(runes[:255])
	}
	return name
}

// handleAsset serves an uploaded asset by its asset row id.
func (s *Server) handleAsset(w http.ResponseWriter, r *http.Request) {
	id := param(r, "id")
	row, err := s.queryOne(r.Context(), `select a.*, p.is_public, p.workspace_id,
		w.archived_at as workspace_archived_at
		from asset a join project p on p.id=a.project_id
		join workspace w on w.id=p.workspace_id where a.id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Asset not found"))
		return
	}
	surface := str(row, "surface")
	isPublic := boolean(row, "isPublic") && surface == "description"
	if isPublic && row["workspaceArchivedAt"] != nil {
		httpx.WriteError(w, httpx.NotFound("Asset not found"))
		return
	}
	if !isPublic {
		u := userFrom(r.Context())
		if u == nil {
			httpx.WriteError(w, httpx.Unauthorized("Unauthorized"))
			return
		}
		if err := s.projectAccessAllowed(r.Context(), str(row, "projectId"), u.ID); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if strings.HasPrefix(surface, "draft") && str(row, "createdBy") != u.ID {
			// A finalized draft becomes part of a task when its URL is written
			// into the task description. Until then it stays private to the
			// uploader even though task creation has not copied task_id yet.
			var referenced int
			_ = s.Pool.QueryRow(r.Context(), `select count(*) from task where project_id=$1 and description like '%' || $2 || '%'`,
				str(row, "projectId"), str(row, "id")).Scan(&referenced)
			if referenced == 0 {
				httpx.WriteError(w, httpx.Forbidden("Staged uploads are private to their owner"))
				return
			}
		}
		action := "read"
		if strings.HasPrefix(surface, "draft") && str(row, "createdBy") == u.ID {
			action = "create"
		}
		if !s.hasPermission(r.Context(), str(row, "workspaceId"), u.ID, "task", action) {
			httpx.WriteError(w, httpx.Forbidden("Insufficient asset permissions"))
			return
		}
		if id := identityFrom(r.Context()); id.APIKeyID != "" && !apiKeyAllows(id.APIKeyPerm, "task", action) {
			httpx.WriteError(w, httpx.Forbidden("Insufficient API key permissions"))
			return
		}
	}
	data, err := s.getObject(str(row, "objectKey"))
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Asset not found"))
		return
	}
	ct := normalizeContentType(str(row, "mimeType"))
	inline := safeInlineAssetTypes[ct]
	if !inline {
		ct = "application/octet-stream"
	}
	etag := `"` + str(row, "id") + `"`
	if r.Header.Get("If-None-Match") == etag {
		w.Header().Set("ETag", etag)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("ETag", etag)
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", contentDisposition(str(row, "filename"), inline))
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	if isPublic {
		w.Header().Set("Cache-Control", "public, max-age=300")
	} else {
		w.Header().Set("Cache-Control", "private, max-age=120")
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
	if err := s.requireStoragePermission(r.Context(), projectID, u.ID, "task", "update"); err != nil {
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
	contentType := normalizeContentType(body.ContentType)
	if contentType == "" {
		httpx.WriteError(w, httpx.BadRequest("A valid content type is required."))
		return
	}
	if body.Size <= 0 {
		httpx.WriteError(w, httpx.BadRequest("Upload size must be a positive integer."))
		return
	}
	if body.Size > httpx.MaxBody {
		httpx.WriteError(w, httpx.NewError(413, "File is too large"))
		return
	}
	if body.Surface != "" && body.Surface != "description" && body.Surface != "comment" {
		httpx.WriteError(w, httpx.BadRequest("Invalid upload surface"))
		return
	}
	key := "tasks/" + taskID + "/" + newID() + extFor(body.Filename)
	httpx.WriteJSON(w, 200, map[string]any{
		"key":       key,
		"uploadUrl": s.presignUpload(key, contentType, body.Size),
		"headers":   map[string]string{"Content-Type": contentType},
	})
}

func extFor(name string) string {
	ext := strings.ToLower(filepath.Ext(name))
	if len(ext) < 2 || len(ext) > 12 {
		return ""
	}
	for _, r := range ext[1:] {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
			return ""
		}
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
	if err := s.requireStoragePermission(r.Context(), projectID, u.ID, "task", "update"); err != nil {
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
	key, ok := sanitizeObjectKey(body.Key)
	if !ok {
		httpx.WriteError(w, httpx.BadRequest("Invalid upload key"))
		return
	}
	if _, ok := singleSegmentUnder(key, "tasks/"+taskID+"/"); !ok {
		httpx.WriteError(w, httpx.BadRequest("Invalid upload key"))
		return
	}
	info, err := os.Stat(s.objectPath(key))
	if err != nil {
		httpx.WriteError(w, httpx.BadRequest("Upload not found"))
		return
	}
	if info.Size() <= 0 || info.Size() > httpx.MaxBody {
		httpx.WriteError(w, httpx.BadRequest("Uploaded object has an invalid size"))
		return
	}
	if body.Size > 0 && int(info.Size()) != body.Size {
		httpx.WriteError(w, httpx.BadRequest("Uploaded object does not match the declared size"))
		return
	}
	wsID, _ := s.workspaceOfProject(r.Context(), projectID)
	surface := body.Surface
	if surface == "" {
		surface = "description"
	}
	if surface != "description" && surface != "comment" {
		httpx.WriteError(w, httpx.BadRequest("Invalid upload surface"))
		return
	}
	contentType := normalizeContentType(body.ContentType)
	kind := "attachment"
	if safeInlineAssetTypes[contentType] {
		kind = "image"
	} else {
		contentType = "application/octet-stream"
	}
	id := newID()
	tag, err := s.Pool.Exec(r.Context(), `insert into asset (id, workspace_id, project_id, task_id, object_key, filename, mime_type, size, kind, surface, created_by, created_at)
		values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,now()) on conflict(object_key) do nothing`,
		id, wsID, projectID, taskID, key, cleanFilename(body.Filename), contentType, info.Size(), kind, surface, u.ID)
	if err != nil {
		logErr("asset", err)
		httpx.WriteError(w, httpx.Internal("Could not record asset"))
		return
	}
	if tag.RowsAffected() == 0 {
		httpx.WriteError(w, httpx.Conflict("Upload is already attached"))
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{"id": id, "url": "/api/asset/" + id})
}

func singleSegmentUnder(key, prefix string) (string, bool) {
	if !strings.HasPrefix(key, prefix) {
		return "", false
	}
	suffix := strings.TrimPrefix(key, prefix)
	if suffix == "" || strings.Contains(suffix, "/") || strings.HasPrefix(suffix, ".") {
		return "", false
	}
	return suffix, true
}

func (s *Server) handleDraftUpload(w http.ResponseWriter, r *http.Request) {
	projectID := param(r, "projectId")
	u := userFrom(r.Context())
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.requireStoragePermission(r.Context(), projectID, u.ID, "task", "create"); err != nil {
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
	if body.Surface != "" && body.Surface != "description" {
		httpx.WriteError(w, httpx.BadRequest("Staged uploads only support the description surface"))
		return
	}
	contentType := normalizeContentType(body.ContentType)
	if contentType == "" {
		httpx.WriteError(w, httpx.BadRequest("A valid content type is required."))
		return
	}
	if body.Size <= 0 {
		httpx.WriteError(w, httpx.BadRequest("Upload size must be a positive integer."))
		return
	}
	if body.Size > httpx.MaxBody {
		httpx.WriteError(w, httpx.NewError(413, "File is too large"))
		return
	}
	key := "drafts/" + u.ID + "/" + projectID + "/" + newID() + extFor(body.Filename)
	httpx.WriteJSON(w, 200, map[string]any{
		"key":       key,
		"uploadUrl": s.presignUpload(key, contentType, body.Size),
		"headers":   map[string]string{"Content-Type": contentType},
	})
}

// ---- project background ----------------------------------------------------

func (s *Server) handleBackgroundUpload(w http.ResponseWriter, r *http.Request) {
	projectID := param(r, "projectId")
	u := userFrom(r.Context())
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.requireStoragePermission(r.Context(), projectID, u.ID, "project", "update"); err != nil {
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
	contentType := normalizeContentType(body.ContentType)
	if !isBackgroundImageType(contentType) {
		httpx.WriteError(w, httpx.BadRequest("Unsupported content type. Upload a supported image."))
		return
	}
	if body.Size <= 0 {
		httpx.WriteError(w, httpx.BadRequest("Upload size must be greater than zero."))
		return
	}
	if body.Size > httpx.MaxBody {
		httpx.WriteError(w, httpx.NewError(413, "File is too large"))
		return
	}
	version := newID()
	key := "backgrounds/" + projectID + "/background-" + version + backgroundImageExtensions[contentType]
	httpx.WriteJSON(w, 200, map[string]any{
		"key":       key,
		"uploadUrl": s.presignUpload(key, contentType, body.Size),
		"version":   version,
		"headers":   map[string]string{"Content-Type": contentType},
	})
}

func (s *Server) handleBackgroundFinalize(w http.ResponseWriter, r *http.Request) {
	projectID := param(r, "projectId")
	u := userFrom(r.Context())
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.requireStoragePermission(r.Context(), projectID, u.ID, "project", "update"); err != nil {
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
	contentType := normalizeContentType(body.ContentType)
	if !isBackgroundImageType(contentType) {
		httpx.WriteError(w, httpx.BadRequest("Unsupported content type. Upload a supported image."))
		return
	}
	if body.Size <= 0 || body.Size > httpx.MaxBody {
		httpx.WriteError(w, httpx.BadRequest("Invalid image upload request"))
		return
	}
	version := strings.TrimSpace(body.Version)
	if version == "" || len(version) > 64 {
		httpx.WriteError(w, httpx.BadRequest("Invalid upload version"))
		return
	}
	for _, ch := range version {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_') {
			httpx.WriteError(w, httpx.BadRequest("Invalid upload version"))
			return
		}
	}
	key, ok := sanitizeObjectKey(body.Key)
	if !ok {
		httpx.WriteError(w, httpx.BadRequest("Invalid upload key"))
		return
	}
	expected := "backgrounds/" + projectID + "/background-" + version + backgroundImageExtensions[contentType]
	if key != expected {
		httpx.WriteError(w, httpx.BadRequest("Image upload key does not match the project context."))
		return
	}
	info, err := os.Stat(s.objectPath(key))
	if err != nil {
		httpx.WriteError(w, httpx.BadRequest("Upload not found"))
		return
	}
	if info.Size() <= 0 || info.Size() > httpx.MaxBody || int(info.Size()) != body.Size {
		httpx.WriteError(w, httpx.BadRequest("Uploaded object does not match the declared size"))
		return
	}
	var oldKey *string
	_ = s.Pool.QueryRow(r.Context(), `select background_object_key from project where id=$1`, projectID).Scan(&oldKey)
	_, err = s.Pool.Exec(r.Context(), `update project set background_object_key=$2, background_mime_type=$3, background_version=$4 where id=$1`,
		projectID, key, contentType, version)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not save background"))
		return
	}
	if oldKey != nil && *oldKey != "" && *oldKey != key {
		s.deleteObject(*oldKey)
	}
	s.publishProject("", projectID, "PROJECT_UPDATED", nil)
	httpx.WriteJSON(w, 200, map[string]any{"url": "/api/project/" + projectID + "/background?v=" + version})
}

func (s *Server) handleProjectBackground(w http.ResponseWriter, r *http.Request) {
	projectID := param(r, "projectId")
	row, err := s.queryOne(r.Context(), `select p.background_object_key, p.background_mime_type, p.is_public,
		w.archived_at as workspace_archived_at
		from project p join workspace w on w.id=p.workspace_id where p.id=$1`, projectID)
	if err != nil || row["backgroundObjectKey"] == nil {
		httpx.WriteError(w, httpx.NotFound("Background not found"))
		return
	}
	isPublic := boolean(row, "isPublic")
	if u := userFrom(r.Context()); u != nil {
		if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if id := identityFrom(r.Context()); id.APIKeyID != "" && !apiKeyAllows(id.APIKeyPerm, "project", "read") {
			httpx.WriteError(w, httpx.Forbidden("Insufficient API key permissions"))
			return
		}
	} else if !isPublic {
		httpx.WriteError(w, httpx.Unauthorized("Unauthorized"))
		return
	} else if row["workspaceArchivedAt"] != nil {
		httpx.WriteError(w, httpx.NotFound("Background not found"))
		return
	}
	data, err := s.getObject(str(row, "backgroundObjectKey"))
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Background not found"))
		return
	}
	ct := normalizeContentType(str(row, "backgroundMimeType"))
	if !isBackgroundImageType(ct) {
		ct = normalizeContentType(http.DetectContentType(data))
	}
	if !isBackgroundImageType(ct) {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if isPublic {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "private, max-age=3600")
	}
	w.Write(data)
}

func (s *Server) handleRemoveBackground(w http.ResponseWriter, r *http.Request) {
	projectID := param(r, "projectId")
	u := userFrom(r.Context())
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.requireStoragePermission(r.Context(), projectID, u.ID, "project", "update"); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var key *string
	_ = s.Pool.QueryRow(r.Context(), `select background_object_key from project where id=$1`, projectID).Scan(&key)
	_, _ = s.Pool.Exec(r.Context(), `update project set background_object_key=null, background_mime_type=null, background_version=null where id=$1`, projectID)
	if key != nil {
		s.deleteObject(*key)
	}
	s.publishProject("", projectID, "PROJECT_UPDATED", nil)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

// ---- avatar ----------------------------------------------------------------

func decodeAvatarUpload(contentType, data string) (string, []byte, error) {
	mimeType := normalizeContentType(contentType)
	if mimeType != "image/png" && mimeType != "image/jpeg" && mimeType != "image/webp" {
		return "", nil, errors.New("Unsupported image type. Upload a PNG, JPEG, or WebP image.")
	}
	if len(data) > maxAvatarBase64Size+1024 {
		return "", nil, errors.New("Image exceeds the maximum avatar size of 512KB.")
	}
	if strings.HasPrefix(strings.TrimSpace(data), "data:") {
		if idx := strings.Index(data, ","); idx >= 0 {
			data = data[idx+1:]
		}
	}
	data = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, data)
	if data == "" || len(data) > maxAvatarBase64Size {
		return "", nil, errors.New("Image exceeds the maximum avatar size of 512KB.")
	}
	decoded, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return "", nil, errors.New("Image data must be base64 encoded.")
	}
	if len(decoded) == 0 {
		return "", nil, errors.New("Image data must not be empty.")
	}
	if len(decoded) > maxAvatarBytes {
		return "", nil, errors.New("Image exceeds the maximum avatar size of 512KB.")
	}
	ok := false
	switch mimeType {
	case "image/png":
		ok = len(decoded) >= 8 && string(decoded[:8]) == "\x89PNG\r\n\x1a\n"
	case "image/jpeg":
		ok = len(decoded) >= 3 && decoded[0] == 0xff && decoded[1] == 0xd8 && decoded[2] == 0xff
	case "image/webp":
		ok = len(decoded) >= 12 && string(decoded[:4]) == "RIFF" && string(decoded[8:12]) == "WEBP"
	}
	if !ok {
		return "", nil, errors.New("Image data does not match the declared type.")
	}
	return mimeType, decoded, nil
}

// handleUploadAvatar stores the caller's avatar and returns its public URL.
func (s *Server) handleUploadAvatar(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var body struct {
		ContentType string `json:"contentType"`
		Data        string `json:"data"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	mimeType, data, err := decodeAvatarUpload(body.ContentType, body.Data)
	if err != nil {
		httpx.WriteError(w, httpx.BadRequest(err.Error()))
		return
	}
	id := newID()
	_, err = s.Pool.Exec(r.Context(), `insert into user_avatar (id, user_id, mime_type, size, data, created_at, updated_at)
		values($1,$2,$3,$4,$5,now(),now())
		on conflict(user_id) do update set id=excluded.id, mime_type=excluded.mime_type,
			size=excluded.size, data=excluded.data, updated_at=now()`,
		id, u.ID, mimeType, len(data), data)
	if err != nil {
		logErr("avatar", err)
		httpx.WriteError(w, httpx.Internal("Could not store avatar"))
		return
	}
	var previous *string
	_ = s.Pool.QueryRow(r.Context(), `select image from "user" where id=$1`, u.ID).Scan(&previous)
	// Read the id back inside the update so two concurrent uploads cannot
	// leave user.image pointing at a replaced avatar row.
	_, _ = s.Pool.Exec(r.Context(), `update "user" set image=(select '/api/user/avatar/' || id from user_avatar where user_id=$1), updated_at=now() where id=$1`, u.ID)
	var currentID string
	_ = s.Pool.QueryRow(r.Context(), `select id from user_avatar where user_id=$1`, u.ID).Scan(&currentID)
	if currentID != "" {
		id = currentID
	}
	avatarURL := "/api/user/avatar/" + id
	if previous != nil {
		if key, ok := uploadKeyFromURL(*previous); ok {
			s.deleteObject(key)
		}
	}
	httpx.WriteJSON(w, 200, map[string]any{"id": id, "url": avatarURL, "size": len(data)})
}

func (s *Server) handleDeleteAvatar(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	var image *string
	_ = s.Pool.QueryRow(r.Context(), `select image from "user" where id=$1`, u.ID).Scan(&image)
	tag, _ := s.Pool.Exec(r.Context(), `delete from user_avatar where user_id=$1`, u.ID)
	_, _ = s.Pool.Exec(r.Context(), `update "user" set image=null, updated_at=now() where id=$1`, u.ID)
	if image != nil {
		if key, ok := uploadKeyFromURL(*image); ok {
			s.deleteObject(key)
		}
	}
	httpx.WriteJSON(w, 200, map[string]any{"deleted": tag.RowsAffected() > 0})
}

func uploadKeyFromURL(raw string) (string, bool) {
	idx := strings.Index(raw, "/api/upload/")
	if idx < 0 {
		return "", false
	}
	key := raw[idx+len("/api/upload/"):]
	if q := strings.IndexAny(key, "?#"); q >= 0 {
		key = key[:q]
	}
	return sanitizeObjectKey(key)
}

func (s *Server) handleDraftFinalize(w http.ResponseWriter, r *http.Request) {
	projectID := param(r, "projectId")
	u := userFrom(r.Context())
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.requireStoragePermission(r.Context(), projectID, u.ID, "task", "create"); err != nil {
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
	if body.Surface != "" && body.Surface != "description" {
		httpx.WriteError(w, httpx.BadRequest("Staged uploads only support the description surface"))
		return
	}
	key, ok := sanitizeObjectKey(body.Key)
	if !ok {
		httpx.WriteError(w, httpx.BadRequest("Invalid upload key"))
		return
	}
	if _, ok := singleSegmentUnder(key, "drafts/"+u.ID+"/"+projectID+"/"); !ok {
		httpx.WriteError(w, httpx.BadRequest("Invalid upload key"))
		return
	}
	info, err := os.Stat(s.objectPath(key))
	if err != nil {
		httpx.WriteError(w, httpx.BadRequest("Upload not found"))
		return
	}
	if info.Size() <= 0 || info.Size() > httpx.MaxBody {
		httpx.WriteError(w, httpx.BadRequest("Uploaded object has an invalid size"))
		return
	}
	if body.Size > 0 && int(info.Size()) != body.Size {
		httpx.WriteError(w, httpx.BadRequest("Uploaded object does not match the declared size"))
		return
	}
	wsID, _ := s.workspaceOfProject(r.Context(), projectID)
	contentType := normalizeContentType(body.ContentType)
	kind := "attachment"
	if safeInlineAssetTypes[contentType] {
		kind = "image"
	} else {
		contentType = "application/octet-stream"
	}
	id := newID()
	tag, err := s.Pool.Exec(r.Context(), `insert into asset (id, workspace_id, project_id, task_id, object_key, filename, mime_type, size, kind, surface, created_by, created_at)
		values($1,$2,$3,null,$4,$5,$6,$7,$8,$9,$10,now()) on conflict(object_key) do nothing`,
		id, wsID, projectID, key, cleanFilename(body.Filename), contentType, info.Size(), kind, "draft", u.ID)
	if err != nil {
		logErr("draft asset", err)
		httpx.WriteError(w, httpx.Internal("Could not record asset"))
		return
	}
	if tag.RowsAffected() == 0 {
		httpx.WriteError(w, httpx.Conflict("Upload is unavailable or already attached"))
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{"id": id, "url": "/api/asset/" + id})
}
