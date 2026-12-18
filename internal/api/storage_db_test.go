package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/neurorune/kaneo/internal/auth"
	"github.com/neurorune/kaneo/internal/config"
	"github.com/neurorune/kaneo/internal/store"
)

type storageTestEnv struct {
	t  *testing.T
	s  *Server
	db *store.DB
}

// newStorageTestEnv opens a migrated SQLite database with one workspace, three
// users, a private project and a public project.
func newStorageTestEnv(t *testing.T) *storageTestEnv {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	env := &storageTestEnv{t: t, db: db}
	env.s = New(&config.Config{UploadDir: t.TempDir(), AuthSecret: "secret"}, db, nil)
	env.exec(`insert into "user" (id, name, email, email_verified) values ('u1','One','one@example.com',1)`)
	env.exec(`insert into "user" (id, name, email, email_verified) values ('u2','Two','two@example.com',1)`)
	env.exec(`insert into "user" (id, name, email, email_verified) values ('u3','Three','three@example.com',1)`)
	env.exec(`insert into workspace (id, name, slug, created_at) values ('w1','Workspace','workspace',now())`)
	env.exec(`insert into workspace_member (id, workspace_id, user_id, role, joined_at) values ('m1','w1','u1','admin',now())`)
	env.exec(`insert into workspace_member (id, workspace_id, user_id, role, joined_at) values ('m2','w1','u2','member',now())`)
	env.exec(`insert into project (id, workspace_id, slug, name) values ('p1','w1','private','Private')`)
	env.exec(`insert into project (id, workspace_id, slug, name, is_public) values ('p2','w1','public','Public',1)`)
	env.exec(`insert into task (id, project_id, title) values ('t1','p1','Task')`)
	return env
}

func (e *storageTestEnv) exec(query string, args ...any) {
	e.t.Helper()
	if _, err := e.db.Pool.Exec(context.Background(), query, args...); err != nil {
		e.t.Fatalf("%s: %v", query, err)
	}
}

func (e *storageTestEnv) request(method, target string, body io.Reader, userID string, params map[string]string) *http.Request {
	r := httptest.NewRequest(method, target, body)
	rctx := chi.NewRouteContext()
	for key, value := range params {
		rctx.URLParams.Add(key, value)
	}
	ctx := context.WithValue(r.Context(), chi.RouteCtxKey, rctx)
	if userID != "" {
		ctx = context.WithValue(ctx, identityKey, identity{User: &auth.User{ID: userID}})
	}
	return r.WithContext(ctx)
}

func (e *storageTestEnv) serve(handler http.HandlerFunc, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	handler(w, r)
	return w
}

func decodeTestJSON[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %q: %v", w.Body.String(), err)
	}
	return out
}

// TestAssetAccessControl exercises /api/asset auth against the real schema.
func TestStorageAssetAccessControl(t *testing.T) {
	env := newStorageTestEnv(t)
	objects := map[string]string{
		"a1": "tasks/t1/one.png",
		"a2": "tasks/t2/two.png",
		"a3": "tasks/t3/three.png",
		"a4": "drafts/u1/four.png",
	}
	for id, key := range objects {
		if err := env.s.putObject(key, []byte("\x89PNG\r\n\x1a\n"+id)); err != nil {
			t.Fatal(err)
		}
	}
	env.exec(`insert into asset (id, workspace_id, project_id, object_key, filename, mime_type, size, surface, created_by)
		values ('a1','w1','p1','tasks/t1/one.png','one.png','image/png',10,'description','u1')`)
	env.exec(`insert into asset (id, workspace_id, project_id, object_key, filename, mime_type, size, surface, created_by)
		values ('a2','w1','p2','tasks/t2/two.png','two.png','image/png',10,'description','u1')`)
	env.exec(`insert into asset (id, workspace_id, project_id, object_key, filename, mime_type, size, surface, created_by)
		values ('a3','w1','p2','tasks/t3/three.png','three.png','image/png',10,'comment','u1')`)
	env.exec(`insert into asset (id, workspace_id, project_id, object_key, filename, mime_type, size, surface, created_by)
		values ('a4','w1','p1','drafts/u1/four.png','four.png','image/png',10,'draft','u1')`)

	tests := []struct {
		name    string
		asset   string
		user    string
		status  int
		bodyHas string
	}{
		{name: "anonymous private asset", asset: "a1", status: http.StatusUnauthorized},
		{name: "member private asset", asset: "a1", user: "u2", status: http.StatusOK, bodyHas: "a1"},
		{name: "non-member private asset", asset: "a1", user: "u3", status: http.StatusNotFound},
		{name: "anonymous public description asset", asset: "a2", status: http.StatusOK, bodyHas: "a2"},
		{name: "anonymous public comment asset", asset: "a3", status: http.StatusUnauthorized},
		{name: "member public comment asset", asset: "a3", user: "u2", status: http.StatusOK},
		{name: "draft owner", asset: "a4", user: "u1", status: http.StatusOK},
		{name: "draft other member", asset: "a4", user: "u2", status: http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := env.request(http.MethodGet, "/api/asset/"+tt.asset, nil, tt.user, map[string]string{"id": tt.asset})
			w := env.serve(env.s.handleAsset, r)
			if w.Code != tt.status {
				t.Fatalf("status = %d, want %d (body %q)", w.Code, tt.status, w.Body.String())
			}
			if tt.bodyHas != "" && !strings.Contains(w.Body.String(), tt.bodyHas) {
				t.Fatalf("body %q does not contain %q", w.Body.String(), tt.bodyHas)
			}
		})
	}
}

func TestStorageBackgroundUploadFlow(t *testing.T) {
	env := newStorageTestEnv(t)
	png := []byte("\x89PNG\r\n\x1a\nbackground")

	upload := env.serve(env.s.handleBackgroundUpload, env.request(http.MethodPut, "/api/project/p1/background-upload",
		strings.NewReader(`{"contentType":"image/png","size":`+itoa(len(png))+`}`), "u1", map[string]string{"projectId": "p1"}))
	if upload.Code != http.StatusOK {
		t.Fatalf("upload status = %d: %s", upload.Code, upload.Body.String())
	}
	var staged struct {
		Key       string            `json:"key"`
		UploadURL string            `json:"uploadUrl"`
		Version   string            `json:"version"`
		Headers   map[string]string `json:"headers"`
	}
	staged = decodeTestJSON[struct {
		Key       string            `json:"key"`
		UploadURL string            `json:"uploadUrl"`
		Version   string            `json:"version"`
		Headers   map[string]string `json:"headers"`
	}](t, upload)
	if staged.Key == "" || staged.UploadURL == "" || staged.Version == "" || staged.Headers["Content-Type"] != "image/png" {
		t.Fatalf("unexpected upload response: %#v", staged)
	}

	put := httptest.NewRequest(http.MethodPut, staged.UploadURL, bytes.NewReader(png))
	put.Header.Set("Content-Type", "image/png")
	if w := env.serve(env.s.handleUpload, put); w.Code != http.StatusOK {
		t.Fatalf("PUT status = %d: %s", w.Code, w.Body.String())
	}

	finalizeBody := `{"key":"` + staged.Key + `","contentType":"image/png","size":` + itoa(len(png)) + `,"version":"` + staged.Version + `"}`
	finalize := env.serve(env.s.handleBackgroundFinalize, env.request(http.MethodPost, "/api/project/p1/background-upload/finalize",
		strings.NewReader(finalizeBody), "u1", map[string]string{"projectId": "p1"}))
	if finalize.Code != http.StatusOK {
		t.Fatalf("finalize status = %d: %s", finalize.Code, finalize.Body.String())
	}

	// Private project: anonymous readers are rejected, members succeed.
	if w := env.serve(env.s.handleProjectBackground, env.request(http.MethodGet, "/api/project/p1/background", nil, "", map[string]string{"projectId": "p1"})); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous background status = %d", w.Code)
	}
	if w := env.serve(env.s.handleProjectBackground, env.request(http.MethodGet, "/api/project/p1/background", nil, "u2", map[string]string{"projectId": "p1"})); w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), png) {
		t.Fatalf("member background status = %d", w.Code)
	}
	env.exec(`update project set is_public=1 where id='p1'`)
	if w := env.serve(env.s.handleProjectBackground, env.request(http.MethodGet, "/api/project/p1/background", nil, "", map[string]string{"projectId": "p1"})); w.Code != http.StatusOK {
		t.Fatalf("public background status = %d", w.Code)
	}

	if w := env.serve(env.s.handleRemoveBackground, env.request(http.MethodDelete, "/api/project/p1/background", nil, "u1", map[string]string{"projectId": "p1"})); w.Code != http.StatusOK {
		t.Fatalf("remove background status = %d", w.Code)
	}
	if _, err := env.s.getObject(staged.Key); err == nil {
		t.Fatal("background object was not deleted")
	}
}

func TestStorageTaskImageUploadFlow(t *testing.T) {
	env := newStorageTestEnv(t)
	png := []byte("\x89PNG\r\n\x1a\ntask")

	upload := env.serve(env.s.handleImageUpload, env.request(http.MethodPut, "/api/task/image-upload/t1",
		strings.NewReader(`{"filename":"shot.png","contentType":"image/png","size":`+itoa(len(png))+`,"surface":"description"}`), "u1", map[string]string{"id": "t1"}))
	if upload.Code != http.StatusOK {
		t.Fatalf("upload status = %d: %s", upload.Code, upload.Body.String())
	}
	var staged struct {
		Key       string            `json:"key"`
		UploadURL string            `json:"uploadUrl"`
		Headers   map[string]string `json:"headers"`
	}
	staged = decodeTestJSON[struct {
		Key       string            `json:"key"`
		UploadURL string            `json:"uploadUrl"`
		Headers   map[string]string `json:"headers"`
	}](t, upload)

	put := httptest.NewRequest(http.MethodPut, staged.UploadURL, bytes.NewReader(png))
	put.Header.Set("Content-Type", "image/png")
	if w := env.serve(env.s.handleUpload, put); w.Code != http.StatusOK {
		t.Fatalf("PUT status = %d: %s", w.Code, w.Body.String())
	}

	// A key outside the task prefix is rejected.
	traversal := env.serve(env.s.handleImageFinalize, env.request(http.MethodPost, "/api/task/image-upload/t1/finalize",
		strings.NewReader(`{"key":"tasks/t1/../../drafts/u1/x.png","filename":"x.png","contentType":"image/png","size":`+itoa(len(png))+`}`), "u1", map[string]string{"id": "t1"}))
	if traversal.Code != http.StatusBadRequest {
		t.Fatalf("traversal finalize status = %d", traversal.Code)
	}

	finalizeBody := `{"key":"` + staged.Key + `","filename":"shot.png","contentType":"image/png","size":` + itoa(len(png)) + `,"surface":"description"}`
	finalize := env.serve(env.s.handleImageFinalize, env.request(http.MethodPost, "/api/task/image-upload/t1/finalize",
		strings.NewReader(finalizeBody), "u1", map[string]string{"id": "t1"}))
	if finalize.Code != http.StatusOK {
		t.Fatalf("finalize status = %d: %s", finalize.Code, finalize.Body.String())
	}
	var asset struct {
		ID  string `json:"id"`
		URL string `json:"url"`
	}
	asset = decodeTestJSON[struct {
		ID  string `json:"id"`
		URL string `json:"url"`
	}](t, finalize)
	if asset.ID == "" || asset.URL != "/api/asset/"+asset.ID {
		t.Fatalf("unexpected asset: %#v", asset)
	}

	// Finalizing twice must not trip the unique object key constraint as a 500.
	again := env.serve(env.s.handleImageFinalize, env.request(http.MethodPost, "/api/task/image-upload/t1/finalize",
		strings.NewReader(finalizeBody), "u1", map[string]string{"id": "t1"}))
	if again.Code != http.StatusConflict {
		t.Fatalf("second finalize status = %d", again.Code)
	}
}

func TestStorageDraftUploadFlow(t *testing.T) {
	env := newStorageTestEnv(t)
	png := []byte("\x89PNG\r\n\x1a\ndraft")

	upload := env.serve(env.s.handleDraftUpload, env.request(http.MethodPost, "/api/task/draft-upload/p1",
		strings.NewReader(`{"filename":"draft.png","contentType":"image/png","size":`+itoa(len(png))+`,"surface":"description"}`), "u1", map[string]string{"projectId": "p1"}))
	if upload.Code != http.StatusOK {
		t.Fatalf("upload status = %d: %s", upload.Code, upload.Body.String())
	}
	var staged struct {
		Key       string `json:"key"`
		UploadURL string `json:"uploadUrl"`
	}
	staged = decodeTestJSON[struct {
		Key       string `json:"key"`
		UploadURL string `json:"uploadUrl"`
	}](t, upload)
	if !strings.HasPrefix(staged.Key, "drafts/u1/") {
		t.Fatalf("draft key = %q", staged.Key)
	}

	put := httptest.NewRequest(http.MethodPut, staged.UploadURL, bytes.NewReader(png))
	put.Header.Set("Content-Type", "image/png")
	if w := env.serve(env.s.handleUpload, put); w.Code != http.StatusOK {
		t.Fatalf("PUT status = %d: %s", w.Code, w.Body.String())
	}

	finalizeBody := `{"key":"` + staged.Key + `","filename":"draft.png","contentType":"image/png","size":` + itoa(len(png)) + `,"surface":"description"}`
	finalize := env.serve(env.s.handleDraftFinalize, env.request(http.MethodPost, "/api/task/draft-upload/p1/finalize",
		strings.NewReader(finalizeBody), "u1", map[string]string{"projectId": "p1"}))
	if finalize.Code != http.StatusOK {
		t.Fatalf("finalize status = %d: %s", finalize.Code, finalize.Body.String())
	}
	var asset struct {
		ID string `json:"id"`
	}
	asset = decodeTestJSON[struct {
		ID string `json:"id"`
	}](t, finalize)

	// Another member cannot read the staged draft.
	if w := env.serve(env.s.handleAsset, env.request(http.MethodGet, "/api/asset/"+asset.ID, nil, "u2", map[string]string{"id": asset.ID})); w.Code != http.StatusForbidden {
		t.Fatalf("other member draft status = %d", w.Code)
	}
	if w := env.serve(env.s.handleAsset, env.request(http.MethodGet, "/api/asset/"+asset.ID, nil, "u1", map[string]string{"id": asset.ID})); w.Code != http.StatusOK {
		t.Fatalf("owner draft status = %d", w.Code)
	}

	// Once the draft URL is part of a task description, project members can
	// read it even before task creation copies the asset's task id.
	env.exec(`insert into task (id, project_id, number, title, description) values ('t2','p1',2,'Task 2',?)`, "![draft](/api/asset/"+asset.ID+")")
	if w := env.serve(env.s.handleAsset, env.request(http.MethodGet, "/api/asset/"+asset.ID, nil, "u2", map[string]string{"id": asset.ID})); w.Code != http.StatusOK {
		t.Fatalf("referenced draft status for member = %d", w.Code)
	}
}

func TestStorageAvatarUploadAndDelete(t *testing.T) {
	env := newStorageTestEnv(t)
	png := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{1}, 24)...)
	body := `{"contentType":"image/png","data":"` + base64.StdEncoding.EncodeToString(png) + `"}`

	upload := env.serve(env.s.handleUploadAvatar, env.request(http.MethodPut, "/api/user/avatar", strings.NewReader(body), "u1", nil))
	if upload.Code != http.StatusOK {
		t.Fatalf("upload status = %d: %s", upload.Code, upload.Body.String())
	}
	var avatar struct {
		ID   string `json:"id"`
		URL  string `json:"url"`
		Size int    `json:"size"`
	}
	avatar = decodeTestJSON[struct {
		ID   string `json:"id"`
		URL  string `json:"url"`
		Size int    `json:"size"`
	}](t, upload)
	if avatar.ID == "" || avatar.URL != "/api/user/avatar/"+avatar.ID || avatar.Size != len(png) {
		t.Fatalf("unexpected avatar: %#v", avatar)
	}
	var image string
	if err := env.db.Pool.QueryRow(context.Background(), `select image from "user" where id='u1'`).Scan(&image); err != nil || image != avatar.URL {
		t.Fatalf("user image = %q, %v", image, err)
	}

	get := env.serve(env.s.handleUserAvatarByID, env.request(http.MethodGet, "/api/user/avatar/"+avatar.ID, nil, "", map[string]string{"id": avatar.ID}))
	if get.Code != http.StatusOK || !bytes.Equal(get.Body.Bytes(), png) {
		t.Fatalf("avatar GET status = %d, %d bytes", get.Code, get.Body.Len())
	}
	if ct := get.Header().Get("Content-Type"); ct != "image/png" {
		t.Fatalf("avatar content type = %q", ct)
	}
	etag := get.Header().Get("ETag")
	if etag == "" {
		t.Fatal("avatar response has no ETag")
	}
	cached := env.request(http.MethodGet, "/api/user/avatar/"+avatar.ID, nil, "", map[string]string{"id": avatar.ID})
	cached.Header.Set("If-None-Match", etag)
	if w := env.serve(env.s.handleUserAvatarByID, cached); w.Code != http.StatusNotModified {
		t.Fatalf("avatar conditional GET status = %d", w.Code)
	}

	del := env.serve(env.s.handleDeleteAvatar, env.request(http.MethodDelete, "/api/user/avatar", nil, "u1", nil))
	if del.Code != http.StatusOK {
		t.Fatalf("delete status = %d", del.Code)
	}
	var deleted struct {
		Deleted bool `json:"deleted"`
	}
	deleted = decodeTestJSON[struct {
		Deleted bool `json:"deleted"`
	}](t, del)
	if !deleted.Deleted {
		t.Fatal("delete did not report a removed avatar")
	}
	if err := env.db.Pool.QueryRow(context.Background(), `select image from "user" where id='u1'`).Scan(&image); err == nil && image != "" {
		t.Fatalf("user image after delete = %q", image)
	}
	if w := env.serve(env.s.handleUserAvatarByID, env.request(http.MethodGet, "/api/user/avatar/"+avatar.ID, nil, "", map[string]string{"id": avatar.ID})); w.Code != http.StatusNotFound {
		t.Fatalf("avatar after delete status = %d", w.Code)
	}

	invalid := env.serve(env.s.handleUploadAvatar, env.request(http.MethodPut, "/api/user/avatar",
		strings.NewReader(`{"contentType":"image/png","data":"not base64!"}`), "u1", nil))
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid avatar status = %d", invalid.Code)
	}
}
