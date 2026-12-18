package api

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/neurorune/kaneo/internal/config"
)

func testStorageServer(t *testing.T) *Server {
	t.Helper()
	return &Server{Cfg: &config.Config{UploadDir: t.TempDir(), AuthSecret: "test-secret"}}
}

func TestSanitizeObjectKey(t *testing.T) {
	tests := []struct {
		key  string
		want string
		ok   bool
	}{
		{"avatars/user/file.png", "avatars/user/file.png", true},
		{"/avatars//user/./file.png", "avatars/user/file.png", true},
		{"avatars/../tasks/secret", "", false},
		{"..", "", false},
		{"avatars/..", "", false},
		{`avatars\user\file`, "", false},
		{"avatars/user/\x00file", "", false},
		{"", "", false},
	}
	for _, tt := range tests {
		got, ok := sanitizeObjectKey(tt.key)
		if ok != tt.ok || got != tt.want {
			t.Errorf("sanitizeObjectKey(%q) = (%q, %v), want (%q, %v)", tt.key, got, ok, tt.want, tt.ok)
		}
	}
}

func TestObjectPathStaysInsideUploadDir(t *testing.T) {
	s := testStorageServer(t)
	inside := s.objectPath("avatars/user/file.png")
	want := filepath.Join(s.Cfg.UploadDir, "objects", "avatars", "user", "file.png")
	if inside != want {
		t.Fatalf("objectPath = %q, want %q", inside, want)
	}
	for _, key := range []string{"../etc/passwd", "avatars/../../etc/passwd", "/../etc/passwd"} {
		if got := s.objectPath(key); got != "" {
			t.Errorf("objectPath(%q) = %q, want empty", key, got)
		}
	}
}

func TestExtFor(t *testing.T) {
	tests := map[string]string{
		"image.PNG":      ".png",
		"archive.tar.gz": ".gz",
		"noext":          "",
		"file.verylong":  ".verylong",
		"file.j p g":     "",
		"file.svg+xml":   "",
	}
	for name, want := range tests {
		if got := extFor(name); got != want {
			t.Errorf("extFor(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestNormalizeContentType(t *testing.T) {
	tests := map[string]string{
		"IMAGE/PNG; charset=utf-8": "image/png",
		"image/jpg":                "image/jpeg",
		"  application/json  ":     "application/json",
		"":                         "",
	}
	for raw, want := range tests {
		if got := normalizeContentType(raw); got != want {
			t.Errorf("normalizeContentType(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestContentDispositionSanitizesFilename(t *testing.T) {
	got := contentDisposition("evil\r\n\"name.html", false)
	if strings.ContainsAny(got, "\r\n") || !strings.HasPrefix(got, "attachment;") {
		t.Fatalf("unsafe disposition: %q", got)
	}
	inline := contentDisposition("photo.png", true)
	if !strings.HasPrefix(inline, "inline;") {
		t.Fatalf("want inline disposition, got %q", inline)
	}
}

func TestPresignUploadMetadata(t *testing.T) {
	s := testStorageServer(t)
	signed := s.presignUpload("tasks/t1/file.png", "image/png", 42)

	r := httptest.NewRequest(http.MethodPut, signed, nil)
	key, ct, size, ok := s.verifiedUpload(r)
	if !ok || key != "tasks/t1/file.png" || ct != "image/png" || size != 42 {
		t.Fatalf("verifiedUpload = (%q, %q, %d, %v)", key, ct, size, ok)
	}

	tampered := *r.URL
	q := tampered.Query()
	q.Set("size", "43")
	tampered.RawQuery = q.Encode()
	r2 := httptest.NewRequest(http.MethodPut, tampered.String(), nil)
	if _, _, _, ok := s.verifiedUpload(r2); ok {
		t.Fatal("tampered size was accepted")
	}

	expired := time.Now().Add(-time.Minute).UTC()
	q = url.Values{}
	q.Set("exp", expired.Format(time.RFC3339))
	q.Set("ct", "image/png")
	q.Set("size", "42")
	q.Set("sig", s.signUploadMeta("tasks/t1/file.png", expired, "image/png", 42))
	r3 := httptest.NewRequest(http.MethodPut, "/api/upload/tasks/t1/file.png?"+q.Encode(), nil)
	if _, _, _, ok := s.verifiedUpload(r3); ok {
		t.Fatal("expired upload URL was accepted")
	}

	legacy := s.presign("avatars/u/a.png")
	r4 := httptest.NewRequest(http.MethodPut, legacy, nil)
	key, ct, size, ok = s.verifiedUpload(r4)
	if !ok || key != "avatars/u/a.png" || ct != "" || size != 0 {
		t.Fatalf("legacy verifiedUpload = (%q, %q, %d, %v)", key, ct, size, ok)
	}
}

func TestHandleUploadEnforcesSignedMetadata(t *testing.T) {
	s := testStorageServer(t)
	key := "tasks/t1/file.txt"
	signed := s.presignUpload(key, "text/plain", 5)

	put := func(target, contentType, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPut, target, bytes.NewBufferString(body))
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		w := httptest.NewRecorder()
		s.handleUpload(w, r)
		return w
	}

	if w := put(signed, "text/plain", "hello"); w.Code != http.StatusOK {
		t.Fatalf("valid upload status = %d, body %s", w.Code, w.Body.String())
	}
	data, err := s.getObject(key)
	if err != nil || string(data) != "hello" {
		t.Fatalf("stored object = %q, %v", data, err)
	}

	if w := put(signed, "image/png", "hello"); w.Code != http.StatusBadRequest {
		t.Fatalf("wrong content type status = %d", w.Code)
	}
	if w := put(signed, "text/plain", "hi"); w.Code != http.StatusBadRequest {
		t.Fatalf("wrong size status = %d", w.Code)
	}
	if w := put("/api/upload/tasks/t1/file.txt?exp=2099-01-01T00:00:00Z&sig=bad", "", "hello"); w.Code != http.StatusForbidden {
		t.Fatalf("bad signature status = %d", w.Code)
	}

	// A key with a traversal segment is rejected even with a valid signature.
	exp := time.Now().Add(time.Hour).UTC()
	q := url.Values{}
	q.Set("exp", exp.Format(time.RFC3339))
	q.Set("ct", "text/plain")
	q.Set("size", "5")
	q.Set("sig", s.signUploadMeta("tasks/../../etc/passwd", exp, "text/plain", 5))
	target := "/api/upload/tasks/%2e%2e/%2e%2e/etc/passwd?" + q.Encode()
	if w := put(target, "text/plain", "hello"); w.Code != http.StatusForbidden {
		t.Fatalf("traversal upload status = %d", w.Code)
	}
}

func TestHandleObjectGetConfinesAvatars(t *testing.T) {
	s := testStorageServer(t)
	if err := s.putObject("avatars/u/a.png", []byte("\x89PNG\r\n\x1a\nrest")); err != nil {
		t.Fatal(err)
	}
	if err := s.putObject("tasks/secret.png", []byte("top secret")); err != nil {
		t.Fatal(err)
	}

	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.handleObjectGet(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w
	}

	w := get("/api/upload/avatars/u/a.png")
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("avatar status = %d, type %q", w.Code, w.Header().Get("Content-Type"))
	}
	if w := get("/api/upload/tasks/secret.png"); w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "top secret") {
		t.Fatalf("non-avatar object was exposed: %d %q", w.Code, w.Body.String())
	}
	if w := get("/api/upload/avatars/%2e%2e/tasks/secret.png"); w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "top secret") {
		t.Fatalf("traversal read was exposed: %d %q", w.Code, w.Body.String())
	}
}

func TestHandleObjectGetNeverServesActiveContentInline(t *testing.T) {
	s := testStorageServer(t)
	if err := s.putObject("avatars/u/a.html", []byte("<script>alert(1)</script>")); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.handleObjectGet(w, httptest.NewRequest(http.MethodGet, "/api/upload/avatars/u/a.html", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/octet-stream" {
		t.Fatalf("content type = %q, want application/octet-stream", ct)
	}
	if disp := w.Header().Get("Content-Disposition"); !strings.HasPrefix(disp, "attachment;") {
		t.Fatalf("disposition = %q, want attachment", disp)
	}
	if w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing nosniff")
	}
}

func TestDecodeAvatarUpload(t *testing.T) {
	png := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{1}, 32)...)
	encoded := base64.StdEncoding.EncodeToString(png)

	mimeType, data, err := decodeAvatarUpload("image/png", "data:image/png;base64,"+encoded)
	if err != nil || mimeType != "image/png" || !bytes.Equal(data, png) {
		t.Fatalf("decodeAvatarUpload = (%q, %d bytes, %v)", mimeType, len(data), err)
	}

	if _, _, err := decodeAvatarUpload("image/gif", encoded); err == nil {
		t.Fatal("unsupported type was accepted")
	}
	if _, _, err := decodeAvatarUpload("image/jpeg", encoded); err == nil {
		t.Fatal("mismatched magic bytes were accepted")
	}
	if _, _, err := decodeAvatarUpload("image/png", "not base64!"); err == nil {
		t.Fatal("invalid base64 was accepted")
	}
	big := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, maxAvatarBytes+1))
	if _, _, err := decodeAvatarUpload("image/png", big); err == nil {
		t.Fatal("oversized avatar was accepted")
	}
}

func TestUploadKeyFromURL(t *testing.T) {
	key, ok := uploadKeyFromURL("/api/upload/avatars/u/a.png?exp=1")
	if !ok || key != "avatars/u/a.png" {
		t.Fatalf("uploadKeyFromURL = %q, %v", key, ok)
	}
	if _, ok := uploadKeyFromURL("/api/upload/../etc/passwd"); ok {
		t.Fatal("traversal key was accepted")
	}
	if _, ok := uploadKeyFromURL("https://example.com/avatar.png"); ok {
		t.Fatal("external URL was accepted")
	}
}

func TestObjectPathRejectsDotDotThroughSymlinkTarget(t *testing.T) {
	s := testStorageServer(t)
	// The key is normalized inside the objects directory; a traversal key can
	// never address a file outside it even if such a file exists.
	outside := filepath.Join(s.Cfg.UploadDir, "outside.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := s.objectPath("avatars/../../outside.txt"); got != "" {
		t.Fatalf("objectPath escaped: %q", got)
	}
}
