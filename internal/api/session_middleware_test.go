package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/neurorune/kaneo/internal/auth"
	"github.com/neurorune/kaneo/internal/config"
	"github.com/neurorune/kaneo/internal/httpx"
	"github.com/neurorune/kaneo/internal/store"
)

func newMiddlewareTestServer(t *testing.T) *Server {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "kaneo.db"), 1)
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(db.Close)
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate test database: %v", err)
	}
	cfg := &config.Config{AuthSecret: strings.Repeat("s", 32), UploadDir: t.TempDir()}
	return New(cfg, db, nil)
}

func createMiddlewareTestUser(t *testing.T, s *Server, email, role string) *auth.User {
	t.Helper()
	u := &auth.User{ID: newID(), Name: "Test User", Email: email, EmailVerified: true}
	if role != "" {
		u.Role = &role
	}
	if err := s.Store.CreateUser(context.Background(), u, ""); err != nil {
		t.Fatalf("create user %s: %v", email, err)
	}
	return u
}

func createMiddlewareTestSession(t *testing.T, s *Server, userID string) *auth.Session {
	t.Helper()
	sess := &auth.Session{UserID: userID}
	if err := s.Store.CreateSession(context.Background(), sess, "127.0.0.1", "test"); err != nil {
		t.Fatalf("create session: %v", err)
	}
	return sess
}

func signedSessionCookie(t *testing.T, s *Server, sess *auth.Session) *http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	s.Auth.SetCookie(rec, sess.Token, sess.ExpiresAt)
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.CookieName {
			return c
		}
	}
	t.Fatal("session cookie not set")
	return nil
}

func protectedProbeRouter(s *Server) http.Handler {
	r := chi.NewRouter()
	r.Group(func(r chi.Router) {
		r.Use(s.loadIdentity)
		r.Use(s.requireIdentity)
		r.Get("/probe", func(w http.ResponseWriter, r *http.Request) {
			httpx.WriteJSON(w, 200, map[string]any{"user": userFrom(r.Context()).ID})
		})
	})
	return r
}

func doTestRequest(t *testing.T, h http.Handler, method, path string, mutate func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if mutate != nil {
		mutate(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestLoadIdentityRefreshesStaleSession(t *testing.T) {
	s := newMiddlewareTestServer(t)
	u := createMiddlewareTestUser(t, s, "refresh@example.com", "user")
	sess := createMiddlewareTestSession(t, s, u.ID)
	cookie := signedSessionCookie(t, s, sess)

	old := time.Now().UTC().Add(-48 * time.Hour)
	if _, err := s.Pool.Exec(context.Background(), `update session set updated_at=$2, expires_at=$3 where id=$1`,
		sess.ID, old, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatalf("age session: %v", err)
	}

	h := protectedProbeRouter(s)
	rec := doTestRequest(t, h, http.MethodGet, "/probe", func(r *http.Request) { r.AddCookie(cookie) })
	if rec.Code != http.StatusOK {
		t.Fatalf("probe status = %d, body %s", rec.Code, rec.Body.String())
	}

	var refreshed *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.CookieName {
			refreshed = c
		}
	}
	if refreshed == nil {
		t.Fatal("response did not refresh the session cookie")
	}
	if time.Until(refreshed.Expires) < 6*24*time.Hour {
		t.Fatalf("refreshed cookie expiry = %v, want about 7 days out", refreshed.Expires)
	}

	var updatedAt, expiresAt time.Time
	if err := s.Pool.QueryRow(context.Background(), `select updated_at, expires_at from session where id=$1`, sess.ID).
		Scan(&updatedAt, &expiresAt); err != nil {
		t.Fatalf("read refreshed session: %v", err)
	}
	if time.Since(updatedAt) > time.Minute {
		t.Fatalf("session updated_at = %v, want recent", updatedAt)
	}
	if time.Until(expiresAt) < 6*24*time.Hour {
		t.Fatalf("session expires_at = %v, want about 7 days out", expiresAt)
	}
}

func TestLoadIdentityAcceptsBearerSession(t *testing.T) {
	s := newMiddlewareTestServer(t)
	u := createMiddlewareTestUser(t, s, "bearer@example.com", "user")
	sess := createMiddlewareTestSession(t, s, u.ID)
	h := protectedProbeRouter(s)

	rec := doTestRequest(t, h, http.MethodGet, "/probe", func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+sess.Token)
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("bearer session status = %d, body %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), u.ID) {
		t.Fatalf("bearer session resolved the wrong user: %s", rec.Body.String())
	}

	if _, err := s.Pool.Exec(context.Background(), `update session set expires_at=$2 where id=$1`,
		sess.ID, time.Now().UTC().Add(-time.Minute)); err != nil {
		t.Fatalf("expire session: %v", err)
	}
	rec = doTestRequest(t, h, http.MethodGet, "/probe", func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+sess.Token)
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired bearer session status = %d, want 401", rec.Code)
	}
}

func TestLoadIdentityRejectsBannedUsers(t *testing.T) {
	s := newMiddlewareTestServer(t)
	u := createMiddlewareTestUser(t, s, "banned@example.com", "user")
	sess := createMiddlewareTestSession(t, s, u.ID)
	cookie := signedSessionCookie(t, s, sess)
	h := protectedProbeRouter(s)

	if _, err := s.Pool.Exec(context.Background(), `update "user" set banned=1 where id=$1`, u.ID); err != nil {
		t.Fatalf("ban user: %v", err)
	}
	rec := doTestRequest(t, h, http.MethodGet, "/probe", func(r *http.Request) { r.AddCookie(cookie) })
	if rec.Code != http.StatusForbidden {
		t.Fatalf("banned session status = %d, want 403 (body %s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "BANNED_USER") {
		t.Fatalf("banned response = %s, want BANNED_USER", rec.Body.String())
	}

	// An expired ban no longer blocks the account, matching upstream.
	if _, err := s.Pool.Exec(context.Background(), `update "user" set ban_expires=$2 where id=$1`,
		u.ID, time.Now().UTC().Add(-time.Hour)); err != nil {
		t.Fatalf("expire ban: %v", err)
	}
	rec = doTestRequest(t, h, http.MethodGet, "/probe", func(r *http.Request) { r.AddCookie(cookie) })
	if rec.Code != http.StatusOK {
		t.Fatalf("expired ban status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
}

func TestLoadIdentityAPIKeyRateLimit(t *testing.T) {
	s := newMiddlewareTestServer(t)
	u := createMiddlewareTestUser(t, s, "apikey@example.com", "user")
	key := auth.NewAPIKey()
	keyID := newID()
	if _, err := s.Pool.Exec(context.Background(), `insert into apikey
		(id, name, start, prefix, key, user_id, reference_id, enabled, rate_limit_enabled, rate_limit_max,
		 rate_limit_time_window, request_count, created_at, updated_at, permissions)
		values($1,'test',$2,'kaneo_',$3,$4,$4,1,1,2,60000,0,now(),now(),'{}')`,
		keyID, key[:8], auth.HashAPIKey(key), u.ID); err != nil {
		t.Fatalf("insert api key: %v", err)
	}
	h := protectedProbeRouter(s)
	withKey := func(r *http.Request) { r.Header.Set("X-API-Key", key) }

	for i := 0; i < 2; i++ {
		rec := doTestRequest(t, h, http.MethodGet, "/probe", withKey)
		if rec.Code != http.StatusOK {
			t.Fatalf("api key request %d status = %d, body %s", i+1, rec.Code, rec.Body.String())
		}
	}
	rec := doTestRequest(t, h, http.MethodGet, "/probe", withKey)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("rate limited status = %d, want 429 (body %s)", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" || rec.Header().Get("X-RateLimit-Limit") != "2" {
		t.Fatalf("rate limit headers = %v", rec.Header())
	}

	var count int
	var lastRequest *time.Time
	if err := s.Pool.QueryRow(context.Background(), `select request_count, last_request from apikey where id=$1`, keyID).
		Scan(&count, &lastRequest); err != nil {
		t.Fatalf("read api key usage: %v", err)
	}
	if count != 2 || lastRequest == nil {
		t.Fatalf("api key usage = count %d last %v, want 2 and a timestamp", count, lastRequest)
	}

	if _, err := s.Pool.Exec(context.Background(), `update apikey set enabled=0 where id=$1`, keyID); err != nil {
		t.Fatalf("disable api key: %v", err)
	}
	rec = doTestRequest(t, h, http.MethodGet, "/probe", withKey)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled api key status = %d, want 401", rec.Code)
	}

	if _, err := s.Pool.Exec(context.Background(), `update apikey set enabled=1, expires_at=$2 where id=$1`,
		keyID, time.Now().UTC().Add(-time.Minute)); err != nil {
		t.Fatalf("expire api key: %v", err)
	}
	rec = doTestRequest(t, h, http.MethodGet, "/probe", withKey)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired api key status = %d, want 401", rec.Code)
	}
}

func TestRequireAdminInstancePermissions(t *testing.T) {
	s := newMiddlewareTestServer(t)
	admin := createMiddlewareTestUser(t, s, "admin@example.com", "admin")
	plain := createMiddlewareTestUser(t, s, "plain@example.com", "user")
	custom := createMiddlewareTestUser(t, s, "custom@example.com", "auditor")
	if _, err := s.Pool.Exec(context.Background(), `insert into instance_role (id, name, permissions, created_at, updated_at)
		values($1,'auditor','["users:read"]',now(),now())`, newID()); err != nil {
		t.Fatalf("insert instance role: %v", err)
	}

	r := chi.NewRouter()
	r.Route("/api/admin", func(r chi.Router) {
		r.Use(s.requireAdmin)
		r.Get("/users", func(w http.ResponseWriter, r *http.Request) { httpx.WriteJSON(w, 200, map[string]any{"ok": true}) })
		r.Get("/settings", func(w http.ResponseWriter, r *http.Request) { httpx.WriteJSON(w, 200, map[string]any{"ok": true}) })
	})

	call := func(path string, id identity) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req = req.WithContext(context.WithValue(req.Context(), identityKey, id))
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}
	sessionIdentity := func(u *auth.User) identity {
		return identity{User: u, Session: &auth.Session{ID: "session-" + u.ID}}
	}

	if rec := call("/api/admin/users", sessionIdentity(admin)); rec.Code != http.StatusOK {
		t.Fatalf("admin users status = %d, body %s", rec.Code, rec.Body.String())
	}
	if rec := call("/api/admin/users", sessionIdentity(custom)); rec.Code != http.StatusOK {
		t.Fatalf("custom users:read status = %d, body %s", rec.Code, rec.Body.String())
	}
	rec := call("/api/admin/settings", sessionIdentity(custom))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("custom settings status = %d, want 403", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "instance:settings") {
		t.Fatalf("custom settings body = %s, want missing instance:settings", rec.Body.String())
	}
	if rec := call("/api/admin/users", sessionIdentity(plain)); rec.Code != http.StatusForbidden {
		t.Fatalf("plain user admin status = %d, want 403", rec.Code)
	}
	apiKeyIdentity := identity{User: admin, APIKeyID: "key-1", APIKeyPerm: map[string][]string{"users": {"read"}}}
	if rec := call("/api/admin/users", apiKeyIdentity); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "SESSION_REQUIRED") {
		t.Fatalf("api key admin status = %d body %s, want 403 SESSION_REQUIRED", rec.Code, rec.Body.String())
	}
}
