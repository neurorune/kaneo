package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/neurorune/kaneo/internal/auth"
	"github.com/neurorune/kaneo/internal/config"
	"github.com/neurorune/kaneo/internal/store"
)

func newSignupTestServer(t *testing.T) *Server {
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

func newSignupTestClient(t *testing.T, h http.Handler) (*http.Client, string) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	return &http.Client{Jar: jar}, srv.URL
}

func postJSON(t *testing.T, c *http.Client, url string) (*http.Response, []byte) {
	t.Helper()
	resp, err := c.Post(url, "application/json", bytes.NewReader(nil))
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp, buf.Bytes()
}

func postJSONBody(t *testing.T, c *http.Client, url string, body any) (*http.Response, []byte) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	resp, err := c.Post(url, "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp, buf.Bytes()
}

func getJSON(t *testing.T, c *http.Client, url string) (*http.Response, []byte) {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp, buf.Bytes()
}

type signupResponse struct {
	User struct {
		Role        *string `json:"role"`
		IsAnonymous *bool   `json:"isAnonymous"`
	} `json:"user"`
}

func signUp(t *testing.T, c *http.Client, base, email string) signupResponse {
	t.Helper()
	resp, body := postJSONBody(t, c, base+"/api/auth/sign-up/email", map[string]any{
		"email":    email,
		"password": "password123",
		"name":     strings.Split(email, "@")[0],
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sign-up %s: status %d body %s", email, resp.StatusCode, body)
	}
	var out signupResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode sign-up response: %v", err)
	}
	return out
}

func accessPermissions(t *testing.T, c *http.Client, base string) []string {
	t.Helper()
	resp, body := getJSON(t, c, base+"/api/admin/access")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin access: status %d body %s", resp.StatusCode, body)
	}
	var out struct {
		Permissions []string `json:"permissions"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode admin access: %v", err)
	}
	return out.Permissions
}

func TestFirstSignupBecomesInstanceAdmin(t *testing.T) {
	s := newSignupTestServer(t)
	client, base := newSignupTestClient(t, s.Router())

	first := signUp(t, client, base, "first@example.com")
	if first.User.Role == nil || *first.User.Role != "admin" {
		t.Fatalf("first signup role = %v, want admin", first.User.Role)
	}
	if perms := accessPermissions(t, client, base); len(perms) == 0 {
		t.Fatal("first signup has no instance permissions")
	}

	secondClient, _ := newSignupTestClient(t, s.Router())
	second := signUp(t, secondClient, base, "second@example.com")
	if second.User.Role == nil || *second.User.Role != "user" {
		t.Fatalf("second signup role = %v, want user", second.User.Role)
	}
	if perms := accessPermissions(t, secondClient, base); len(perms) != 0 {
		t.Fatalf("second signup permissions = %v, want none", perms)
	}
	resp, body := getJSON(t, secondClient, base+"/api/admin/settings")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("second signup admin settings status = %d, want 403 (body %s)", resp.StatusCode, body)
	}
}

func TestGuestDoesNotBecomeAdminAndFirstSignupDoes(t *testing.T) {
	s := newSignupTestServer(t)
	client, base := newSignupTestClient(t, s.Router())

	resp, body := postJSON(t, client, base+"/api/auth/sign-in/anonymous")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("guest sign-in: status %d body %s", resp.StatusCode, body)
	}
	var guest signupResponse
	if err := json.Unmarshal(body, &guest); err != nil {
		t.Fatalf("decode guest response: %v", err)
	}
	if guest.User.Role == nil || *guest.User.Role != "user" {
		t.Fatalf("guest role = %v, want user", guest.User.Role)
	}

	first := signUp(t, client, base, "first@example.com")
	if first.User.Role == nil || *first.User.Role != "admin" {
		t.Fatalf("first real signup after guest role = %v, want admin", first.User.Role)
	}
}

func TestCreateUserPreservesExplicitRole(t *testing.T) {
	s := newSignupTestServer(t)
	ctx := context.Background()

	role := "admin,owner"
	u := &auth.User{ID: newID(), Name: "Explicit", Email: "explicit@example.com", EmailVerified: true, Role: &role}
	if err := s.Store.CreateUser(ctx, u, ""); err != nil {
		t.Fatalf("create user with explicit role: %v", err)
	}
	var stored string
	if err := s.Pool.QueryRow(ctx, `select role from "user" where id=$1`, u.ID).Scan(&stored); err != nil {
		t.Fatalf("read stored role: %v", err)
	}
	if stored != role {
		t.Fatalf("stored role = %q, want %q", stored, role)
	}

	defaulted := &auth.User{ID: newID(), Name: "Default", Email: "default@example.com", EmailVerified: true}
	if err := s.Store.CreateUser(ctx, defaulted, ""); err != nil {
		t.Fatalf("create user without role: %v", err)
	}
	if defaulted.Role == nil || *defaulted.Role != "user" {
		t.Fatalf("default role = %v, want user", defaulted.Role)
	}
}
