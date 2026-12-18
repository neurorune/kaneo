package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/gorilla/websocket"

	"github.com/neurorune/kaneo/internal/config"
)

type hubFakeWS struct {
	mu      sync.Mutex
	writes  chan any
	control chan []byte
	reads   chan fakeRead
	closed  bool
}

type fakeRead struct {
	messageType int
	data        []byte
	err         error
}

func newHubFakeWS() *hubFakeWS {
	return &hubFakeWS{
		writes:  make(chan any, 16),
		control: make(chan []byte, 16),
		reads:   make(chan fakeRead, 16),
	}
}

func (f *hubFakeWS) ReadMessage() (int, []byte, error) {
	read := <-f.reads
	return read.messageType, read.data, read.err
}

func (f *hubFakeWS) WriteJSON(v any) error {
	f.writes <- v
	return nil
}

func (f *hubFakeWS) WriteControl(messageType int, data []byte, deadline time.Time) error {
	cp := append([]byte(nil), data...)
	f.control <- cp
	return nil
}

func (f *hubFakeWS) SetReadLimit(limit int64) {}

func (f *hubFakeWS) SetWriteDeadline(t time.Time) error { return nil }

func (f *hubFakeWS) Close() error {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	return nil
}

func receiveHubWrite(t *testing.T, f *hubFakeWS) map[string]any {
	t.Helper()
	select {
	case v := <-f.writes:
		msg, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("write is %T, want map", v)
		}
		return msg
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for a write")
		return nil
	}
}

func expectNoHubWrite(t *testing.T, f *hubFakeWS) {
	t.Helper()
	select {
	case v := <-f.writes:
		t.Fatalf("unexpected write: %#v", v)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestHubPublishesProjectEventsAndSkipsWindow(t *testing.T) {
	h := NewHub()
	connA := newHubFakeWS()
	connB := newHubFakeWS()
	a := newWSClient(connA, "window-a")
	b := newWSClient(connB, "window-b")
	defer a.close()
	defer b.close()
	h.registerProject("project-1", a)
	h.registerProject("project-1", b)

	h.PublishProject("project-1", map[string]any{"type": "TASK_CREATED", "taskId": "task-1"}, "window-a")

	msg := receiveHubWrite(t, connB)
	if msg["type"] != "TASK_CREATED" || msg["taskId"] != "task-1" || msg["projectId"] != "project-1" {
		t.Fatalf("unexpected message: %#v", msg)
	}
	expectNoHubWrite(t, connA)

	// The upstream initiator id is "userId:windowId".
	a.userID = "user-a"
	h.PublishProject("project-1", map[string]any{"type": "TASK_UPDATED", "taskId": "task-1"}, "user-a:window-a")
	msg = receiveHubWrite(t, connB)
	if msg["type"] != "TASK_UPDATED" {
		t.Fatalf("unexpected message: %#v", msg)
	}
	expectNoHubWrite(t, connA)
}

func TestHubPublishesUserEvents(t *testing.T) {
	h := NewHub()
	conn := newHubFakeWS()
	client := newWSClient(conn, "w")
	defer client.close()
	h.registerUser("user-1", client)

	h.PublishUser("user-1", map[string]any{"type": "NOTIFICATION_CREATED", "notificationId": "n1"})
	msg := receiveHubWrite(t, conn)
	if msg["type"] != "NOTIFICATION_CREATED" {
		t.Fatalf("unexpected message: %#v", msg)
	}
	h.PublishUser("someone-else", map[string]any{"type": "OTHER"})
	expectNoHubWrite(t, conn)
}

func TestReadLoopAcceptsOnlyPing(t *testing.T) {
	conn := newHubFakeWS()
	client := newWSClient(conn, "w")
	done := make(chan struct{})
	conn.reads <- fakeRead{messageType: websocket.TextMessage, data: []byte(`{"type":"ping"}`)}
	conn.reads <- fakeRead{messageType: websocket.TextMessage, data: []byte(`{"type":"ping"}`)}
	conn.reads <- fakeRead{err: io.EOF}
	go func() {
		s := &Server{}
		s.readLoop(client, func() { close(done) })
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("read loop did not stop after the connection failed")
	}
	select {
	case frame := <-conn.control:
		t.Fatalf("unexpected close frame: %q", frame)
	default:
	}
}

func TestReadLoopClosesOnUnsupportedMessages(t *testing.T) {
	tests := []struct {
		name string
		read fakeRead
		code int
	}{
		{"json", fakeRead{messageType: websocket.TextMessage, data: []byte(`{"type":"subscribe"}`)}, websocket.ClosePolicyViolation},
		{"oversize", fakeRead{messageType: websocket.TextMessage, data: []byte(`{"type":"ping"}` + string(make([]byte, 80)))}, websocket.ClosePolicyViolation},
		{"binary", fakeRead{messageType: websocket.BinaryMessage, data: []byte("ping")}, websocket.CloseUnsupportedData},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn := newHubFakeWS()
			client := newWSClient(conn, "w")
			done := make(chan struct{})
			conn.reads <- tt.read
			go func() {
				s := &Server{}
				s.readLoop(client, func() { close(done) })
			}()
			select {
			case frame := <-conn.control:
				if len(frame) < 2 || int(frame[0])<<8|int(frame[1]) != tt.code {
					t.Fatalf("close frame %v, want code %d", frame, tt.code)
				}
			case <-time.After(time.Second):
				t.Fatal("no close frame was written")
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("read loop did not stop")
			}
		})
	}
}

func TestWebsocketOriginAllowed(t *testing.T) {
	s := &Server{Cfg: &config.Config{
		ClientURL:   "http://localhost:5173",
		APIURL:      "https://kaneo.example.com:443",
		CORSOrigins: []string{"https://app.example.com"},
	}}
	tests := []struct {
		name    string
		origin  string
		bearer  string
		apiKey  string
		allowed bool
	}{
		{name: "client origin", origin: "http://localhost:5173", allowed: true},
		{name: "api origin", origin: "https://kaneo.example.com", allowed: true},
		{name: "api origin with default port", origin: "https://kaneo.example.com:443", allowed: true},
		{name: "cors origin", origin: "https://app.example.com", allowed: true},
		{name: "trailing slash", origin: "https://app.example.com/", allowed: true},
		{name: "same origin host", origin: "http://example.com", allowed: true},
		{name: "untrusted origin", origin: "https://evil.example.com"},
		{name: "null origin", origin: "null"},
		{name: "origin with credentials", origin: "https://user:pass@app.example.com"},
		{name: "no origin, cookie only"},
		{name: "no origin, bearer", bearer: "Bearer abc123", allowed: true},
		{name: "no origin, api key", apiKey: "key-123", allowed: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/api/ws/project", nil)
			if tt.origin != "" {
				r.Header.Set("Origin", tt.origin)
			}
			if tt.bearer != "" {
				r.Header.Set("Authorization", tt.bearer)
			}
			if tt.apiKey != "" {
				r.Header.Set("X-API-Key", tt.apiKey)
			}
			if got := s.websocketOriginAllowed(r); got != tt.allowed {
				t.Fatalf("websocketOriginAllowed() = %v, want %v", got, tt.allowed)
			}
		})
	}
}

func TestAPIKeyAllows(t *testing.T) {
	if !apiKeyAllows(nil, "project", "read") {
		t.Fatal("an unrestricted key should allow reads")
	}
	perms := map[string][]string{"project": {"read"}, "task": {"read", "update"}}
	if !apiKeyAllows(perms, "task", "read", "update") {
		t.Fatal("granted actions were rejected")
	}
	if apiKeyAllows(perms, "task", "delete") {
		t.Fatal("missing action was allowed")
	}
	if apiKeyAllows(perms, "workspace", "manage_settings") {
		t.Fatal("unscoped resource was allowed")
	}
}

func TestCredentialValid(t *testing.T) {
	env := newStorageTestEnv(t)
	ctx := context.Background()
	future := time.Now().Add(time.Hour).UTC().Format("2006-01-02 15:04:05")
	past := time.Now().Add(-time.Hour).UTC().Format("2006-01-02 15:04:05")
	env.exec(`insert into session (id, expires_at, token, updated_at, user_id) values ('sess1',?, 'tok1', ?, 'u1')`, future, future)
	env.exec(`insert into session (id, expires_at, token, updated_at, user_id) values ('sess2',?, 'tok2', ?, 'u1')`, past, past)
	env.exec(`insert into apikey (id, reference_id, key, user_id, enabled, created_at, updated_at) values ('k1','u1','hash1','u1',1,?,?)`, future, future)
	env.exec(`insert into apikey (id, reference_id, key, user_id, enabled, created_at, updated_at) values ('k2','u1','hash2','u1',0,?,?)`, future, future)

	tests := []struct {
		name string
		c    *wsClient
		want bool
	}{
		{name: "no credential", c: &wsClient{}, want: true},
		{name: "valid session", c: &wsClient{sessionID: "sess1"}, want: true},
		{name: "expired session", c: &wsClient{sessionID: "sess2"}, want: false},
		{name: "missing session", c: &wsClient{sessionID: "missing"}, want: false},
		{name: "valid api key", c: &wsClient{apiKeyID: "k1"}, want: true},
		{name: "disabled api key", c: &wsClient{apiKeyID: "k2"}, want: false},
		{name: "missing api key", c: &wsClient{apiKeyID: "missing"}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := env.s.credentialValid(ctx, tt.c); got != tt.want {
				t.Fatalf("credentialValid() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSendWorkspaceAccessSync(t *testing.T) {
	env := newStorageTestEnv(t)
	conn := newHubFakeWS()
	client := newWSClient(conn, "w")
	defer client.close()
	if _, ok := env.s.sendWorkspaceAccessSync(context.Background(), "u1", client); !ok {
		t.Fatal("sync failed")
	}
	msg := receiveHubWrite(t, conn)
	if msg["type"] != "WORKSPACE_ACCESS_SYNC" {
		t.Fatalf("message = %#v", msg)
	}
	ids, ok := msg["workspaceIds"].([]string)
	if !ok || len(ids) != 1 || ids[0] != "w1" {
		t.Fatalf("workspaceIds = %#v", msg["workspaceIds"])
	}

	// An archived workspace is no longer accessible to a plain member, while
	// instance admins keep their full snapshot.
	env.exec(`update workspace set archived_at=now() where id='w1'`)
	connMember := newHubFakeWS()
	member := newWSClient(connMember, "w")
	defer member.close()
	ids, ok = env.s.sendWorkspaceAccessSync(context.Background(), "u2", member)
	if !ok || len(ids) != 0 {
		t.Fatalf("member workspaceIds after archive = %#v (%v)", ids, ok)
	}
	connAdmin := newHubFakeWS()
	admin := newWSClient(connAdmin, "w")
	defer admin.close()
	ids, ok = env.s.sendWorkspaceAccessSync(context.Background(), "u1", admin)
	if !ok || len(ids) != 1 || ids[0] != "w1" {
		t.Fatalf("admin workspaceIds after archive = %#v (%v)", ids, ok)
	}
}

func TestWebsocketStaticUserRouteWinsOverProjectParam(t *testing.T) {
	// /api/ws/user must not be captured by /api/ws/{projectId}. The Go server
	// registers the project route first, so this guards the chi precedence the
	// upstream API relies on when it registers the user route first.
	r := chi.NewRouter()
	r.Get("/api/ws/{projectId}", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("project"))
	})
	r.Get("/api/ws/user", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("user"))
	})
	req := httptest.NewRequest("GET", "/api/ws/user", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Body.String() != "user" {
		t.Fatalf("static user route resolved to %q", w.Body.String())
	}
}
