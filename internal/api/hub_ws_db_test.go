package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/gorilla/websocket"

	"github.com/neurorune/kaneo/internal/auth"
)

func TestHubProjectWebSocketEndToEnd(t *testing.T) {
	env := newStorageTestEnv(t)
	env.s.Cfg.ClientURL = "http://localhost:5173"

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("projectId", "p1")
		ctx := context.WithValue(r.Context(), chi.RouteCtxKey, rctx)
		ctx = context.WithValue(ctx, identityKey, identity{User: &auth.User{ID: "u1"}})
		env.s.handleProjectWS(w, r.WithContext(ctx))
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/ws/p1?windowId=w1"

	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	if _, resp, err := dialer.Dial(wsURL, http.Header{"Origin": []string{"https://evil.example.com"}}); err == nil {
		t.Fatal("untrusted origin was accepted")
	} else if resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("untrusted origin response = %#v, %v", resp, err)
	}

	conn, resp, err := dialer.Dial(wsURL, http.Header{"Origin": []string{"http://localhost:5173"}})
	if err != nil {
		if resp != nil {
			t.Fatalf("dial: %v (status %d)", err, resp.StatusCode)
		}
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	// The upgrade response can reach the client before the handler registers
	// the connection, so wait for the hub to know about it.
	deadline := time.Now().Add(2 * time.Second)
	for {
		env.s.Hub.mu.RLock()
		registered := len(env.s.Hub.projects["p1"])
		env.s.Hub.mu.RUnlock()
		if registered > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("connection was never registered")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// The keepalive is accepted silently.
	if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"ping"}`)); err != nil {
		t.Fatal(err)
	}

	env.s.Hub.PublishProject("p1", map[string]any{"type": "TASK_CREATED", "taskId": "t1"}, "")
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var message map[string]any
	if err := conn.ReadJSON(&message); err != nil {
		t.Fatalf("read broadcast: %v", err)
	}
	if message["type"] != "TASK_CREATED" || message["taskId"] != "t1" || message["projectId"] != "p1" {
		t.Fatalf("broadcast = %#v", message)
	}

	// Anything other than the exact keepalive closes with a policy violation.
	if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"subscribe","projectId":"other"}`)); err != nil {
		t.Fatal(err)
	}
	_, _, err = conn.ReadMessage()
	closeErr, ok := err.(*websocket.CloseError)
	if !ok || closeErr.Code != websocket.ClosePolicyViolation {
		t.Fatalf("close error = %#v, want 1008", err)
	}
}

func TestHubUserWebSocketEndToEnd(t *testing.T) {
	env := newStorageTestEnv(t)
	env.s.Cfg.ClientURL = "http://localhost:5173"
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), identityKey, identity{User: &auth.User{ID: "u1"}})
		env.s.handleUserWS(w, r.WithContext(ctx))
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/ws/user?windowId=w1"

	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	conn, resp, err := dialer.Dial(wsURL, http.Header{"Origin": []string{"http://localhost:5173"}})
	if err != nil {
		if resp != nil {
			t.Fatalf("dial: %v (status %d)", err, resp.StatusCode)
		}
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var sync map[string]any
	if err := conn.ReadJSON(&sync); err != nil {
		t.Fatalf("read access sync: %v", err)
	}
	if sync["type"] != "WORKSPACE_ACCESS_SYNC" {
		t.Fatalf("first message = %#v", sync)
	}
	ids, _ := sync["workspaceIds"].([]any)
	if len(ids) != 1 || ids[0] != "w1" {
		t.Fatalf("workspaceIds = %#v", sync["workspaceIds"])
	}

	env.s.Hub.PublishUser("u1", map[string]any{"type": "NOTIFICATION_CREATED", "notificationId": "n1"})
	var notification map[string]any
	if err := conn.ReadJSON(&notification); err != nil {
		t.Fatalf("read notification: %v", err)
	}
	if notification["type"] != "NOTIFICATION_CREATED" || notification["notificationId"] != "n1" {
		t.Fatalf("notification = %#v", notification)
	}
}

func TestHubUserWebSocketClosesWhenSessionEnds(t *testing.T) {
	env := newStorageTestEnv(t)
	env.s.Cfg.ClientURL = "http://localhost:5173"
	future := time.Now().Add(time.Hour).UTC().Format("2006-01-02 15:04:05")
	env.exec(`insert into session (id, expires_at, token, updated_at, user_id) values ('sess1',?, 'tok', ?, 'u1')`, future, future)

	env.s.Hub.accessCheckFreq = 10 * time.Millisecond

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), identityKey, identity{
			User:    &auth.User{ID: "u1"},
			Session: &auth.Session{ID: "sess1", UserID: "u1"},
		})
		env.s.handleUserWS(w, r.WithContext(ctx))
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/ws/user"

	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	conn, resp, err := dialer.Dial(wsURL, http.Header{"Origin": []string{"http://localhost:5173"}})
	if err != nil {
		if resp != nil {
			t.Fatalf("dial: %v (status %d)", err, resp.StatusCode)
		}
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, _, err := conn.ReadMessage(); err != nil {
		t.Fatalf("read access sync: %v", err)
	}

	env.exec(`delete from session where id='sess1'`)
	_, _, err = conn.ReadMessage()
	closeErr, ok := err.(*websocket.CloseError)
	if !ok || closeErr.Code != 4001 {
		t.Fatalf("close error = %#v, want 4001", err)
	}
}

func TestHubProjectWebSocketRequiresAccess(t *testing.T) {
	env := newStorageTestEnv(t)
	env.s.Cfg.ClientURL = "http://localhost:5173"
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("projectId", "p1")
		ctx := context.WithValue(r.Context(), chi.RouteCtxKey, rctx)
		ctx = context.WithValue(ctx, identityKey, identity{User: &auth.User{ID: "u3"}})
		env.s.handleProjectWS(w, r.WithContext(ctx))
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/ws/p1"

	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	_, resp, err := dialer.Dial(wsURL, http.Header{"Origin": []string{"http://localhost:5173"}})
	if err == nil {
		t.Fatal("non-member was allowed to connect")
	}
	if resp == nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("non-member response = %#v, %v", resp, err)
	}
}
