package api

import (
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

type wsClient struct {
	conn     *websocket.Conn
	windowID string
	writeMu  sync.Mutex
}

func (c *wsClient) send(v any) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_ = c.conn.WriteJSON(v)
}

// Hub fans project and user events out to connected browsers.
type Hub struct {
	mu       sync.RWMutex
	projects map[string]map[*wsClient]struct{}
	users    map[string]map[*wsClient]struct{}
}

func NewHub() *Hub {
	return &Hub{
		projects: map[string]map[*wsClient]struct{}{},
		users:    map[string]map[*wsClient]struct{}{},
	}
}

func addClient(m map[string]map[*wsClient]struct{}, key string, c *wsClient) {
	set, ok := m[key]
	if !ok {
		set = map[*wsClient]struct{}{}
		m[key] = set
	}
	set[c] = struct{}{}
}

func removeClient(m map[string]map[*wsClient]struct{}, key string, c *wsClient) {
	if set, ok := m[key]; ok {
		delete(set, c)
		if len(set) == 0 {
			delete(m, key)
		}
	}
}

func (h *Hub) registerProject(projectID string, c *wsClient) {
	h.mu.Lock()
	defer h.mu.Unlock()
	addClient(h.projects, projectID, c)
}

func (h *Hub) unregisterProject(projectID string, c *wsClient) {
	h.mu.Lock()
	defer h.mu.Unlock()
	removeClient(h.projects, projectID, c)
}

func (h *Hub) registerUser(userID string, c *wsClient) {
	h.mu.Lock()
	defer h.mu.Unlock()
	addClient(h.users, userID, c)
}

func (h *Hub) unregisterUser(userID string, c *wsClient) {
	h.mu.Lock()
	defer h.mu.Unlock()
	removeClient(h.users, userID, c)
}

// PublishProject sends an event to everyone watching a project except the
// window that produced it.
func (h *Hub) PublishProject(projectID string, msg map[string]any, exceptWindow string) {
	h.mu.RLock()
	clients := make([]*wsClient, 0, len(h.projects[projectID]))
	for c := range h.projects[projectID] {
		clients = append(clients, c)
	}
	h.mu.RUnlock()
	if _, ok := msg["projectId"]; !ok {
		msg["projectId"] = projectID
	}
	for _, c := range clients {
		if exceptWindow != "" && c.windowID == exceptWindow {
			continue
		}
		c.send(msg)
	}
}

// PublishUser sends an event to every connection of one user.
func (h *Hub) PublishUser(userID string, msg map[string]any) {
	if userID == "" {
		return
	}
	h.mu.RLock()
	clients := make([]*wsClient, 0, len(h.users[userID]))
	for c := range h.users[userID] {
		clients = append(clients, c)
	}
	h.mu.RUnlock()
	for _, c := range clients {
		c.send(msg)
	}
}

var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 4096,
	CheckOrigin:     func(r *http.Request) bool { return true },
}

func windowID(r *http.Request) string {
	return r.URL.Query().Get("windowId")
}

func (s *Server) handleProjectWS(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if u == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if err := s.projectAccessAllowed(r.Context(), projectID, u.ID); err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	client := &wsClient{conn: conn, windowID: windowID(r)}
	s.Hub.registerProject(projectID, client)
	go s.readLoop(client, func() { s.Hub.unregisterProject(projectID, client) })
}

func (s *Server) handleUserWS(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	if u == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	client := &wsClient{conn: conn, windowID: windowID(r)}
	s.Hub.registerUser(u.ID, client)
	go s.readLoop(client, func() { s.Hub.unregisterUser(u.ID, client) })
}

func (s *Server) readLoop(c *wsClient, done func()) {
	defer func() {
		done()
		_ = c.conn.Close()
	}()
	c.conn.SetReadLimit(1 << 20)
	for {
		_, data, err := c.conn.ReadMessage()
		if err != nil {
			return
		}
		var msg struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(data, &msg) == nil && msg.Type == "ping" {
			c.writeMu.Lock()
			_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			_ = c.conn.WriteJSON(map[string]any{"type": "pong"})
			c.writeMu.Unlock()
		}
	}
}

// publishProject broadcasts a project-level event.
func (s *Server) publishProject(workspaceID, projectID, eventType string, extra map[string]any) {
	msg := map[string]any{"type": eventType, "projectId": projectID}
	if workspaceID != "" {
		msg["workspaceId"] = workspaceID
	}
	for k, v := range extra {
		msg[k] = v
	}
	s.Hub.PublishProject(projectID, msg, "")
}

// publishProjectTask broadcasts a task-level event. taskID may be empty for
// collection events such as TASKS_REORDERED.
func (s *Server) publishProjectTask(projectID, taskID, eventType string, exceptWindow string) {
	msg := map[string]any{"type": eventType, "projectId": projectID}
	if taskID != "" {
		msg["taskId"] = taskID
	}
	s.Hub.PublishProject(projectID, msg, exceptWindow)
}
