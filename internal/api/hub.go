package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/neurorune/kaneo/internal/httpx"
)

const (
	wsWriteTimeout    = 10 * time.Second
	wsMaxMessageBytes = 64
	wsSendBuffer      = 64
)

// wsConn is the part of *websocket.Conn the hub uses. Keeping it an interface
// makes the delivery and keepalive behaviour testable without a real socket.
type wsConn interface {
	ReadMessage() (messageType int, p []byte, err error)
	WriteJSON(v any) error
	WriteControl(messageType int, data []byte, deadline time.Time) error
	SetReadLimit(limit int64)
	SetWriteDeadline(t time.Time) error
	Close() error
}

type wsClient struct {
	conn     wsConn
	windowID string
	userID   string
	// Credential fields are set before any watcher goroutine starts.
	sessionID string
	apiKeyID  string

	sendCh    chan any
	done      chan struct{}
	closeOnce sync.Once
}

func newWSClient(conn wsConn, windowID string) *wsClient {
	c := &wsClient{
		conn:     conn,
		windowID: windowID,
		sendCh:   make(chan any, wsSendBuffer),
		done:     make(chan struct{}),
	}
	go c.writeLoop()
	return c
}

// writeLoop is the only goroutine that writes data frames, so a slow client
// never blocks a broadcast and frames never interleave.
func (c *wsClient) writeLoop() {
	for {
		select {
		case <-c.done:
			return
		case msg := <-c.sendCh:
			if err := c.conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout)); err != nil {
				c.close()
				return
			}
			if err := c.conn.WriteJSON(msg); err != nil {
				c.close()
				return
			}
		}
	}
}

// send queues a message. A client that stops reading is disconnected rather
// than growing an unbounded queue.
func (c *wsClient) send(v any) bool {
	select {
	case <-c.done:
		return false
	default:
	}
	select {
	case c.sendCh <- v:
		return true
	case <-c.done:
		return false
	default:
		c.closeWith(websocket.CloseTryAgainLater, "Client is not reading messages")
		return false
	}
}

// matchesInitiator reports whether an exclusion value identifies this
// connection. Callers may pass a bare window id or the upstream
// "userId:windowId" initiator id.
func (c *wsClient) matchesInitiator(id string) bool {
	if id == "" {
		return false
	}
	if strings.Contains(id, ":") {
		return id == c.userID+":"+c.windowID
	}
	return id == c.windowID
}

func (c *wsClient) close() {
	c.closeOnce.Do(func() {
		close(c.done)
		_ = c.conn.Close()
	})
}

func (c *wsClient) closeWith(code int, reason string) {
	c.closeOnce.Do(func() {
		_ = c.conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason), time.Now().Add(time.Second))
		close(c.done)
		_ = c.conn.Close()
	})
}

// Hub fans project and user events out to connected browsers.
type Hub struct {
	mu       sync.RWMutex
	projects map[string]map[*wsClient]struct{}
	users    map[string]map[*wsClient]struct{}
	// accessCheckFreq controls how often open sockets revalidate project
	// access, workspace membership and credentials. Tests shorten it.
	accessCheckFreq time.Duration
}

func NewHub() *Hub {
	return &Hub{
		projects:        map[string]map[*wsClient]struct{}{},
		users:           map[string]map[*wsClient]struct{}{},
		accessCheckFreq: 30 * time.Second,
	}
}

func (h *Hub) checkFrequency() time.Duration {
	if h == nil || h.accessCheckFreq <= 0 {
		return 30 * time.Second
	}
	return h.accessCheckFreq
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
	if h.projects == nil {
		h.projects = map[string]map[*wsClient]struct{}{}
	}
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
	if h.users == nil {
		h.users = map[string]map[*wsClient]struct{}{}
	}
	addClient(h.users, userID, c)
}

func (h *Hub) unregisterUser(userID string, c *wsClient) {
	h.mu.Lock()
	defer h.mu.Unlock()
	removeClient(h.users, userID, c)
}

func copyWithProjectID(projectID string, msg map[string]any) map[string]any {
	if _, ok := msg["projectId"]; ok {
		return msg
	}
	out := make(map[string]any, len(msg)+1)
	for k, v := range msg {
		out[k] = v
	}
	out["projectId"] = projectID
	return out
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
	payload := copyWithProjectID(projectID, msg)
	for _, c := range clients {
		if exceptWindow != "" && c.matchesInitiator(exceptWindow) {
			continue
		}
		c.send(payload)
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

func (s *Server) websocketUpgrader() websocket.Upgrader {
	return websocket.Upgrader{
		ReadBufferSize:  1024,
		WriteBufferSize: 4096,
		CheckOrigin:     s.websocketOriginAllowed,
	}
}

func originOf(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil {
		return "", false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return scheme + "://" + host, true
}

func hasBearerToken(header string) bool {
	parts := strings.Fields(header)
	return len(parts) == 2 && strings.EqualFold(parts[0], "bearer") && parts[1] != ""
}

// apiKeyAllows reports whether an API key's permission map grants every
// requested action. An empty map means the key carries no restrictions (the
// upstream default for keys created without explicit scopes).
func apiKeyAllows(perms map[string][]string, resource string, actions ...string) bool {
	if len(perms) == 0 {
		return true
	}
	granted := perms[resource]
	for _, want := range actions {
		found := false
		for _, action := range granted {
			if action == want {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// websocketOriginAllowed mirrors the upstream browser-origin boundary: a
// cookie-authenticated socket must come from a configured origin. Clients that
// omit Origin must present an explicit bearer token or API key, which the
// identity middleware validates.
func (s *Server) websocketOriginAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return hasBearerToken(r.Header.Get("Authorization")) || strings.TrimSpace(r.Header.Get("X-API-Key")) != ""
	}
	target, ok := originOf(origin)
	if !ok {
		return false
	}
	// Same-origin clients are always allowed, even when the public URL is not
	// listed in the configuration (for example behind a reverse proxy).
	for _, scheme := range []string{"http", "https"} {
		if requestOrigin, ok := originOf(scheme + "://" + r.Host); ok && requestOrigin == target {
			return true
		}
	}
	candidates := make([]string, 0, len(s.Cfg.CORSOrigins)+2)
	candidates = append(candidates, s.Cfg.CORSOrigins...)
	candidates = append(candidates, s.Cfg.ClientURL, s.Cfg.APIURL)
	for _, candidate := range candidates {
		if allowed, ok := originOf(candidate); ok && allowed == target {
			return true
		}
	}
	return false
}

func windowID(r *http.Request) string {
	if id := r.URL.Query().Get("windowId"); id != "" {
		return id
	}
	return r.Header.Get("X-Kaneo-Window-Id")
}

func (s *Server) handleProjectWS(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	projectID := param(r, "projectId")
	if u == nil {
		httpx.WriteError(w, httpx.Unauthorized("Unauthorized"))
		return
	}
	id := identityFrom(r.Context())
	if id.APIKeyID != "" && (!apiKeyAllows(id.APIKeyPerm, "project", "read") || !apiKeyAllows(id.APIKeyPerm, "task", "read")) {
		httpx.WriteError(w, httpx.Forbidden("Insufficient API key permissions"))
		return
	}
	if !s.websocketOriginAllowed(r) {
		httpx.WriteError(w, httpx.Forbidden("WebSocket origin is not allowed"))
		return
	}
	if err := s.projectSocketAccess(r.Context(), projectID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	upgrader := s.websocketUpgrader()
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	client := newWSClient(conn, windowID(r))
	client.userID = u.ID
	setClientCredential(client, identityFrom(r.Context()))
	s.Hub.registerProject(projectID, client)
	go s.readLoop(client, func() { s.Hub.unregisterProject(projectID, client) })
	go s.watchProjectAccess(projectID, u.ID, client)
	go s.watchCredential(client)
}

func (s *Server) handleUserWS(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	if u == nil {
		httpx.WriteError(w, httpx.Unauthorized("Unauthorized"))
		return
	}
	if !s.websocketOriginAllowed(r) {
		httpx.WriteError(w, httpx.Forbidden("WebSocket origin is not allowed"))
		return
	}
	upgrader := s.websocketUpgrader()
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	client := newWSClient(conn, windowID(r))
	setClientCredential(client, identityFrom(r.Context()))
	s.Hub.registerUser(u.ID, client)
	workspaceIDs, ok := s.sendWorkspaceAccessSync(r.Context(), u.ID, client)
	if !ok {
		s.Hub.unregisterUser(u.ID, client)
		return
	}
	go s.readLoop(client, func() { s.Hub.unregisterUser(u.ID, client) })
	go s.watchCredential(client)
	go s.watchWorkspaceAccess(u.ID, workspaceIDs, client)
}

func setClientCredential(c *wsClient, id identity) {
	if id.Session != nil {
		c.sessionID = id.Session.ID
	}
	c.apiKeyID = id.APIKeyID
}

// workspaceAccessIDs is the authoritative list of workspaces a user can see.
func (s *Server) workspaceAccessIDs(ctx context.Context, userID string) ([]string, error) {
	var isAdmin bool
	_ = s.Pool.QueryRow(ctx, `select coalesce(role,'') like '%admin%' from "user" where id=$1`, userID).Scan(&isAdmin)
	var rows []map[string]any
	var err error
	if isAdmin {
		rows, err = s.query(ctx, `select id as workspace_id from workspace order by id`)
	} else {
		rows, err = s.query(ctx, `select m.workspace_id from workspace_member m
			join workspace w on w.id=m.workspace_id
			where m.user_id=$1
			  and (w.archived_at is null or m.role like '%owner%' or m.role like '%admin%')
			order by m.workspace_id`, userID)
	}
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(rows))
	for _, row := range rows {
		if id := str(row, "workspaceId"); id != "" {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// sendWorkspaceAccessSync gives a reconnecting client the authoritative list
// of workspaces it can still see, so caches for deleted or revoked ones are
// evicted even when a revocation event was missed while offline.
func (s *Server) sendWorkspaceAccessSync(ctx context.Context, userID string, c *wsClient) ([]string, bool) {
	ids, err := s.workspaceAccessIDs(ctx, userID)
	if err != nil {
		c.closeWith(websocket.CloseInternalServerErr, "Workspace access synchronization failed")
		return nil, false
	}
	c.send(map[string]any{"type": "WORKSPACE_ACCESS_SYNC", "workspaceIds": ids})
	return ids, true
}

// watchWorkspaceAccess re-sends the access snapshot only when it changes, so
// a member removed from a workspace while connected learns about it without
// polling every client cache.
func (s *Server) watchWorkspaceAccess(userID string, last []string, c *wsClient) {
	ticker := time.NewTicker(s.Hub.checkFrequency())
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			ids, err := s.workspaceAccessIDs(ctx, userID)
			cancel()
			if err != nil {
				continue
			}
			if strings.Join(ids, "\n") == strings.Join(last, "\n") {
				continue
			}
			last = ids
			c.send(map[string]any{"type": "WORKSPACE_ACCESS_SYNC", "workspaceIds": ids})
		}
	}
}

func (s *Server) readLoop(c *wsClient, done func()) {
	defer func() {
		done()
		c.close()
	}()
	c.conn.SetReadLimit(wsMaxMessageBytes)
	for {
		messageType, data, err := c.conn.ReadMessage()
		if err != nil {
			return
		}
		if messageType != websocket.TextMessage {
			c.closeWith(websocket.CloseUnsupportedData, "Only text keepalives are supported")
			return
		}
		if len(data) > wsMaxMessageBytes || string(data) != `{"type":"ping"}` {
			c.closeWith(websocket.ClosePolicyViolation, "Unsupported message")
			return
		}
	}
}

// projectSocketAccess checks both project visibility and the project/task
// read permissions a realtime subscriber needs.
func (s *Server) projectSocketAccess(ctx context.Context, projectID, userID string) error {
	if err := s.projectAccessAllowed(ctx, projectID, userID); err != nil {
		return err
	}
	workspaceID, err := s.workspaceOfProject(ctx, projectID)
	if err != nil {
		return err
	}
	missing := make([]string, 0, 2)
	if !s.hasPermission(ctx, workspaceID, userID, "project", "read") {
		missing = append(missing, "project:read")
	}
	if !s.hasPermission(ctx, workspaceID, userID, "task", "read") {
		missing = append(missing, "task:read")
	}
	if len(missing) > 0 {
		return httpx.Forbidden("Missing permission to read this project").WithMissing(missing...)
	}
	return nil
}

// watchProjectAccess closes a socket when its user loses access to the project
// or the workspace is archived while the socket is open.
func (s *Server) watchProjectAccess(projectID, userID string, c *wsClient) {
	ticker := time.NewTicker(s.Hub.checkFrequency())
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			err := s.projectSocketAccess(ctx, projectID, userID)
			cancel()
			if err == nil {
				continue
			}
			var he *httpx.Error
			if errors.As(err, &he) {
				switch he.Status {
				case http.StatusForbidden:
					reason := "Project access revoked"
					if he.Code == "WORKSPACE_ARCHIVED" {
						reason = "Workspace archived"
					}
					c.closeWith(websocket.ClosePolicyViolation, reason)
					return
				case http.StatusNotFound:
					c.closeWith(websocket.ClosePolicyViolation, "Project access revoked")
					return
				}
			}
		}
	}
}

// credentialValid reports whether the session or API key that opened a socket
// still exists and has not expired.
func (s *Server) credentialValid(ctx context.Context, c *wsClient) bool {
	if c.sessionID != "" {
		var expires time.Time
		if err := s.Pool.QueryRow(ctx, `select expires_at from session where id=$1`, c.sessionID).Scan(&expires); err != nil || expires.Before(time.Now()) {
			return false
		}
	}
	if c.apiKeyID != "" {
		var enabled bool
		var expires *time.Time
		if err := s.Pool.QueryRow(ctx, `select coalesce(enabled,0), expires_at from apikey where id=$1`, c.apiKeyID).Scan(&enabled, &expires); err != nil || !enabled || (expires != nil && expires.Before(time.Now())) {
			return false
		}
	}
	return true
}

// watchCredential closes sockets whose session ended or API key was revoked,
// matching the revocation behaviour of the upstream realtime service.
func (s *Server) watchCredential(c *wsClient) {
	if c.sessionID == "" && c.apiKeyID == "" {
		return
	}
	ticker := time.NewTicker(s.Hub.checkFrequency())
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			valid := s.credentialValid(ctx, c)
			cancel()
			if valid {
				continue
			}
			if c.sessionID != "" {
				c.closeWith(4001, "Session ended")
			} else {
				c.closeWith(websocket.ClosePolicyViolation, "API key revoked")
			}
			return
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
// collection events such as TASKS_REORDERED. exceptWindow skips the originating
// connection and may be a window id or "userId:windowId".
func (s *Server) publishProjectTask(projectID, taskID, eventType string, exceptWindow string) {
	msg := map[string]any{"type": eventType, "projectId": projectID}
	if taskID != "" {
		msg["taskId"] = taskID
	}
	s.Hub.PublishProject(projectID, msg, exceptWindow)
}
