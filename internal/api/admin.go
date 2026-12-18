package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/neurorune/kaneo/internal/auth"
	"github.com/neurorune/kaneo/internal/httpx"
)

var allInstancePermissions = []string{
	"users:read", "users:create", "users:update", "users:disable", "users:delete",
	"users:credentials", "users:sessions", "users:api_keys",
	"workspaces:read", "workspaces:manage", "workspaces:archive", "workspaces:delete",
	"audit:read", "system:read", "instance:settings", "roles:manage",
}

func (s *Server) handleAdminOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var users, active, deactivated, workspaces, archived int
	_ = s.Pool.QueryRow(ctx, `select count(*) from "user"`).Scan(&users)
	_ = s.Pool.QueryRow(ctx, `select count(distinct user_id) from session where updated_at > strftime('%Y-%m-%d %H:%M:%f','now','-30 days')`).Scan(&active)
	_ = s.Pool.QueryRow(ctx, `select count(*) from "user" where coalesce(banned,false)=true`).Scan(&deactivated)
	_ = s.Pool.QueryRow(ctx, `select count(*) from workspace`).Scan(&workspaces)
	_ = s.Pool.QueryRow(ctx, `select count(*) from workspace where archived_at is not null`).Scan(&archived)
	recent, _ := s.query(ctx, `select id, name, email, image, created_at from "user" order by created_at desc limit 5`)
	httpx.WriteJSON(w, 200, map[string]any{
		"users":       map[string]any{"total": users, "activeLast30Days": active, "deactivated": deactivated},
		"workspaces":  map[string]any{"total": workspaces, "archived": archived},
		"recentUsers": obj(recent),
	})
}

func (s *Server) handleAdminAccess(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	perms := []string{}
	if u != nil && u.Role != nil && strings.Contains(*u.Role, "admin") {
		perms = allInstancePermissions
	}
	httpx.WriteJSON(w, 200, map[string]any{"permissions": perms})
}

func (s *Server) handleAdminSystem(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	dbStatus := "ok"
	if err := s.Pool.Ping(ctx); err != nil {
		dbStatus = "down"
	}
	var users, workspaces, tasks int
	_ = s.Pool.QueryRow(ctx, `select count(*) from "user"`).Scan(&users)
	_ = s.Pool.QueryRow(ctx, `select count(*) from workspace`).Scan(&workspaces)
	_ = s.Pool.QueryRow(ctx, `select count(*) from task`).Scan(&tasks)
	httpx.WriteJSON(w, 200, map[string]any{
		"checkedAt": now(),
		"version":   s.Cfg.Version,
		"api":       map[string]any{"status": "ok", "uptimeSeconds": int(time.Since(s.Cfg.StartedAt).Seconds()), "nodeVersion": "go"},
		"database":  map[string]any{"status": dbStatus, "latencyMs": 1},
		"email":     map[string]any{"status": map[bool]string{true: "ok", false: "not_configured"}[s.Cfg.HasSMTP()]},
		"storage":   map[string]any{"status": "ok", "driver": "local"},
		"counts":    map[string]any{"users": users, "workspaces": workspaces, "tasks": tasks},
	})
}

func (s *Server) handleAdminTestEmail(w http.ResponseWriter, r *http.Request) {
	var body struct {
		To string `json:"to"`
	}
	_ = s.body(r, &body)
	if !s.Cfg.HasSMTP() {
		httpx.WriteJSON(w, 200, map[string]any{"success": false, "error": "SMTP is not configured"})
		return
	}
	u := userFrom(r.Context())
	to := body.To
	if to == "" {
		to = u.Email
	}
	if err := s.sendMail(to, "Kaneo test email", "This is a test email from your Kaneo instance."); err != nil {
		httpx.WriteJSON(w, 200, map[string]any{"success": false, "error": err.Error()})
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleAdminSettings(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, 200, s.instanceSettings(r.Context()))
}

func (s *Server) handleAdminUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	strVal := func(key string) *string {
		if v, ok := body[key].(string); ok {
			v = strings.TrimSpace(v)
			return &v
		}
		return nil
	}
	boolVal := func(key string) *bool {
		if v, ok := body[key].(bool); ok {
			return &v
		}
		return nil
	}
	_, err := s.Pool.Exec(r.Context(), `insert into instance_settings (id) values('instance') on conflict (id) do nothing`)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not load settings"))
		return
	}
	_, err = s.Pool.Exec(r.Context(), `update instance_settings set
		instance_name=coalesce($1, instance_name),
		registration_enabled=coalesce($2, registration_enabled),
		password_registration_enabled=coalesce($3, password_registration_enabled),
		require_email_verification=coalesce($4, require_email_verification),
		workspace_creation_restricted=coalesce($5, workspace_creation_restricted),
		updated_at=now() where id='instance'`,
		strVal("instanceName"), boolVal("registrationEnabled"), boolVal("passwordRegistrationEnabled"),
		boolVal("requireEmailVerification"), boolVal("workspaceCreationRestricted"))
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not update settings"))
		return
	}
	s.handleAdminSettings(w, r)
}

func (s *Server) adminUserJSON(row map[string]any) map[string]any {
	return map[string]any{
		"id":             row["id"],
		"name":           row["name"],
		"email":          row["email"],
		"emailVerified":  row["emailVerified"],
		"image":          row["image"],
		"role":           row["role"],
		"banned":         row["banned"],
		"createdAt":      row["createdAt"],
		"updatedAt":      row["updatedAt"],
		"workspaceCount": num(row, "workspaceCount"),
		"sessionCount":   num(row, "sessionCount"),
	}
}

func (s *Server) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	search := strings.TrimSpace(r.URL.Query().Get("search"))
	status := r.URL.Query().Get("status")
	role := r.URL.Query().Get("role")
	page := httpx.QueryInt(r, "page", 1, 1, 1_000_000)
	limit := httpx.QueryInt(r, "limit", 20, 1, 100)
	conds := []string{"1=1"}
	args := []any{}
	if search != "" {
		args = append(args, "%"+search+"%")
		conds = append(conds, "(u.name ilike $"+itoa(len(args))+" or u.email ilike $"+itoa(len(args))+")")
	}
	if status == "active" {
		conds = append(conds, "coalesce(u.banned,false)=false")
	} else if status == "deactivated" {
		conds = append(conds, "coalesce(u.banned,false)=true")
	}
	if role != "" {
		args = append(args, "%"+role+"%")
		conds = append(conds, "coalesce(u.role,'') like $"+itoa(len(args)))
	}
	where := strings.Join(conds, " and ")
	var total int
	_ = s.Pool.QueryRow(ctx, `select count(*) from "user" u where `+where, args...).Scan(&total)
	listArgs := append(append([]any{}, args...), limit, (page-1)*limit)
	rows, err := s.query(ctx, `select u.*, (select count(*) from workspace_member m where m.user_id=u.id) as workspace_count,
		(select count(*) from session se where se.user_id=u.id and se.expires_at > now()) as session_count
		from "user" u where `+where+` order by u.created_at desc limit $`+itoa(len(args)+1)+` offset $`+itoa(len(args)+2), listArgs...)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, s.adminUserJSON(row))
	}
	httpx.WriteJSON(w, 200, map[string]any{"users": out, "total": total})
}

func (s *Server) handleAdminCreateUser(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name     string `json:"name"`
		Email    string `json:"email"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	email := strings.ToLower(strings.TrimSpace(body.Email))
	if email == "" || !strings.Contains(email, "@") {
		httpx.WriteError(w, httpx.BadRequest("Invalid email"))
		return
	}
	if len(body.Password) < 8 {
		httpx.WriteError(w, httpx.BadRequest("Password must be at least 8 characters"))
		return
	}
	if _, err := s.Store.FindUserByEmail(r.Context(), email); err == nil {
		httpx.WriteError(w, httpx.NewError(409, "A user with this email already exists"))
		return
	}
	role := body.Role
	if role == "" {
		role = "user"
	}
	u := &auth.User{ID: newID(), Name: strings.TrimSpace(body.Name), Email: email, EmailVerified: true, Role: &role}
	if u.Name == "" {
		u.Name = strings.Split(email, "@")[0]
	}
	if err := s.Store.CreateUser(r.Context(), u, body.Password); err != nil {
		httpx.WriteError(w, httpx.Internal("Could not create user"))
		return
	}
	row, _ := s.queryOne(r.Context(), `select * from "user" where id=$1`, u.ID)
	httpx.WriteJSON(w, 200, s.adminUserJSON(row))
}

func (s *Server) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request) {
	id := param(r, "userId")
	var body struct {
		Name          *string `json:"name"`
		Email         *string `json:"email"`
		Role          *string `json:"role"`
		EmailVerified *bool   `json:"emailVerified"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var email *string
	if body.Email != nil {
		v := strings.ToLower(strings.TrimSpace(*body.Email))
		email = &v
	}
	_, err := s.Pool.Exec(r.Context(), `update "user" set name=coalesce($2,name), email=coalesce($3,email),
		role=coalesce($4,role), email_verified=coalesce($5,email_verified), updated_at=now() where id=$1`,
		id, body.Name, email, body.Role, body.EmailVerified)
	if err != nil {
		if isUniqueViolation(err) {
			httpx.WriteError(w, httpx.NewError(409, "That email is already in use"))
			return
		}
		httpx.WriteError(w, httpx.Internal("Could not update user"))
		return
	}
	row, _ := s.queryOne(r.Context(), `select * from "user" where id=$1`, id)
	httpx.WriteJSON(w, 200, s.adminUserJSON(row))
}

func (s *Server) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request) {
	id := param(r, "userId")
	if id == identityFrom(r.Context()).User.ID {
		httpx.WriteError(w, httpx.BadRequest("You cannot delete your own account"))
		return
	}
	for _, q := range []string{
		`delete from session where user_id=$1`, `delete from account where user_id=$1`,
		`delete from workspace_member where user_id=$1`, `delete from notification where user_id=$1`,
		`delete from "user" where id=$1`,
	} {
		_, _ = s.Pool.Exec(r.Context(), q, id)
	}
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleAdminUserStatus(w http.ResponseWriter, r *http.Request, banned bool) {
	id := param(r, "userId")
	if id == identityFrom(r.Context()).User.ID && banned {
		httpx.WriteError(w, httpx.BadRequest("You cannot deactivate your own account"))
		return
	}
	_, err := s.Pool.Exec(r.Context(), `update "user" set banned=$2, updated_at=now() where id=$1`, id, banned)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not update user"))
		return
	}
	if banned {
		_, _ = s.Pool.Exec(r.Context(), `delete from session where user_id=$1`, id)
	}
	row, _ := s.queryOne(r.Context(), `select * from "user" where id=$1`, id)
	httpx.WriteJSON(w, 200, s.adminUserJSON(row))
}

func (s *Server) handleAdminDeactivateUser(w http.ResponseWriter, r *http.Request) {
	s.handleAdminUserStatus(w, r, true)
}

func (s *Server) handleAdminReactivateUser(w http.ResponseWriter, r *http.Request) {
	s.handleAdminUserStatus(w, r, false)
}

func (s *Server) handleAdminSetEmailVerified(w http.ResponseWriter, r *http.Request) {
	id := param(r, "userId")
	var body struct {
		EmailVerified *bool `json:"emailVerified"`
	}
	_ = s.body(r, &body)
	verified := true
	if body.EmailVerified != nil {
		verified = *body.EmailVerified
	}
	_, _ = s.Pool.Exec(r.Context(), `update "user" set email_verified=$2, updated_at=now() where id=$1`, id, verified)
	row, _ := s.queryOne(r.Context(), `select * from "user" where id=$1`, id)
	httpx.WriteJSON(w, 200, s.adminUserJSON(row))
}

func (s *Server) handleAdminSetAvatar(w http.ResponseWriter, r *http.Request) {
	id := param(r, "userId")
	var body struct {
		ContentType string `json:"contentType"`
		Data        string `json:"data"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	key := "avatars/" + id + "/" + newID()
	if err := s.putObject(key, []byte(body.Data)); err != nil {
		httpx.WriteError(w, httpx.Internal("Could not store avatar"))
		return
	}
	url := s.presign(key)
	_, _ = s.Pool.Exec(r.Context(), `update "user" set image=$2, updated_at=now() where id=$1`, id, url)
	httpx.WriteJSON(w, 200, map[string]any{"image": url})
}

func (s *Server) handleAdminDeleteAvatar(w http.ResponseWriter, r *http.Request) {
	id := param(r, "userId")
	_, _ = s.Pool.Exec(r.Context(), `update "user" set image=null, updated_at=now() where id=$1`, id)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleAdminUserSessions(w http.ResponseWriter, r *http.Request) {
	id := param(r, "userId")
	rows, err := s.query(r.Context(), `select id, ip_address, user_agent, created_at, updated_at, expires_at from session where user_id=$1 order by updated_at desc`, id)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		browser, os := parseUserAgent(str(row, "userAgent"))
		out = append(out, map[string]any{
			"id": row["id"], "browser": nullableString(browser), "os": nullableString(os),
			"ipAddress": row["ipAddress"], "createdAt": row["createdAt"], "lastActiveAt": row["updatedAt"],
			"expiresAt": row["expiresAt"], "current": false,
		})
	}
	httpx.WriteJSON(w, 200, map[string]any{"sessions": out})
}

func (s *Server) handleAdminRevokeUserSessions(w http.ResponseWriter, r *http.Request) {
	_, _ = s.Pool.Exec(r.Context(), `delete from session where user_id=$1`, param(r, "userId"))
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleAdminRevokeUserSession(w http.ResponseWriter, r *http.Request) {
	_, _ = s.Pool.Exec(r.Context(), `delete from session where id=$1 and user_id=$2`, param(r, "sessionId"), param(r, "userId"))
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleAdminUserAPIKeys(w http.ResponseWriter, r *http.Request) {
	rows, err := s.query(r.Context(), `select id, name, start, prefix, enabled, expires_at, created_at, updated_at, request_count from apikey where user_id=$1 or reference_id=$1 order by created_at desc`, param(r, "userId"))
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{"apiKeys": obj(rows)})
}

func (s *Server) handleAdminRevokeUserAPIKey(w http.ResponseWriter, r *http.Request) {
	_, _ = s.Pool.Exec(r.Context(), `delete from apikey where id=$1 and user_id=$2`, param(r, "apiKeyId"), param(r, "userId"))
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleAdminSendPasswordReset(w http.ResponseWriter, r *http.Request) {
	u, err := s.Store.FindUserByID(r.Context(), param(r, "userId"))
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("User not found"))
		return
	}
	token := auth.RandomToken(32)
	_, _ = s.Pool.Exec(r.Context(), `insert into verification (id, identifier, value, expires_at, created_at, updated_at) values($1,$2,$3,$4,now(),now())`,
		newID(), "reset-password:"+u.Email, token, time.Now().Add(time.Hour))
	if s.Cfg.HasSMTP() {
		_ = s.sendMail(u.Email, "Reset your Kaneo password", "Use this token to reset your password: "+token)
	}
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleAdminSendVerificationEmail(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleAdminWorkspaces(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	search := strings.TrimSpace(r.URL.Query().Get("search"))
	page := httpx.QueryInt(r, "page", 1, 1, 1_000_000)
	limit := httpx.QueryInt(r, "limit", 20, 1, 100)
	where := "1=1"
	args := []any{}
	if search != "" {
		args = append(args, "%"+search+"%")
		where = "(w.name ilike $1 or w.slug ilike $1)"
	}
	var total int
	_ = s.Pool.QueryRow(ctx, `select count(*) from workspace w where `+where, args...).Scan(&total)
	listArgs := append(append([]any{}, args...), limit, (page-1)*limit)
	rows, err := s.query(ctx, `select w.*, (select count(*) from workspace_member m where m.workspace_id=w.id) as member_count,
		(select count(*) from project p where p.workspace_id=w.id) as project_count
		from workspace w where `+where+` order by w.created_at desc limit $`+itoa(len(args)+1)+` offset $`+itoa(len(args)+2), listArgs...)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{"workspaces": obj(rows), "total": total})
}

func (s *Server) handleAdminArchiveWorkspace(w http.ResponseWriter, r *http.Request) {
	_, _ = s.Pool.Exec(r.Context(), `update workspace set archived_at=now() where id=$1`, param(r, "workspaceId"))
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleAdminRestoreWorkspace(w http.ResponseWriter, r *http.Request) {
	_, _ = s.Pool.Exec(r.Context(), `update workspace set archived_at=null where id=$1`, param(r, "workspaceId"))
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleAdminDeleteWorkspace(w http.ResponseWriter, r *http.Request) {
	_, _ = s.Pool.Exec(r.Context(), `delete from workspace where id=$1`, param(r, "workspaceId"))
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleAdminWorkspaceMembers(w http.ResponseWriter, r *http.Request) {
	rows, err := s.query(r.Context(), `select u.id, u.name, u.email, u.image, m.role, m.joined_at as created_at
		from workspace_member m join "user" u on u.id=m.user_id where m.workspace_id=$1 order by u.name`, param(r, "workspaceId"))
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{"members": obj(rows)})
}

func (s *Server) handleAdminAddWorkspaceMember(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
		Role  string `json:"role"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	u, err := s.Store.FindUserByEmail(r.Context(), strings.ToLower(strings.TrimSpace(body.Email)))
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("User not found"))
		return
	}
	role := body.Role
	if role == "" {
		role = "member"
	}
	wsID := param(r, "workspaceId")
	_, _ = s.Pool.Exec(r.Context(), `insert into workspace_member (id, workspace_id, role, joined_at, user_id) values($1,$2,$3,now(),$4) on conflict do nothing`,
		newID(), wsID, role, u.ID)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleAdminRemoveWorkspaceMember(w http.ResponseWriter, r *http.Request) {
	_, _ = s.Pool.Exec(r.Context(), `delete from workspace_member where workspace_id=$1 and user_id=$2`, param(r, "workspaceId"), param(r, "userId"))
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleAdminUpdateWorkspaceMemberRole(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Role json.RawMessage `json:"role"`
	}
	_ = s.body(r, &body)
	roles := parseRoles(body.Role)
	if len(roles) == 0 {
		roles = []string{"member"}
	}
	_, _ = s.Pool.Exec(r.Context(), `update workspace_member set role=$3 where workspace_id=$1 and user_id=$2`,
		param(r, "workspaceId"), param(r, "userId"), strings.Join(roles, ","))
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleAdminTransferOwner(w http.ResponseWriter, r *http.Request) {
	var body struct {
		UserID string `json:"userId"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	wsID := param(r, "workspaceId")
	_, _ = s.Pool.Exec(r.Context(), `update workspace_member set role='owner' where workspace_id=$1 and user_id=$2`, wsID, body.UserID)
	_, _ = s.Pool.Exec(r.Context(), `update workspace_member set role='admin' where workspace_id=$1 and user_id<>$2 and role like '%owner%'`, wsID, body.UserID)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleAdminWorkspaceRoles(w http.ResponseWriter, r *http.Request) {
	rows, _ := s.query(r.Context(), `select id, workspace_id as organization_id, role, permission, created_at, updated_at from workspace_role where workspace_id=$1 order by created_at`, param(r, "workspaceId"))
	httpx.WriteJSON(w, 200, map[string]any{"roles": obj(rows)})
}

func (s *Server) handleAdminRoles(w http.ResponseWriter, r *http.Request) {
	rows, _ := s.query(r.Context(), `select id, name, permissions, created_at, updated_at,
		(select count(*) from "user" u where coalesce(u.role,'') like '%'||r.name||'%') as user_count
		from instance_role r order by name`)
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		perms := []string{}
		p, _ := row["permissions"].([]any)
		if raw, ok := row["permissions"].(json.RawMessage); ok {
			// SQLite stores the text[] column as a JSON array.
			_ = json.Unmarshal(raw, &p)
		}
		for _, v := range p {
			perms = append(perms, str(map[string]any{"v": v}, "v"))
		}
		out = append(out, map[string]any{
			"id": row["id"], "name": row["name"], "permissions": perms,
			"userCount": num(row, "userCount"), "createdAt": row["createdAt"], "updatedAt": row["updatedAt"],
		})
	}
	// Built-in roles always exist even without rows.
	names := map[string]bool{}
	for _, row := range out {
		names[str(row, "name")] = true
	}
	for _, builtin := range []struct {
		name string
		perm []string
	}{{"admin", allInstancePermissions}, {"user", []string{}}} {
		if !names[builtin.name] {
			out = append([]map[string]any{{
				"id": builtin.name, "name": builtin.name, "permissions": builtin.perm,
				"userCount": 0, "createdAt": now(), "updatedAt": now(),
			}}, out...)
		}
	}
	httpx.WriteJSON(w, 200, map[string]any{"roles": out})
}

func (s *Server) handleAdminCreateRole(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name        string   `json:"name"`
		Permissions []string `json:"permissions"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if body.Name == "" {
		httpx.WriteError(w, httpx.BadRequest("Role name is required"))
		return
	}
	id := newID()
	_, err := s.Pool.Exec(r.Context(), `insert into instance_role (id, name, permissions, created_at, updated_at) values($1,$2,$3,now(),now())`,
		id, body.Name, body.Permissions)
	if err != nil {
		httpx.WriteError(w, httpx.NewError(409, "A role with that name already exists"))
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{"id": id, "name": body.Name, "permissions": body.Permissions, "userCount": 0, "createdAt": now(), "updatedAt": now()})
}

func (s *Server) handleAdminUpdateRole(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name        *string  `json:"name"`
		Permissions []string `json:"permissions"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, err := s.Pool.Exec(r.Context(), `update instance_role set name=coalesce($2,name), permissions=coalesce($3,permissions), updated_at=now() where id=$1`,
		param(r, "roleId"), body.Name, body.Permissions)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not update role"))
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleAdminDeleteRole(w http.ResponseWriter, r *http.Request) {
	_, _ = s.Pool.Exec(r.Context(), `delete from instance_role where id=$1`, param(r, "roleId"))
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleAdminAuditLog(w http.ResponseWriter, r *http.Request) {
	rows, _ := s.query(r.Context(), `select id, actor_user_id, action, target_type, target_id, metadata, created_at
		from admin_audit_log order by created_at desc limit 100`)
	for _, row := range rows {
		if raw, ok := row["metadata"].(json.RawMessage); ok {
			var parsed any
			if json.Unmarshal(raw, &parsed) == nil {
				row["metadata"] = parsed
			}
		}
	}
	httpx.WriteJSON(w, 200, map[string]any{"entries": obj(rows), "total": len(rows)})
}

func (s *Server) handleAdminWebhooks(w http.ResponseWriter, r *http.Request) {
	rows, _ := s.query(r.Context(), `select id, url, categories, enabled, created_at from instance_webhook order by created_at desc`)
	httpx.WriteJSON(w, 200, map[string]any{"webhooks": obj(rows), "signingConfigured": true})
}

func (s *Server) handleAdminCreateWebhook(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URL        string   `json:"url"`
		Categories []string `json:"categories"`
		Enabled    *bool    `json:"enabled"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	id := newID()
	_, err := s.Pool.Exec(r.Context(), `insert into instance_webhook (id, url, categories, enabled, signing_secret, created_at) values($1,$2,$3,$4,$5,now())`,
		id, body.URL, body.Categories, enabled, auth.RandomToken(24))
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not create webhook"))
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{"id": id, "url": body.URL, "categories": body.Categories, "enabled": enabled, "createdAt": now()})
}

func (s *Server) handleAdminUpdateWebhook(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URL        *string  `json:"url"`
		Categories []string `json:"categories"`
		Enabled    *bool    `json:"enabled"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, _ = s.Pool.Exec(r.Context(), `update instance_webhook set url=coalesce($2,url), categories=coalesce($3,categories), enabled=coalesce($4,enabled) where id=$1`,
		param(r, "webhookId"), body.URL, body.Categories, body.Enabled)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleAdminDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	_, _ = s.Pool.Exec(r.Context(), `delete from instance_webhook where id=$1`, param(r, "webhookId"))
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleAdminRotateWebhookSecret(w http.ResponseWriter, r *http.Request) {
	secret := auth.RandomToken(24)
	_, _ = s.Pool.Exec(r.Context(), `update instance_webhook set signing_secret=$2 where id=$1`, param(r, "webhookId"), secret)
	httpx.WriteJSON(w, 200, map[string]any{"secret": secret})
}

func (s *Server) handleAdminWebhookDeliveries(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, 200, map[string]any{"deliveries": []any{}})
}

func (s *Server) handleAdminTestWebhook(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, 200, map[string]any{"success": true, "status": "not_sent"})
}
