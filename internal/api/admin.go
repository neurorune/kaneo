package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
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

// customInstancePermissions are the permissions a custom role may hold.
// `roles:manage` belongs to the built-in admin role only.
var customInstancePermissions = []string{
	"users:read", "users:create", "users:update", "users:disable", "users:delete",
	"users:credentials", "users:sessions", "users:api_keys",
	"workspaces:read", "workspaces:manage", "workspaces:archive", "workspaces:delete",
	"audit:read", "system:read", "instance:settings",
}

// attemptWindow is a small in-memory fixed-window limiter for admin actions
// that send mail. It resets with the process, like the upstream limiter.
type attemptWindow struct {
	mu     sync.Mutex
	hits   map[string][]time.Time
	max    int
	window time.Duration
}

func (a *attemptWindow) take(key string) (bool, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	kept := a.hits[key][:0]
	for _, hit := range a.hits[key] {
		if now.Sub(hit) < a.window {
			kept = append(kept, hit)
		}
	}
	if len(kept) >= a.max {
		retry := int((a.window - now.Sub(kept[0])).Seconds()) + 1
		if retry < 1 {
			retry = 1
		}
		a.hits[key] = kept
		return false, retry
	}
	a.hits[key] = append(kept, now)
	return true, 0
}

var testEmailLimiter = &attemptWindow{hits: map[string][]time.Time{}, max: 5, window: 10 * time.Minute}

// parseStringList normalizes a JSON array column (text[] stored as JSON) or
// an already decoded slice.
func parseStringList(v any) []string {
	out := []string{}
	switch x := v.(type) {
	case []string:
		out = append(out, x...)
	case []any:
		for _, item := range x {
			if item != nil {
				out = append(out, fmt.Sprint(item))
			}
		}
	case json.RawMessage:
		_ = json.Unmarshal(x, &out)
	case string:
		if strings.HasPrefix(strings.TrimSpace(x), "[") {
			_ = json.Unmarshal([]byte(x), &out)
		} else if x != "" {
			out = append(out, x)
		}
	}
	return out
}

func (s *Server) countInstanceAdmins(ctx context.Context) int {
	var n int
	_ = s.Pool.QueryRow(ctx, `select count(*) from "user" where (','||coalesce(role,'')||',') like '%,admin,%'`).Scan(&n)
	return n
}

// defaultInstanceRole is the role new accounts get when none is requested.
func (s *Server) defaultInstanceRole(ctx context.Context) string {
	st := s.instanceSettings(ctx)
	if roleID := str(st, "defaultRoleId"); roleID != "" {
		if row, err := s.queryOne(ctx, `select name from instance_role where id=$1`, roleID); err == nil {
			return str(row, "name")
		}
	}
	return "user"
}

// instanceRoleExists validates a role name against the built-ins and custom roles.
func (s *Server) instanceRoleExists(ctx context.Context, name string) bool {
	if name == "user" || name == "admin" {
		return true
	}
	if name == "" {
		return false
	}
	row, err := s.queryOne(ctx, `select id from instance_role where name=$1`, name)
	return err == nil && row != nil
}

// assertAssignableInstanceRole stops a caller from handing out a role more
// powerful than their own: only admins may assign the built-in admin role and
// custom roles must not exceed the caller's permissions.
func (s *Server) assertAssignableInstanceRole(ctx context.Context, role string) error {
	if role == "" || role == "user" {
		return nil
	}
	actorAdmin, granted := s.instanceAccess(ctx, userFrom(ctx))
	if role == "admin" {
		if !actorAdmin {
			return httpx.NewError(403, "Only administrators can make someone an administrator.").WithCode("ADMIN_ROLE_REQUIRED")
		}
		return nil
	}
	row, err := s.queryOne(ctx, `select permissions from instance_role where name=$1`, role)
	if err != nil {
		return httpx.BadRequest("This role does not exist.").WithCode("UNKNOWN_ROLE")
	}
	if actorAdmin {
		return nil
	}
	for _, permission := range parseStringList(row["permissions"]) {
		if !granted[permission] {
			return httpx.NewError(403, "You can't give a role with permissions you don't have.").WithCode("ROLE_EXCEEDS_YOUR_PERMISSIONS")
		}
	}
	return nil
}

// clientLink builds an absolute SPA URL from KANEO_CLIENT_URL.
func (s *Server) clientLink(path string) string {
	base := s.Cfg.ClientURL
	if base == "" {
		base = "http://localhost:5173"
	}
	return strings.TrimRight(base, "/") + path
}

// createVerificationToken stores a single-use token in the verification table
// using the conventions the auth handlers read: identifier carries the purpose
// and email, value is the token.
func (s *Server) createVerificationToken(ctx context.Context, identifier, token string, ttl time.Duration) error {
	_, err := s.Pool.Exec(ctx, `insert into verification (id, identifier, value, expires_at, created_at, updated_at)
		values($1,$2,$3,$4,now(),now())`, newID(), identifier, token, time.Now().Add(ttl))
	return err
}

// passwordLinkToken creates a single-use reset-password token for userID,
// using the same verification row convention as the auth handlers
// (identifier "reset-password:<token>", value = user id).
func (s *Server) passwordLinkToken(ctx context.Context, userID string, ttl time.Duration) (string, error) {
	token := auth.RandomToken(32)
	_, _ = s.Pool.Exec(ctx, `delete from verification where identifier=$1 or (identifier like 'reset-password:%' and value=$2)`,
		"reset-password:"+token, userID)
	if err := s.createVerificationToken(ctx, "reset-password:"+token, userID, ttl); err != nil {
		return "", err
	}
	return token, nil
}

// contain secrets, tokens or links.
func (s *Server) recordAdminAudit(ctx context.Context, r *http.Request, action, targetType, targetID, targetLabel string, metadata map[string]any) {
	actorID := ""
	if u := userFrom(ctx); u != nil {
		actorID = u.ID
	}
	var actorName, actorEmail any
	if actorID != "" {
		row, err := s.queryOne(ctx, `select name, email from "user" where id=$1`, actorID)
		if err == nil {
			actorName, actorEmail = row["name"], row["email"]
		}
	}
	var meta any
	if metadata != nil {
		if raw, err := json.Marshal(metadata); err == nil {
			meta = string(raw)
		}
	}
	ip := ""
	if r != nil {
		ip = r.RemoteAddr
		if host, _, err := net.SplitHostPort(ip); err == nil {
			ip = host
		}
	}
	ua := ""
	if r != nil {
		ua = r.UserAgent()
		if len(ua) > 512 {
			ua = ua[:512]
		}
	}
	var actorArg any
	if actorID != "" {
		actorArg = actorID
	}
	var ipArg, uaArg any
	if ip != "" {
		ipArg = ip
	}
	if ua != "" {
		uaArg = ua
	}
	_, err := s.Pool.Exec(ctx, `insert into admin_audit_log
		(id, actor_user_id, actor_name, actor_email, action, target_type, target_id, target_label, metadata, ip_address, user_agent, created_at)
		values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,now())`,
		newID(), actorArg, actorName, actorEmail, action, targetType, nullableArg(targetID), nullableArg(targetLabel), meta, ipArg, uaArg)
	if err != nil {
		logErr("admin audit", err)
	}
}

func nullableArg(v string) any {
	if v == "" {
		return nil
	}
	return v
}

// integrationProviders mirrors the provider ids used by the SPA's project
// integration pages (web/dist Bo). The settings page renders one toggle per
// entry and persists disabled ones in instance_settings.disabled_integrations.
var integrationProviders = []map[string]string{
	{"type": "tangled", "name": "Tangled"},
	{"type": "github", "name": "GitHub"},
	{"type": "gitea", "name": "Gitea"},
	{"type": "gitlab", "name": "GitLab"},
	{"type": "slack", "name": "Slack"},
	{"type": "discord", "name": "Discord"},
	{"type": "mattermost", "name": "Mattermost"},
	{"type": "telegram", "name": "Telegram"},
	{"type": "webhook", "name": "Webhook"},
}

func (s *Server) handleAdminOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var users, active, deactivated, workspaces, archived, admins int
	_ = s.Pool.QueryRow(ctx, `select count(*) from "user"`).Scan(&users)
	_ = s.Pool.QueryRow(ctx, `select count(distinct user_id) from session where updated_at > strftime('%Y-%m-%d %H:%M:%f','now','-30 days')`).Scan(&active)
	_ = s.Pool.QueryRow(ctx, `select count(*) from "user" where coalesce(banned,false)=true`).Scan(&deactivated)
	_ = s.Pool.QueryRow(ctx, `select count(*) from workspace`).Scan(&workspaces)
	_ = s.Pool.QueryRow(ctx, `select count(*) from workspace where archived_at is not null`).Scan(&archived)
	_ = s.Pool.QueryRow(ctx, `select count(*) from "user" where (','||coalesce(role,'')||',') like '%,admin,%'`).Scan(&admins)
	recent, _ := s.query(ctx, `select id, name, email, image, created_at from "user" order by created_at desc limit 5`)

	dbStatus := "ok"
	if err := s.Pool.Ping(ctx); err != nil {
		dbStatus = "down"
	}
	emailStatus := "not_configured"
	if s.Cfg.HasSMTP() {
		emailStatus = "ok"
	}
	st := s.instanceSettings(ctx)
	warnings := []string{}
	if !s.Cfg.HasSMTP() {
		warnings = append(warnings, "smtp_not_configured")
		if boolean(st, "registrationEnabled") {
			warnings = append(warnings, "registration_without_email")
		}
	}
	if admins < 2 {
		warnings = append(warnings, "no_second_admin")
	}
	actions, _ := s.adminAuditEntries(ctx, adminAuditFilter{}, 1, 5)

	httpx.WriteJSON(w, 200, map[string]any{
		"users":      map[string]any{"total": users, "activeLast30Days": active, "deactivated": deactivated},
		"workspaces": map[string]any{"total": workspaces, "archived": archived},
		"warnings":   warnings,
		"services": map[string]any{
			"checkedAt": now(), "api": "ok", "database": dbStatus, "realtime": "ok",
			"redis": "not_configured", "email": emailStatus, "storage": "ok",
		},
		"recentUsers":   obj(recent),
		"recentActions": actions,
	})
}

func (s *Server) handleAdminAccess(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	isAdmin, granted := s.instanceAccess(r.Context(), u)
	perms := []string{}
	if isAdmin {
		perms = append(perms, allInstancePermissions...)
	} else {
		for _, permission := range customInstancePermissions {
			if granted[permission] {
				perms = append(perms, permission)
			}
		}
	}
	httpx.WriteJSON(w, 200, map[string]any{"permissions": perms})
}

// realtimeStats summarizes the in-process websocket hub.
func (s *Server) realtimeStats() (connections, connectedUsers int) {
	if s.Hub == nil {
		return 0, 0
	}
	s.Hub.mu.RLock()
	defer s.Hub.mu.RUnlock()
	for _, sockets := range s.Hub.projects {
		connections += len(sockets)
	}
	for _, sockets := range s.Hub.users {
		connections += len(sockets)
	}
	for _, sockets := range s.Hub.users {
		if len(sockets) > 0 {
			connectedUsers++
		}
	}
	return connections, connectedUsers
}

// probeEmail checks that the configured SMTP host accepts a TCP connection.
// It reports only a status and an error code, never the host or credentials.
func (s *Server) probeEmail(timeout time.Duration) map[string]any {
	if !s.Cfg.HasSMTP() {
		return map[string]any{"status": "not_configured", "configured": false, "errorCode": nil}
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(s.Cfg.SMTPHost, itoa(s.Cfg.SMTPPort)), timeout)
	if err != nil {
		return map[string]any{"status": "down", "configured": true, "errorCode": "UNREACHABLE"}
	}
	_ = conn.Close()
	return map[string]any{"status": "ok", "configured": true, "errorCode": nil}
}

func (s *Server) handleAdminSystem(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	started := time.Now()
	dbStatus := "ok"
	dbError := any(nil)
	if err := s.Pool.Ping(ctx); err != nil {
		dbStatus = "down"
		dbError = "UNREACHABLE"
	}
	latency := int(time.Since(started).Milliseconds())
	var users, workspaces, tasks int
	_ = s.Pool.QueryRow(ctx, `select count(*) from "user"`).Scan(&users)
	_ = s.Pool.QueryRow(ctx, `select count(*) from workspace`).Scan(&workspaces)
	_ = s.Pool.QueryRow(ctx, `select count(*) from task`).Scan(&tasks)

	st := s.instanceSettings(ctx)
	registration := boolean(st, "registrationEnabled")
	passwordRegistration := boolean(st, "passwordRegistrationEnabled")
	workspaceCreation := !boolean(st, "workspaceCreationRestricted")
	loginForm := !s.Cfg.DisableLoginForm
	providers := []map[string]any{}
	for _, p := range []struct {
		id, name string
		ok       bool
	}{
		{"github", "GitHub", s.Cfg.GithubOAuthClientID != "" && s.Cfg.GithubOAuthClientSecret != ""},
		{"google", "Google", s.Cfg.GoogleClientID != "" && s.Cfg.GoogleClientSecret != ""},
		{"discord", "Discord", s.Cfg.DiscordClientID != "" && s.Cfg.DiscordClientSecret != ""},
	} {
		status := "not_configured"
		if p.ok {
			status = "ok"
		}
		providers = append(providers, map[string]any{"id": p.id, "name": p.name, "status": status})
	}
	connections, connectedUsers := s.realtimeStats()
	integrations := []map[string]any{}
	for _, provider := range integrationProviders {
		var connected int
		_ = s.Pool.QueryRow(ctx, `select count(*) from integration where type=$1 and coalesce(is_active,1)=1`, provider["type"]).Scan(&connected)
		integrations = append(integrations, map[string]any{
			"type": provider["type"], "name": provider["name"], "status": "ok",
			"requiresInstanceSetup": false, "connectedProjects": connected,
		})
	}

	httpx.WriteJSON(w, 200, map[string]any{
		"checkedAt": now(),
		"version":   s.Cfg.Version,
		"api": map[string]any{
			"status": "ok", "uptimeSeconds": int(time.Since(s.Cfg.StartedAt).Seconds()), "nodeVersion": runtime.Version(),
		},
		"database": map[string]any{
			"status": dbStatus, "latencyMs": latency, "serverVersion": "SQLite",
			"migrationsApplied": nil, "errorCode": dbError,
		},
		"realtime": map[string]any{
			"status": "ok", "adapter": "in-memory", "connections": connections, "connectedUsers": connectedUsers,
		},
		"redis":   map[string]any{"status": "not_configured", "mode": nil, "errorCode": nil},
		"email":   s.probeEmail(2 * time.Second),
		"storage": map[string]any{"status": "ok", "configured": true, "driver": "local", "errorCode": nil},
		"auth": map[string]any{
			"passwordSignIn":       loginForm,
			"emailOtpSignIn":       s.Cfg.HasSMTP() && !s.Cfg.DisableEmailOTPSignIn && loginForm,
			"registration":         registration,
			"passwordRegistration": registration && passwordRegistration && loginForm,
			"guestAccess":          !s.Cfg.DisableGuestAccess && registration && passwordRegistration && loginForm,
			"workspaceCreation":    workspaceCreation,
			"providers":            providers,
		},
		"integrations": integrations,
		"counts":       map[string]any{"users": users, "workspaces": workspaces, "tasks": tasks},
	})
}

func (s *Server) handleAdminTestEmail(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	if u == nil {
		httpx.WriteError(w, httpx.NewError(401, "Unauthorized"))
		return
	}
	// Upstream takes no recipient: the test always goes to the caller's own
	// address so it can't be used to relay mail. Any body is ignored.
	if !s.Cfg.HasSMTP() {
		httpx.WriteError(w, httpx.NewError(409, "Email is not configured on this instance. Set SMTP_HOST and SMTP_FROM, then restart Kaneo.").WithCode("SMTP_NOT_CONFIGURED"))
		return
	}
	if allowed, retry := testEmailLimiter.take(u.ID); !allowed {
		w.Header().Set("Retry-After", itoa(retry))
		httpx.WriteError(w, httpx.NewError(429, fmt.Sprintf("Too many test emails. Try again in %d seconds.", retry)).WithCode("RATE_LIMITED"))
		return
	}
	to := u.Email
	if err := s.sendMail(to, "Kaneo test email", "This is a test email from your Kaneo instance."); err != nil {
		s.logMailError("admin test email", err)
		httpx.WriteError(w, httpx.NewError(502, "The mail server did not accept the test email. Check the SMTP settings and the API logs.").WithCode("SMTP_SEND_FAILED"))
		return
	}
	s.recordAdminAudit(r.Context(), r, "email.test_sent", "user", u.ID, to, nil)
	httpx.WriteJSON(w, 200, map[string]any{"sent": true, "to": to})
}

// logMailError logs a delivery failure with credentials redacted.
func (s *Server) logMailError(where string, err error) {
	if err == nil {
		return
	}
	message := err.Error()
	for _, secret := range []string{s.Cfg.SMTPPassword, s.Cfg.AuthSecret} {
		if secret != "" {
			message = strings.ReplaceAll(message, secret, "[redacted]")
		}
	}
	logErr(where, fmt.Errorf("%s", message))
}

// adminSettings builds the shape consumed by the SPA's Administration >
// Settings page. instanceSettings() returns the raw row, which is missing
// several derived fields the page reads unconditionally (roles,
// lockedByEnv, integrationProviders, ...).
func (s *Server) adminSettings(ctx context.Context) map[string]any {
	st := s.instanceSettings(ctx)

	roles := []string{}
	if rows, err := s.query(ctx, `select name from instance_role order by name`); err == nil {
		for _, row := range rows {
			if name := str(row, "name"); name != "" {
				roles = append(roles, name)
			}
		}
	}

	defaultRole := "user"
	if roleID := str(st, "defaultRoleId"); roleID != "" {
		if row, err := s.queryOne(ctx, `select name from instance_role where id=$1`, roleID); err == nil {
			defaultRole = str(row, "name")
		}
	}

	var instanceURL any
	if s.Cfg.ClientURL != "" {
		instanceURL = s.Cfg.ClientURL
	}

	return map[string]any{
		"instanceName":                st["instanceName"],
		"instanceUrl":                 instanceURL,
		"registrationEnabled":         boolean(st, "registrationEnabled"),
		"passwordRegistrationEnabled": boolean(st, "passwordRegistrationEnabled"),
		"requireEmailVerification":    boolean(st, "requireEmailVerification"),
		"workspaceCreationRestricted": boolean(st, "workspaceCreationRestricted"),
		"defaultRole":                 defaultRole,
		"roles":                       roles,
		"disabledIntegrations":        stringSlice(st, "disabledIntegrations"),
		"integrationProviders":        integrationProviders,
		"lockedByEnv":                 s.lockedByEnv(),
		"emailDeliveryConfigured":     s.Cfg.HasSMTP(),
	}
}

func (s *Server) handleAdminSettings(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, 200, s.adminSettings(r.Context()))
}

func (s *Server) handleAdminUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if len(body) == 0 {
		httpx.WriteError(w, httpx.BadRequest("Nothing to update"))
		return
	}
	for _, key := range s.lockedByEnv() {
		if _, ok := body[key]; ok {
			httpx.WriteError(w, httpx.NewError(409, "An environment variable sets this option.").WithCode("SETTING_LOCKED_BY_ENV"))
			return
		}
	}
	ctx := r.Context()
	if raw, ok := body["requireEmailVerification"].(bool); ok && raw && !s.Cfg.HasSMTP() {
		httpx.WriteError(w, httpx.BadRequest("Email verification needs SMTP to be configured.").WithCode("EMAIL_DELIVERY_NOT_CONFIGURED"))
		return
	}
	defaultRole, hasDefaultRole := body["defaultRole"].(string)
	if hasDefaultRole && defaultRole == "admin" {
		httpx.WriteError(w, httpx.BadRequest("New users can't become administrators by default.").WithCode("ADMIN_DEFAULT_ROLE"))
		return
	}
	if hasDefaultRole && defaultRole != "" && defaultRole != "user" {
		if row, err := s.queryOne(ctx, `select id from instance_role where name=$1`, defaultRole); err != nil || row == nil {
			httpx.WriteError(w, httpx.BadRequest("Unknown role.").WithCode("UNKNOWN_ROLE"))
			return
		}
	}
	if hasDefaultRole {
		if err := s.assertAssignableInstanceRole(ctx, defaultRole); err != nil {
			httpx.WriteError(w, err)
			return
		}
	}
	var disabledIntegrations []string
	hasDisabled := false
	if raw, ok := body["disabledIntegrations"]; ok {
		hasDisabled = true
		for _, item := range parseStringList(raw) {
			disabledIntegrations = append(disabledIntegrations, item)
		}
		disabledIntegrations = uniqueStrings(disabledIntegrations)
		known := map[string]bool{}
		for _, provider := range integrationProviders {
			known[provider["type"]] = true
		}
		for _, item := range disabledIntegrations {
			if !known[item] {
				httpx.WriteError(w, httpx.BadRequest("Unknown integration provider.").WithCode("UNKNOWN_INTEGRATION"))
				return
			}
		}
	}

	_, err := s.Pool.Exec(ctx, `insert into instance_settings (id) values('instance') on conflict (id) do nothing`)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not load settings"))
		return
	}
	current, err := s.storedInstanceSettings(ctx)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not load settings"))
		return
	}
	next := map[string]any{
		"instanceName":                current["instanceName"],
		"registrationEnabled":         boolean(current, "registrationEnabled"),
		"passwordRegistrationEnabled": boolean(current, "passwordRegistrationEnabled"),
		"requireEmailVerification":    boolean(current, "requireEmailVerification"),
		"workspaceCreationRestricted": boolean(current, "workspaceCreationRestricted"),
		"disabledIntegrations":        stringSlice(current, "disabledIntegrations"),
		"defaultRoleId":               current["defaultRoleId"],
	}
	changes := []map[string]any{}
	change := func(setting string, from, to any) {
		if fmt.Sprint(from) != fmt.Sprint(to) {
			changes = append(changes, map[string]any{"setting": setting, "from": from, "to": to})
		}
	}
	if raw, ok := body["instanceName"].(string); ok {
		name := strings.TrimSpace(raw)
		var value any
		if name != "" {
			value = name
		}
		change("instanceName", next["instanceName"], value)
		next["instanceName"] = value
	}
	for _, key := range []string{"registrationEnabled", "passwordRegistrationEnabled", "requireEmailVerification", "workspaceCreationRestricted"} {
		if raw, ok := body[key].(bool); ok {
			change(key, next[key], raw)
			next[key] = raw
		}
	}
	if hasDisabled {
		change("disabledIntegrations", next["disabledIntegrations"], disabledIntegrations)
		next["disabledIntegrations"] = disabledIntegrations
	}
	if hasDefaultRole {
		var roleID any
		if defaultRole != "" && defaultRole != "user" {
			row, _ := s.queryOne(ctx, `select id from instance_role where name=$1`, defaultRole)
			roleID = row["id"]
		}
		change("defaultRole", next["defaultRoleId"], roleID)
		next["defaultRoleId"] = roleID
	}
	if len(changes) > 0 {
		disabledJSON, _ := json.Marshal(next["disabledIntegrations"])
		_, err = s.Pool.Exec(ctx, `update instance_settings set
			instance_name=$1, registration_enabled=$2, password_registration_enabled=$3,
			require_email_verification=$4, workspace_creation_restricted=$5,
			disabled_integrations=$6, default_role_id=$7, updated_at=now() where id='instance'`,
			next["instanceName"], next["registrationEnabled"], next["passwordRegistrationEnabled"],
			next["requireEmailVerification"], next["workspaceCreationRestricted"], string(disabledJSON), next["defaultRoleId"])
		if err != nil {
			httpx.WriteError(w, httpx.Internal("Could not update settings"))
			return
		}
		s.recordAdminAudit(ctx, r, "instance.settings_updated", "instance", "", "", map[string]any{"changes": changes})
	}
	s.handleAdminSettings(w, r)
}

func (s *Server) adminUserJSON(ctx context.Context, row map[string]any) map[string]any {
	signInMethods := []string{}
	if id := str(row, "id"); id != "" {
		if rows, err := s.query(ctx, `select distinct provider_id from account where user_id=$1 order by provider_id`, id); err == nil {
			for _, account := range rows {
				if provider := str(account, "providerId"); provider != "" {
					signInMethods = append(signInMethods, provider)
				}
			}
		}
	}
	return map[string]any{
		"id":             row["id"],
		"name":           row["name"],
		"email":          row["email"],
		"emailVerified":  row["emailVerified"],
		"image":          row["image"],
		"role":           row["role"],
		"banned":         row["banned"],
		"banReason":      row["banReason"],
		"banExpires":     row["banExpires"],
		"isAnonymous":    boolean(row, "isAnonymous"),
		"signInMethods":  signInMethods,
		"createdAt":      row["createdAt"],
		"updatedAt":      row["updatedAt"],
		"lastActiveAt":   row["lastActiveAt"],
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
		args = append(args, "%"+escapeLike(search)+"%")
		conds = append(conds, "(u.name like $"+itoa(len(args))+" escape '\\' or u.email like $"+itoa(len(args))+" escape '\\')")
	}
	if status == "active" {
		conds = append(conds, "coalesce(u.banned,false)=false")
	} else if status == "deactivated" {
		conds = append(conds, "coalesce(u.banned,false)=true")
	}
	if role != "" {
		switch role {
		case "admin":
			conds = append(conds, "(','||coalesce(u.role,'')||',') like '%,admin,%'")
		case "user":
			conds = append(conds, "(coalesce(u.role,'')='' or coalesce(u.role,'')='user')")
		default:
			args = append(args, "%,"+escapeLike(role)+",%")
			conds = append(conds, "(','||coalesce(u.role,'')||',') like $"+itoa(len(args))+" escape '\\'")
		}
	}
	switch r.URL.Query().Get("emailVerified") {
	case "true":
		conds = append(conds, "coalesce(u.email_verified,false)=true")
	case "false":
		conds = append(conds, "coalesce(u.email_verified,false)=false")
	}
	where := strings.Join(conds, " and ")
	var total int
	_ = s.Pool.QueryRow(ctx, `select count(*) from "user" u where `+where, args...).Scan(&total)
	listArgs := append(append([]any{}, args...), limit, (page-1)*limit)
	rows, err := s.query(ctx, `select u.*, (select count(*) from workspace_member m where m.user_id=u.id) as workspace_count,
		(select count(*) from session se where se.user_id=u.id and se.expires_at > now()) as session_count,
		(select max(se.updated_at) from session se where se.user_id=u.id) as last_active_at
		from "user" u where `+where+` order by u.created_at desc, u.id desc limit $`+itoa(len(args)+1)+` offset $`+itoa(len(args)+2), listArgs...)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, s.adminUserJSON(ctx, row))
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
	ctx := r.Context()
	email := strings.ToLower(strings.TrimSpace(body.Email))
	if email == "" || !strings.Contains(email, "@") {
		httpx.WriteError(w, httpx.BadRequest("Invalid email"))
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = strings.Split(email, "@")[0]
	}
	if body.Password != "" && len(body.Password) < 8 {
		httpx.WriteError(w, httpx.BadRequest("Password must be at least 8 characters"))
		return
	}
	if existing, _ := s.Store.FindUserByEmail(ctx, email); existing != nil {
		httpx.WriteError(w, httpx.NewError(409, "A user with this email address already exists.").WithCode("USER_ALREADY_EXISTS"))
		return
	}
	role := strings.TrimSpace(body.Role)
	if role == "" {
		role = s.defaultInstanceRole(ctx)
	}
	if !s.instanceRoleExists(ctx, role) {
		httpx.WriteError(w, httpx.BadRequest("This role does not exist.").WithCode("UNKNOWN_ROLE"))
		return
	}
	if err := s.assertAssignableInstanceRole(ctx, role); err != nil {
		httpx.WriteError(w, err)
		return
	}

	withPassword := s.createsPasswordAccounts(ctx)
	u := &auth.User{ID: newID(), Name: name, Email: email, Role: &role}
	u.EmailVerified = !withPassword
	if body.Password != "" {
		u.EmailVerified = true
	}
	if err := s.Store.CreateUser(ctx, u, body.Password); err != nil {
		if isUniqueViolation(err) {
			httpx.WriteError(w, httpx.NewError(409, "A user with this email address already exists.").WithCode("USER_ALREADY_EXISTS"))
			return
		}
		httpx.WriteError(w, httpx.Internal("Could not create user"))
		return
	}
	signIn := "single_sign_on"
	if withPassword {
		signIn = "password_link"
	}
	s.recordAdminAudit(ctx, r, "user.created", "user", u.ID, email, map[string]any{"name": name, "role": role, "signIn": signIn})

	passwordSetupEmail := "not_needed"
	if withPassword {
		passwordSetupEmail = "not_configured"
		if s.Cfg.HasSMTP() {
			const setupLifetime = 48 * time.Hour
			token, err := s.passwordLinkToken(ctx, u.ID, setupLifetime)
			if err != nil {
				passwordSetupEmail = "failed"
			} else {
				link := s.clientLink("/auth/reset-password?token=" + url.QueryEscape(token))
				subject, mailBody := passwordResetEmail(s.instanceName(ctx), link, setupLifetime)
				if err := s.sendMail(email, subject, mailBody); err != nil {
					s.logMailError("admin create user setup email", err)
					passwordSetupEmail = "failed"
				} else {
					passwordSetupEmail = "sent"
				}
			}
		}
	}
	row, _ := s.queryOne(ctx, `select * from "user" where id=$1`, u.ID)
	httpx.WriteJSON(w, 201, map[string]any{
		"user":               s.adminUserJSON(ctx, row),
		"passwordSetupEmail": passwordSetupEmail,
	})
}

// createsPasswordAccounts mirrors upstream: new accounts get a password link
// only when password registration and the login form are both available.
func (s *Server) createsPasswordAccounts(ctx context.Context) bool {
	return !s.Cfg.DisableLoginForm && boolean(s.instanceSettings(ctx), "passwordRegistrationEnabled")
}

func (s *Server) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := param(r, "userId")
	actor := userFrom(ctx)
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
	target, err := s.queryOne(ctx, `select * from "user" where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("User not found"))
		return
	}
	if body.Role != nil && actor != nil && actor.ID == id && *body.Role != str(target, "role") {
		httpx.WriteError(w, httpx.BadRequest("You cannot change your own role.").WithCode("YOU_CANNOT_CHANGE_YOUR_OWN_ROLE"))
		return
	}
	if body.Role != nil && !s.instanceRoleExists(ctx, *body.Role) {
		httpx.WriteError(w, httpx.BadRequest("This role does not exist.").WithCode("UNKNOWN_ROLE"))
		return
	}
	if body.Role != nil {
		if err := s.assertAssignableInstanceRole(ctx, *body.Role); err != nil {
			httpx.WriteError(w, err)
			return
		}
	}
	if body.Role != nil && instanceAdminRole(str(target, "role")) && !instanceAdminRole(*body.Role) && s.countInstanceAdmins(ctx) <= 1 {
		httpx.WriteError(w, httpx.BadRequest("The instance must have at least one administrator.").WithCode("CANNOT_REMOVE_LAST_ADMIN"))
		return
	}

	setEmail := false
	email := ""
	if body.Email != nil {
		email = strings.ToLower(strings.TrimSpace(*body.Email))
		if email == "" || !strings.Contains(email, "@") {
			httpx.WriteError(w, httpx.BadRequest("Invalid email"))
			return
		}
		if email != strings.ToLower(str(target, "email")) {
			if existing, _ := s.Store.FindUserByEmail(ctx, email); existing != nil && existing.ID != id {
				httpx.WriteError(w, httpx.NewError(409, "A user with this email address already exists.").WithCode("USER_ALREADY_EXISTS"))
				return
			}
			setEmail = true
		}
	}

	var nameArg, emailArg, roleArg any
	if body.Name != nil {
		nameArg = strings.TrimSpace(*body.Name)
	}
	if setEmail {
		emailArg = email
	}
	if body.Role != nil {
		roleArg = *body.Role
	}
	verifiedArg := any(nil)
	if setEmail {
		// A new address has to be confirmed again.
		verifiedArg = false
	} else if body.EmailVerified != nil {
		verifiedArg = *body.EmailVerified
	}
	_, err = s.Pool.Exec(ctx, `update "user" set name=coalesce($2,name), email=coalesce($3,email),
		role=coalesce($4,role), email_verified=coalesce($5,email_verified), updated_at=now() where id=$1`,
		id, nameArg, emailArg, roleArg, verifiedArg)
	if err != nil {
		if isUniqueViolation(err) {
			httpx.WriteError(w, httpx.NewError(409, "A user with this email address already exists.").WithCode("USER_ALREADY_EXISTS"))
			return
		}
		httpx.WriteError(w, httpx.Internal("Could not update user"))
		return
	}
	if roleArg != nil && fmt.Sprint(roleArg) != str(target, "role") {
		s.recordAdminAudit(ctx, r, "user.role_changed", "user", id, emailOr(target, email), map[string]any{"from": target["role"], "to": roleArg})
	}
	fields := []string{}
	metadata := map[string]any{}
	if nameArg != nil && fmt.Sprint(nameArg) != str(target, "name") {
		fields = append(fields, "name")
		metadata["name"] = map[string]any{"from": target["name"], "to": nameArg}
	}
	if setEmail {
		fields = append(fields, "email", "emailVerified")
		metadata["email"] = map[string]any{"from": target["email"], "to": email}
	}
	if body.EmailVerified != nil && !setEmail {
		fields = append(fields, "emailVerified")
	}
	if len(fields) > 0 {
		metadata["fields"] = fields
		s.recordAdminAudit(ctx, r, "user.updated", "user", id, emailOr(target, email), metadata)
	}
	row, _ := s.queryOne(ctx, `select * from "user" where id=$1`, id)
	httpx.WriteJSON(w, 200, s.adminUserJSON(ctx, row))
}

func emailOr(row map[string]any, fallback string) string {
	if email := str(row, "email"); email != "" {
		return email
	}
	return fallback
}

func (s *Server) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := param(r, "userId")
	actor := userFrom(ctx)
	if actor != nil && id == actor.ID {
		httpx.WriteError(w, httpx.BadRequest("You cannot remove yourself.").WithCode("YOU_CANNOT_REMOVE_YOURSELF"))
		return
	}
	target, err := s.queryOne(ctx, `select id, name, email, role from "user" where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("User not found"))
		return
	}
	if instanceAdminRole(str(target, "role")) && s.countInstanceAdmins(ctx) <= 1 {
		httpx.WriteError(w, httpx.BadRequest("The instance must have at least one administrator.").WithCode("CANNOT_REMOVE_LAST_ADMIN"))
		return
	}
	var sharedOwned int
	_ = s.Pool.QueryRow(ctx, `select count(*) from workspace_member m
		where m.user_id=$1 and (','||m.role||',') like '%,owner,%'
		and (select count(*) from workspace_member x where x.workspace_id=m.workspace_id) > 1`, id).Scan(&sharedOwned)
	if sharedOwned > 0 {
		httpx.WriteError(w, httpx.NewError(409, "Transfer ownership of this user's shared workspaces first.").WithCode("WORKSPACE_OWNER_REQUIRED"))
		return
	}
	// Workspaces where this user is the only member go away with them.
	rows, _ := s.query(ctx, `select w.id from workspace w join workspace_member m on m.workspace_id=w.id
		where m.user_id=$1 and (select count(*) from workspace_member x where x.workspace_id=w.id)=1`, id)
	for _, row := range rows {
		_, _ = s.Pool.Exec(ctx, `delete from workspace where id=$1`, str(row, "id"))
	}
	for _, q := range []string{
		`delete from session where user_id=$1`, `delete from account where user_id=$1`,
		`delete from workspace_member where user_id=$1`, `delete from workspace_member_access where user_id=$1`,
		`delete from workspace_member_project where user_id=$1`,
		`delete from apikey where user_id=$1 or reference_id=$1`,
		`delete from notification where user_id=$1`,
		`delete from "user" where id=$1`,
	} {
		_, _ = s.Pool.Exec(ctx, q, id)
	}
	s.recordAdminAudit(ctx, r, "user.deleted", "user", id, str(target, "email"), map[string]any{"name": target["name"]})
	httpx.WriteJSON(w, 200, map[string]any{"id": id})
}

func (s *Server) handleAdminUserStatus(w http.ResponseWriter, r *http.Request, banned bool) {
	ctx := r.Context()
	id := param(r, "userId")
	actor := userFrom(ctx)
	if actor != nil && id == actor.ID {
		if banned {
			httpx.WriteError(w, httpx.BadRequest("You cannot deactivate yourself.").WithCode("YOU_CANNOT_BAN_YOURSELF"))
		} else {
			httpx.WriteError(w, httpx.BadRequest("You cannot reactivate yourself.").WithCode("YOU_CANNOT_UNBAN_YOURSELF"))
		}
		return
	}
	target, err := s.queryOne(ctx, `select id, email, role from "user" where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("User not found"))
		return
	}
	if banned && instanceAdminRole(str(target, "role")) && s.countInstanceAdmins(ctx) <= 1 {
		httpx.WriteError(w, httpx.BadRequest("The instance must have at least one administrator.").WithCode("CANNOT_REMOVE_LAST_ADMIN"))
		return
	}
	var reason any
	if banned {
		reason = "Deactivated by an instance administrator"
	}
	_, err = s.Pool.Exec(ctx, `update "user" set banned=$2, ban_reason=$3, ban_expires=null, updated_at=now() where id=$1`, id, banned, reason)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not update user"))
		return
	}
	if banned {
		_, _ = s.Pool.Exec(ctx, `delete from session where user_id=$1`, id)
		s.recordAdminAudit(ctx, r, "user.deactivated", "user", id, str(target, "email"), map[string]any{"reason": reason, "expiresAt": nil})
	} else {
		s.recordAdminAudit(ctx, r, "user.reactivated", "user", id, str(target, "email"), nil)
	}
	row, _ := s.queryOne(ctx, `select * from "user" where id=$1`, id)
	httpx.WriteJSON(w, 200, s.adminUserJSON(ctx, row))
}

func (s *Server) handleAdminDeactivateUser(w http.ResponseWriter, r *http.Request) {
	s.handleAdminUserStatus(w, r, true)
}

func (s *Server) handleAdminReactivateUser(w http.ResponseWriter, r *http.Request) {
	s.handleAdminUserStatus(w, r, false)
}

func (s *Server) handleAdminSetEmailVerified(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := param(r, "userId")
	var body struct {
		EmailVerified *bool `json:"emailVerified"`
	}
	_ = s.body(r, &body)
	target, err := s.queryOne(ctx, `select id, email, is_anonymous from "user" where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("User not found"))
		return
	}
	if boolean(target, "isAnonymous") {
		httpx.WriteError(w, httpx.NewError(409, "Guest accounts have no email address to verify.").WithCode("GUEST_ACCOUNT"))
		return
	}
	verified := true
	if body.EmailVerified != nil {
		verified = *body.EmailVerified
	}
	_, _ = s.Pool.Exec(ctx, `update "user" set email_verified=$2, updated_at=now() where id=$1`, id, verified)
	s.recordAdminAudit(ctx, r, "user.email_verified_changed", "user", id, str(target, "email"), map[string]any{"emailVerified": verified})
	row, _ := s.queryOne(ctx, `select * from "user" where id=$1`, id)
	httpx.WriteJSON(w, 200, s.adminUserJSON(ctx, row))
}

func (s *Server) handleAdminSetAvatar(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := param(r, "userId")
	target, err := s.queryOne(ctx, `select id, email from "user" where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("User not found"))
		return
	}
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
	avatarID := newID()
	_, err = s.Pool.Exec(ctx, `insert into user_avatar (id, user_id, mime_type, size, data, created_at, updated_at)
		values($1,$2,$3,$4,$5,now(),now())
		on conflict(user_id) do update set id=excluded.id, mime_type=excluded.mime_type,
			size=excluded.size, data=excluded.data, updated_at=now()`, avatarID, id, mimeType, len(data), data)
	if err != nil {
		logErr("admin avatar", err)
		httpx.WriteError(w, httpx.Internal("Could not store avatar"))
		return
	}
	url := "/api/user/avatar/" + avatarID
	_, _ = s.Pool.Exec(ctx, `update "user" set image=$2, updated_at=now() where id=$1`, id, url)
	s.recordAdminAudit(ctx, r, "user.avatar_changed", "user", id, str(target, "email"), nil)
	httpx.WriteJSON(w, 200, map[string]any{"image": url})
}

func (s *Server) handleAdminDeleteAvatar(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := param(r, "userId")
	target, err := s.queryOne(ctx, `select id, email, image from "user" where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("User not found"))
		return
	}
	tag, _ := s.Pool.Exec(ctx, `delete from user_avatar where user_id=$1`, id)
	_, _ = s.Pool.Exec(ctx, `update "user" set image=null, updated_at=now() where id=$1`, id)
	removed := tag.RowsAffected() > 0 || target["image"] != nil
	if removed {
		s.recordAdminAudit(ctx, r, "user.avatar_removed", "user", id, str(target, "email"), nil)
	}
	httpx.WriteJSON(w, 200, map[string]any{"removed": removed})
}

func (s *Server) handleAdminUserSessions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := param(r, "userId")
	if _, err := s.queryOne(ctx, `select id from "user" where id=$1`, id); err != nil {
		httpx.WriteError(w, httpx.NotFound("User not found"))
		return
	}
	current := identityFrom(ctx).Session
	rows, err := s.query(ctx, `select id, ip_address, user_agent, created_at, updated_at, expires_at from session where user_id=$1 order by updated_at desc`, id)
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
			"expiresAt": row["expiresAt"], "current": current != nil && current.ID == str(row, "id"),
		})
	}
	httpx.WriteJSON(w, 200, map[string]any{"sessions": out})
}

func (s *Server) handleAdminRevokeUserSessions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := param(r, "userId")
	target, err := s.queryOne(ctx, `select id, email from "user" where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("User not found"))
		return
	}
	keep := ""
	if current := identityFrom(ctx).Session; current != nil && current.UserID == id {
		keep = current.ID
	}
	tag, _ := s.Pool.Exec(ctx, `delete from session where user_id=$1 and id<>$2`, id, keep)
	if tag.RowsAffected() > 0 {
		s.recordAdminAudit(ctx, r, "session.revoked_all", "user", id, str(target, "email"), map[string]any{"count": tag.RowsAffected()})
	}
	httpx.WriteJSON(w, 200, map[string]any{"revoked": tag.RowsAffected()})
}

func (s *Server) handleAdminRevokeUserSession(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	userID := param(r, "userId")
	sessionID := param(r, "sessionId")
	if current := identityFrom(ctx).Session; current != nil && current.ID == sessionID {
		httpx.WriteError(w, httpx.NewError(409, "Sign out to end your current session"))
		return
	}
	target, err := s.queryOne(ctx, `select id, email from "user" where id=$1`, userID)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("User not found"))
		return
	}
	tag, _ := s.Pool.Exec(ctx, `delete from session where id=$1 and user_id=$2`, sessionID, userID)
	if tag.RowsAffected() == 0 {
		httpx.WriteError(w, httpx.NotFound("Session not found"))
		return
	}
	s.recordAdminAudit(ctx, r, "session.revoked", "user", userID, str(target, "email"), map[string]any{"sessionId": sessionID})
	httpx.WriteJSON(w, 200, map[string]any{"revoked": tag.RowsAffected()})
}

func (s *Server) handleAdminUserAPIKeys(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := param(r, "userId")
	if _, err := s.queryOne(ctx, `select id from "user" where id=$1`, id); err != nil {
		httpx.WriteError(w, httpx.NotFound("User not found"))
		return
	}
	rows, err := s.query(ctx, `select id, name, start, enabled, expires_at, last_request as last_used_at, created_at from apikey
		where reference_id=$1 or user_id=$1 order by created_at desc, id desc`, id)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	keys := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		keys = append(keys, map[string]any{
			"id": row["id"], "name": row["name"], "start": row["start"],
			"enabled": row["enabled"], "createdAt": row["createdAt"],
			"lastUsedAt": row["lastUsedAt"], "expiresAt": row["expiresAt"],
		})
	}
	httpx.WriteJSON(w, 200, map[string]any{"apiKeys": keys})
}

func (s *Server) handleAdminRevokeUserAPIKey(w http.ResponseWriter, r *http.Request) {
	tag, _ := s.Pool.Exec(r.Context(), `delete from apikey where id=$1 and user_id=$2`, param(r, "apiKeyId"), param(r, "userId"))
	if tag.RowsAffected() == 0 {
		httpx.WriteError(w, httpx.NotFound("API key not found"))
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{"revoked": tag.RowsAffected()})
}

func (s *Server) handleAdminSendPasswordReset(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u, err := s.Store.FindUserByID(ctx, param(r, "userId"))
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("User not found"))
		return
	}
	if s.Cfg.DisableLoginForm {
		httpx.WriteError(w, httpx.NewError(409, "Password sign-in is disabled on this instance.").WithCode("PASSWORD_SIGN_IN_DISABLED"))
		return
	}
	if emailErr := s.assertEmailDeliverable(ctx, u); emailErr != nil {
		httpx.WriteError(w, emailErr)
		return
	}
	token, err := s.passwordLinkToken(ctx, u.ID, time.Hour)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not create reset link"))
		return
	}
	if err := s.sendPasswordResetEmail(u.Email, s.instanceName(ctx), token); err != nil {
		s.logMailError("admin password reset email", err)
		httpx.WriteError(w, httpx.NewError(502, "The email could not be sent. Check the SMTP settings and try again.").WithCode("EMAIL_DELIVERY_FAILED"))
		return
	}
	s.recordAdminAudit(ctx, r, "user.password_reset_sent", "user", u.ID, u.Email, nil)
	httpx.WriteJSON(w, 200, map[string]any{"sent": true})
}

func (s *Server) handleAdminSendVerificationEmail(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u, err := s.Store.FindUserByID(ctx, param(r, "userId"))
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("User not found"))
		return
	}
	if u.EmailVerified {
		httpx.WriteError(w, httpx.NewError(409, "This email address is already verified.").WithCode("EMAIL_ALREADY_VERIFIED"))
		return
	}
	if emailErr := s.assertEmailDeliverable(ctx, u); emailErr != nil {
		httpx.WriteError(w, emailErr)
		return
	}
	// Reuse the auth handlers' token convention and link so the verify-email
	// endpoint accepts it.
	if err := s.sendVerificationEmail(ctx, u, ""); err != nil {
		s.logMailError("admin verification email", err)
		httpx.WriteError(w, httpx.NewError(502, "The email could not be sent. Check the SMTP settings and try again.").WithCode("EMAIL_DELIVERY_FAILED"))
		return
	}
	s.recordAdminAudit(ctx, r, "user.verification_sent", "user", u.ID, u.Email, nil)
	httpx.WriteJSON(w, 200, map[string]any{"sent": true})
}

// assertEmailDeliverable rejects guests (no real address) and instances
// without SMTP before an admin email is attempted.
func (s *Server) assertEmailDeliverable(ctx context.Context, u *auth.User) *httpx.Error {
	if u == nil {
		return httpx.NotFound("User not found")
	}
	if u.IsAnonymous != nil && *u.IsAnonymous {
		return httpx.NewError(409, "Guest accounts have no email address to send to.").WithCode("GUEST_ACCOUNT")
	}
	if !s.Cfg.HasSMTP() {
		return httpx.NewError(503, "Email delivery is not configured on this instance. Configure SMTP to send emails.").WithCode("EMAIL_DELIVERY_NOT_CONFIGURED")
	}
	return nil
}

func (s *Server) handleAdminWorkspaces(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	search := strings.TrimSpace(r.URL.Query().Get("search"))
	page := httpx.QueryInt(r, "page", 1, 1, 1_000_000)
	limit := httpx.QueryInt(r, "limit", 20, 1, 100)
	where := "1=1"
	args := []any{}
	if search != "" {
		args = append(args, "%"+escapeLike(search)+"%")
		where = "(w.name like $1 escape '\\' or w.slug like $1 escape '\\')"
	}
	var total int
	_ = s.Pool.QueryRow(ctx, `select count(*) from workspace w where `+where, args...).Scan(&total)
	listArgs := append(append([]any{}, args...), limit, (page-1)*limit)
	rows, err := s.query(ctx, `select w.*, (select count(*) from workspace_member m where m.workspace_id=w.id) as member_count,
		(select count(*) from project p where p.workspace_id=w.id) as project_count,
		(select coalesce(json_group_array(json_object('id', u.id, 'name', u.name, 'email', u.email)), '[]')
			from workspace_member m join "user" u on u.id=m.user_id
			where m.workspace_id=w.id and (','||m.role||',') like '%,owner,%') as owners
		from workspace w where `+where+` order by w.created_at desc limit $`+itoa(len(args)+1)+` offset $`+itoa(len(args)+2), listArgs...)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	for _, row := range rows {
		// SQLite returns the json_group_array text as a string; the SPA
		// expects owners to be an array.
		var owners []any
		if json.Unmarshal([]byte(fmt.Sprint(row["owners"])), &owners) == nil {
			row["owners"] = owners
		} else {
			row["owners"] = []any{}
		}
		// archivedBy is a user id in the table but an actor object in the API.
		if archivedByID := str(row, "archivedBy"); archivedByID != "" {
			if u, err := s.queryOne(ctx, `select id, name, email from "user" where id=$1`, archivedByID); err == nil {
				row["archivedBy"] = map[string]any{"id": u["id"], "name": u["name"], "email": u["email"]}
			} else {
				row["archivedBy"] = nil
			}
		} else {
			row["archivedBy"] = nil
		}
	}
	httpx.WriteJSON(w, 200, map[string]any{"workspaces": obj(rows), "total": total})
}

func (s *Server) handleAdminArchiveWorkspace(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := param(r, "workspaceId")
	ws, err := s.queryOne(ctx, `select * from workspace where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Workspace not found"))
		return
	}
	if ws["archivedAt"] != nil {
		httpx.WriteError(w, httpx.NewError(409, "The workspace is already archived").WithCode("WORKSPACE_ALREADY_ARCHIVED"))
		return
	}
	archivedAt := now()
	actorID := any(nil)
	if u := userFrom(ctx); u != nil {
		actorID = u.ID
	}
	_, _ = s.Pool.Exec(ctx, `update workspace set archived_at=$2, archived_by=$3 where id=$1`, id, archivedAt, actorID)
	s.recordAdminAudit(ctx, r, "workspace.archived", "workspace", id, str(ws, "name"), map[string]any{"slug": ws["slug"]})
	httpx.WriteJSON(w, 200, map[string]any{"id": id, "archivedAt": archivedAt})
}

func (s *Server) handleAdminRestoreWorkspace(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := param(r, "workspaceId")
	ws, err := s.queryOne(ctx, `select * from workspace where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Workspace not found"))
		return
	}
	if ws["archivedAt"] == nil {
		httpx.WriteError(w, httpx.NewError(409, "The workspace is not archived").WithCode("WORKSPACE_NOT_ARCHIVED"))
		return
	}
	_, _ = s.Pool.Exec(ctx, `update workspace set archived_at=null, archived_by=null where id=$1`, id)
	s.recordAdminAudit(ctx, r, "workspace.restored", "workspace", id, str(ws, "name"), map[string]any{"slug": ws["slug"], "archivedAt": ws["archivedAt"]})
	httpx.WriteJSON(w, 200, map[string]any{"id": id, "archivedAt": nil})
}

func (s *Server) handleAdminDeleteWorkspace(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := param(r, "workspaceId")
	ws, err := s.queryOne(ctx, `select id, name, slug from workspace where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Workspace not found"))
		return
	}
	_, _ = s.Pool.Exec(ctx, `delete from workspace where id=$1`, id)
	s.recordAdminAudit(ctx, r, "workspace.deleted", "workspace", id, str(ws, "name"), map[string]any{"slug": ws["slug"]})
	httpx.WriteJSON(w, 200, map[string]any{"id": id})
}

// adminWorkspaceMembers is the shared member list returned by the GET and by
// every membership mutation, so the SPA can replace its cache directly.
func (s *Server) adminWorkspaceMembers(ctx context.Context, wsID string) ([]map[string]any, error) {
	rows, err := s.query(ctx, `select u.id, m.user_id, u.name, u.email, u.image, m.role,
		m.joined_at as created_at, m.joined_at
		from workspace_member m join "user" u on u.id=m.user_id
		where m.workspace_id=$1 order by m.joined_at, u.id`, wsID)
	if err != nil {
		return nil, err
	}
	return obj(rows), nil
}

func (s *Server) requireAdminWorkspace(ctx context.Context, wsID string) (map[string]any, error) {
	ws, err := s.queryOne(ctx, `select id, name, slug from workspace where id=$1`, wsID)
	if err != nil {
		return nil, httpx.NotFound("Workspace not found")
	}
	return ws, nil
}

// assignableWorkspaceRole mirrors upstream isAssignableWorkspaceRole: a
// single built-in role or a custom role row, never owner or a comma list.
func (s *Server) assignableWorkspaceRole(ctx context.Context, wsID, role string) bool {
	if role == "" || strings.Contains(role, ",") || role == "owner" {
		return false
	}
	switch role {
	case "viewer", "member", "admin":
		return true
	}
	row, err := s.queryOne(ctx, `select id from workspace_role where workspace_id=$1 and role=$2 limit 1`, wsID, role)
	return err == nil && row != nil
}

func (s *Server) handleAdminWorkspaceMembers(w http.ResponseWriter, r *http.Request) {
	if _, err := s.requireAdminWorkspace(r.Context(), param(r, "workspaceId")); err != nil {
		httpx.WriteError(w, err)
		return
	}
	members, err := s.adminWorkspaceMembers(r.Context(), param(r, "workspaceId"))
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, 200, members)
}

func (s *Server) handleAdminAddWorkspaceMember(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wsID := param(r, "workspaceId")
	ws, err := s.requireAdminWorkspace(ctx, wsID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		UserID string `json:"userId"`
		Email  string `json:"email"`
		Role   string `json:"role"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var u *auth.User
	if strings.TrimSpace(body.UserID) != "" {
		u, err = s.Store.FindUserByID(ctx, strings.TrimSpace(body.UserID))
	} else {
		u, err = s.Store.FindUserByEmail(ctx, strings.ToLower(strings.TrimSpace(body.Email)))
	}
	if err != nil || u == nil {
		httpx.WriteError(w, httpx.NotFound("User not found"))
		return
	}
	role := strings.TrimSpace(body.Role)
	if role == "" {
		role = "member"
	}
	if existing, _ := s.queryOne(ctx, `select id from workspace_member where workspace_id=$1 and user_id=$2`, wsID, u.ID); existing != nil {
		httpx.WriteError(w, httpx.NewError(409, "This user is already a member of the workspace"))
		return
	}
	if !s.assignableWorkspaceRole(ctx, wsID, role) {
		httpx.WriteError(w, httpx.BadRequest("Unknown role. To make someone the owner, add them and then transfer ownership"))
		return
	}
	_, _ = s.Pool.Exec(ctx, `delete from workspace_member_access where workspace_id=$1 and user_id=$2`, wsID, u.ID)
	_, _ = s.Pool.Exec(ctx, `delete from workspace_member_project where workspace_id=$1 and user_id=$2`, wsID, u.ID)
	_, err = s.Pool.Exec(ctx, `insert into workspace_member (id, workspace_id, role, joined_at, user_id) values($1,$2,$3,now(),$4)`,
		newID(), wsID, role, u.ID)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not add member"))
		return
	}
	s.recordAdminAudit(ctx, r, "workspace.member_added", "workspace", wsID, str(ws, "name"), map[string]any{
		"member": map[string]any{"id": u.ID, "name": u.Name, "email": u.Email}, "role": role,
	})
	members, _ := s.adminWorkspaceMembers(ctx, wsID)
	httpx.WriteJSON(w, 200, members)
}

func (s *Server) handleAdminRemoveWorkspaceMember(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wsID := param(r, "workspaceId")
	userID := param(r, "userId")
	ws, err := s.requireAdminWorkspace(ctx, wsID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	member, err := s.queryOne(ctx, `select m.role, u.name, u.email from workspace_member m join "user" u on u.id=m.user_id
		where m.workspace_id=$1 and m.user_id=$2`, wsID, userID)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Member not found"))
		return
	}
	if roleListContains(str(member, "role"), "owner") {
		var owners int
		_ = s.Pool.QueryRow(ctx, `select count(*) from workspace_member where workspace_id=$1 and (','||role||',') like '%,owner,%'`, wsID).Scan(&owners)
		if owners <= 1 {
			httpx.WriteError(w, httpx.NewError(409, "Transfer ownership to another member before removing the only owner"))
			return
		}
	}
	_, _ = s.Pool.Exec(ctx, `delete from workspace_member where workspace_id=$1 and user_id=$2`, wsID, userID)
	_, _ = s.Pool.Exec(ctx, `delete from workspace_member_access where workspace_id=$1 and user_id=$2`, wsID, userID)
	_, _ = s.Pool.Exec(ctx, `delete from workspace_member_project where workspace_id=$1 and user_id=$2`, wsID, userID)
	s.recordAdminAudit(ctx, r, "workspace.member_removed", "workspace", wsID, str(ws, "name"), map[string]any{
		"member": map[string]any{"id": userID, "name": member["name"], "email": member["email"]}, "role": member["role"],
	})
	members, _ := s.adminWorkspaceMembers(ctx, wsID)
	httpx.WriteJSON(w, 200, members)
}

func (s *Server) handleAdminUpdateWorkspaceMemberRole(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wsID := param(r, "workspaceId")
	userID := param(r, "userId")
	ws, err := s.requireAdminWorkspace(ctx, wsID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		Role json.RawMessage `json:"role"`
	}
	_ = s.body(r, &body)
	roles := parseRoles(body.Role)
	role := ""
	if len(roles) > 0 {
		role = roles[0]
	}
	member, err := s.queryOne(ctx, `select m.role, u.name, u.email from workspace_member m join "user" u on u.id=m.user_id
		where m.workspace_id=$1 and m.user_id=$2`, wsID, userID)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Member not found"))
		return
	}
	if !s.assignableWorkspaceRole(ctx, wsID, role) {
		httpx.WriteError(w, httpx.BadRequest("Unknown role. Use the ownership transfer to make someone the owner"))
		return
	}
	if roleListContains(str(member, "role"), "owner") {
		var owners int
		_ = s.Pool.QueryRow(ctx, `select count(*) from workspace_member where workspace_id=$1 and (','||role||',') like '%,owner,%'`, wsID).Scan(&owners)
		if owners <= 1 {
			httpx.WriteError(w, httpx.NewError(409, "Transfer ownership to another member before changing the only owner's role"))
			return
		}
	}
	_, _ = s.Pool.Exec(ctx, `update workspace_member set role=$3 where workspace_id=$1 and user_id=$2`, wsID, userID, role)
	if str(member, "role") != role {
		s.recordAdminAudit(ctx, r, "workspace.member_role_changed", "workspace", wsID, str(ws, "name"), map[string]any{
			"member":       map[string]any{"id": userID, "name": member["name"], "email": member["email"]},
			"previousRole": member["role"], "role": role,
		})
	}
	members, _ := s.adminWorkspaceMembers(ctx, wsID)
	httpx.WriteJSON(w, 200, members)
}

func (s *Server) handleAdminTransferOwner(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wsID := param(r, "workspaceId")
	ws, err := s.requireAdminWorkspace(ctx, wsID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	var body struct {
		UserID string `json:"userId"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	target, err := s.queryOne(ctx, `select m.role, u.name, u.email from workspace_member m join "user" u on u.id=m.user_id
		where m.workspace_id=$1 and m.user_id=$2`, wsID, body.UserID)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Member not found"))
		return
	}
	var owners int
	_ = s.Pool.QueryRow(ctx, `select count(*) from workspace_member where workspace_id=$1 and (','||role||',') like '%,owner,%'`, wsID).Scan(&owners)
	if roleListContains(str(target, "role"), "owner") && owners <= 1 {
		httpx.WriteError(w, httpx.BadRequest("This member is already the workspace owner"))
		return
	}
	_, _ = s.Pool.Exec(ctx, `update workspace_member set role='admin' where workspace_id=$1 and user_id<>$2 and (','||role||',') like '%,owner,%'`, wsID, body.UserID)
	_, _ = s.Pool.Exec(ctx, `update workspace_member set role='owner' where workspace_id=$1 and user_id=$2`, wsID, body.UserID)
	_, _ = s.Pool.Exec(ctx, `delete from workspace_member_access where workspace_id=$1 and user_id=$2`, wsID, body.UserID)
	_, _ = s.Pool.Exec(ctx, `delete from workspace_member_project where workspace_id=$1 and user_id=$2`, wsID, body.UserID)
	s.recordAdminAudit(ctx, r, "workspace.owner_transferred", "workspace", wsID, str(ws, "name"), map[string]any{
		"member":       map[string]any{"id": body.UserID, "name": target["name"], "email": target["email"]},
		"previousRole": target["role"],
	})
	members, _ := s.adminWorkspaceMembers(ctx, wsID)
	httpx.WriteJSON(w, 200, members)
}

func (s *Server) handleAdminWorkspaceRoles(w http.ResponseWriter, r *http.Request) {
	if _, err := s.requireAdminWorkspace(r.Context(), param(r, "workspaceId")); err != nil {
		httpx.WriteError(w, err)
		return
	}
	roles := []string{"viewer", "member", "admin"}
	rows, _ := s.query(r.Context(), `select role from workspace_role where workspace_id=$1 order by role`, param(r, "workspaceId"))
	for _, row := range rows {
		if role := str(row, "role"); role != "" {
			roles = append(roles, role)
		}
	}
	roles = uniqueStrings(roles)
	filtered := []string{}
	for _, role := range roles {
		if role != "owner" {
			filtered = append(filtered, role)
		}
	}
	httpx.WriteJSON(w, 200, filtered)
}

// validInstanceRoleName enforces the upstream role-name rule: 2-32 lowercase
// letters, digits or hyphens, starting with a letter, with admin/user reserved.
func validInstanceRoleName(name string) bool {
	if name == "admin" || name == "user" || len(name) < 2 || len(name) > 32 {
		return false
	}
	for i, char := range name {
		if i == 0 {
			if char < 'a' || char > 'z' {
				return false
			}
			continue
		}
		if !(char >= 'a' && char <= 'z') && !(char >= '0' && char <= '9') && char != '-' {
			return false
		}
	}
	return true
}

// normalizeInstancePermissions keeps known custom-role permissions in their
// canonical order and drops duplicates.
func normalizeInstancePermissions(in []string) []string {
	granted := map[string]bool{}
	for _, permission := range in {
		granted[permission] = true
	}
	out := []string{}
	for _, permission := range customInstancePermissions {
		if granted[permission] {
			out = append(out, permission)
		}
	}
	return out
}

// instanceRoleJSON shapes one instance_role row for the SPA.
func (s *Server) instanceRoleJSON(ctx context.Context, row map[string]any, counts map[string]int) map[string]any {
	name := str(row, "name")
	return map[string]any{
		"id": row["id"], "name": name, "permissions": parseStringList(row["permissions"]),
		"userCount": counts[name], "createdAt": row["createdAt"], "updatedAt": row["updatedAt"],
	}
}

func (s *Server) instanceRoleUserCounts(ctx context.Context) map[string]int {
	counts := map[string]int{}
	rows, _ := s.query(ctx, `select role from "user"`)
	for _, row := range rows {
		for _, name := range splitRoles(str(row, "role")) {
			counts[name]++
		}
	}
	return counts
}

func (s *Server) handleAdminRoles(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rows, err := s.query(ctx, `select id, name, permissions, created_at, updated_at from instance_role order by name`)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	counts := s.instanceRoleUserCounts(ctx)
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, s.instanceRoleJSON(ctx, row, counts))
	}
	httpx.WriteJSON(w, 200, map[string]any{"roles": out})
}

func (s *Server) handleAdminCreateRole(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var body struct {
		Name        string   `json:"name"`
		Permissions []string `json:"permissions"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	name := strings.TrimSpace(body.Name)
	if !validInstanceRoleName(name) {
		httpx.WriteError(w, httpx.BadRequest("Use 2-32 lowercase letters, digits, or hyphens, starting with a letter"))
		return
	}
	if row, _ := s.queryOne(ctx, `select id from instance_role where name=$1`, name); row != nil {
		httpx.WriteError(w, httpx.NewError(409, "A role with that name already exists"))
		return
	}
	permissions := normalizeInstancePermissions(body.Permissions)
	id := newID()
	if _, err := s.Pool.Exec(ctx, `insert into instance_role (id, name, permissions, created_at, updated_at) values($1,$2,$3,now(),now())`,
		id, name, permissions); err != nil {
		httpx.WriteError(w, httpx.NewError(409, "A role with that name already exists"))
		return
	}
	s.recordAdminAudit(ctx, r, "role.created", "role", id, name, map[string]any{"permissions": permissions})
	row, _ := s.queryOne(ctx, `select id, name, permissions, created_at, updated_at from instance_role where id=$1`, id)
	httpx.WriteJSON(w, 201, s.instanceRoleJSON(ctx, row, s.instanceRoleUserCounts(ctx)))
}

func (s *Server) handleAdminUpdateRole(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	roleID := param(r, "roleId")
	current, err := s.queryOne(ctx, `select id, name, permissions from instance_role where id=$1`, roleID)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Role not found"))
		return
	}
	var body struct {
		Name        *string  `json:"name"`
		Permissions []string `json:"permissions"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	name := str(current, "name")
	if body.Name != nil && *body.Name != name {
		name = strings.TrimSpace(*body.Name)
		if !validInstanceRoleName(name) {
			httpx.WriteError(w, httpx.BadRequest("Use 2-32 lowercase letters, digits, or hyphens, starting with a letter"))
			return
		}
		if row, _ := s.queryOne(ctx, `select id from instance_role where name=$1 and id<>$2`, name, roleID); row != nil {
			httpx.WriteError(w, httpx.NewError(409, "A role with that name already exists"))
			return
		}
	}
	before := parseStringList(current["permissions"])
	permissions := before
	if body.Permissions != nil {
		permissions = normalizeInstancePermissions(body.Permissions)
	}
	if _, err := s.Pool.Exec(ctx, `update instance_role set name=$2, permissions=$3, updated_at=now() where id=$1`,
		roleID, name, permissions); err != nil {
		httpx.WriteError(w, httpx.Internal("Could not update role"))
		return
	}
	oldName := str(current, "name")
	if name != oldName {
		// Users keep the role across a rename.
		users, _ := s.query(ctx, `select id, role from "user" where (','||coalesce(role,'')||',') like $1`, "%,"+oldName+",%")
		for _, user := range users {
			roles := splitRoles(str(user, "role"))
			for i, role := range roles {
				if role == oldName {
					roles[i] = name
				}
			}
			_, _ = s.Pool.Exec(ctx, `update "user" set role=$2, updated_at=now() where id=$1`, str(user, "id"), strings.Join(roles, ","))
		}
	}
	added := []string{}
	removed := []string{}
	for _, permission := range permissions {
		if !containsString(before, permission) {
			added = append(added, permission)
		}
	}
	for _, permission := range before {
		if !containsString(permissions, permission) {
			removed = append(removed, permission)
		}
	}
	if name != oldName || len(added) > 0 || len(removed) > 0 {
		metadata := map[string]any{"added": added, "removed": removed}
		if name != oldName {
			metadata["name"] = map[string]any{"from": oldName, "to": name}
		}
		s.recordAdminAudit(ctx, r, "role.updated", "role", roleID, name, metadata)
	}
	row, _ := s.queryOne(ctx, `select id, name, permissions, created_at, updated_at from instance_role where id=$1`, roleID)
	httpx.WriteJSON(w, 200, s.instanceRoleJSON(ctx, row, s.instanceRoleUserCounts(ctx)))
}

func containsString(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func (s *Server) handleAdminDeleteRole(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	roleID := param(r, "roleId")
	role, err := s.queryOne(ctx, `select id, name from instance_role where id=$1`, roleID)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Role not found"))
		return
	}
	name := str(role, "name")
	if count := s.instanceRoleUserCounts(ctx)[name]; count > 0 {
		httpx.WriteError(w, httpx.NewError(409, fmt.Sprintf("This role is assigned to %d %s. Give them another role first.", count, map[bool]string{true: "user", false: "users"}[count == 1])).WithCode("ROLE_IN_USE"))
		return
	}
	st, _ := s.storedInstanceSettings(ctx)
	if str(st, "defaultRoleId") == roleID {
		httpx.WriteError(w, httpx.NewError(409, "New users get this role. Choose another default role in instance settings first.").WithCode("ROLE_IS_DEFAULT"))
		return
	}
	_, _ = s.Pool.Exec(ctx, `delete from instance_role where id=$1`, roleID)
	s.recordAdminAudit(ctx, r, "role.deleted", "role", roleID, name, nil)
	httpx.WriteJSON(w, 200, map[string]any{"id": roleID})
}

type adminAuditFilter struct {
	Action     string
	ActorID    string
	TargetType string
	TargetID   string
}

// adminAuditEntries returns audit rows in the shape the SPA expects: each
// entry carries an actor object, parsed metadata, and request details.
// page is 1-based.
func (s *Server) adminAuditEntries(ctx context.Context, filter adminAuditFilter, page, limit int) ([]map[string]any, int) {
	conds := []string{"1=1"}
	args := []any{}
	if filter.Action != "" {
		if strings.Contains(filter.Action, ".") {
			args = append(args, filter.Action)
			conds = append(conds, "a.action=$"+itoa(len(args)))
		} else {
			args = append(args, escapeLike(filter.Action)+".%")
			conds = append(conds, "a.action like $"+itoa(len(args))+" escape '\\'")
		}
	}
	if filter.ActorID != "" {
		args = append(args, filter.ActorID)
		conds = append(conds, "a.actor_user_id=$"+itoa(len(args)))
	}
	if filter.TargetType != "" {
		args = append(args, filter.TargetType)
		conds = append(conds, "a.target_type=$"+itoa(len(args)))
	}
	if filter.TargetID != "" {
		args = append(args, filter.TargetID)
		conds = append(conds, "a.target_id=$"+itoa(len(args)))
	}
	where := strings.Join(conds, " and ")
	var total int
	_ = s.Pool.QueryRow(ctx, `select count(*) from admin_audit_log a where `+where, args...).Scan(&total)

	listArgs := append(append([]any{}, args...), limit, (page-1)*limit)
	rows, _ := s.query(ctx, `select a.*, u.name as user_name, u.email as user_email
		from admin_audit_log a left join "user" u on u.id=a.actor_user_id
		where `+where+` order by a.created_at desc, a.id desc
		limit $`+itoa(len(args)+1)+` offset $`+itoa(len(args)+2), listArgs...)
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		actorName := str(row, "actorName")
		if actorName == "" {
			actorName = str(row, "userName")
		}
		actorEmail := str(row, "actorEmail")
		if actorEmail == "" {
			actorEmail = str(row, "userEmail")
		}
		out = append(out, map[string]any{
			"id":          row["id"],
			"action":      row["action"],
			"targetType":  row["targetType"],
			"targetId":    row["targetId"],
			"targetLabel": row["targetLabel"],
			"metadata":    parseJSONValue(row["metadata"]),
			"ipAddress":   row["ipAddress"],
			"userAgent":   row["userAgent"],
			"createdAt":   row["createdAt"],
			"actor":       map[string]any{"id": row["actorUserId"], "name": nullableString(actorName), "email": nullableString(actorEmail)},
		})
	}
	return out, total
}

// parseJSONValue decodes JSON stored in a TEXT column (SQLite) or returned as
// a JSON column, leaving plain values untouched.
func parseJSONValue(v any) any {
	switch x := v.(type) {
	case json.RawMessage:
		var parsed any
		if json.Unmarshal(x, &parsed) == nil {
			return parsed
		}
	case string:
		trimmed := strings.TrimSpace(x)
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			var parsed any
			if json.Unmarshal([]byte(trimmed), &parsed) == nil {
				return parsed
			}
		}
	}
	return v
}

func (s *Server) handleAdminAuditLog(w http.ResponseWriter, r *http.Request) {
	page := httpx.QueryInt(r, "page", 1, 1, 1_000_000)
	limit := httpx.QueryInt(r, "limit", 25, 1, 100)
	q := r.URL.Query()
	entries, total := s.adminAuditEntries(r.Context(), adminAuditFilter{
		Action: q.Get("action"), ActorID: q.Get("actorId"), TargetType: q.Get("targetType"), TargetID: q.Get("targetId"),
	}, page, limit)
	httpx.WriteJSON(w, 200, map[string]any{"entries": entries, "total": total})
}

// webhookJSON shapes an instance_webhook row without its signing secret.
func webhookJSON(row map[string]any) map[string]any {
	return map[string]any{
		"id": row["id"], "url": row["url"], "categories": parseStringList(row["categories"]),
		"enabled": row["enabled"], "createdAt": row["createdAt"],
	}
}

func (s *Server) handleAdminWebhooks(w http.ResponseWriter, r *http.Request) {
	rows, _ := s.query(r.Context(), `select id, url, categories, enabled, created_at from instance_webhook order by created_at desc`)
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, webhookJSON(row))
	}
	httpx.WriteJSON(w, 200, map[string]any{"webhooks": out, "signingConfigured": true})
}

func (s *Server) handleAdminCreateWebhook(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var body struct {
		URL        string   `json:"url"`
		Categories []string `json:"categories"`
		Enabled    *bool    `json:"enabled"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	url := strings.TrimSpace(body.URL)
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		httpx.WriteError(w, httpx.BadRequest("Webhook URL must be an http(s) URL"))
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	id := newID()
	secret := auth.RandomToken(24)
	categories := uniqueStrings(body.Categories)
	categoriesJSON, _ := json.Marshal(categories)
	_, err := s.Pool.Exec(ctx, `insert into instance_webhook (id, url, categories, enabled, signing_secret, created_at) values($1,$2,$3,$4,$5,now())`,
		id, url, string(categoriesJSON), enabled, secret)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not create webhook"))
		return
	}
	s.recordAdminAudit(ctx, r, "webhook.created", "webhook", id, url, nil)
	row, _ := s.queryOne(ctx, `select id, url, categories, enabled, created_at from instance_webhook where id=$1`, id)
	httpx.WriteJSON(w, 201, map[string]any{"webhook": webhookJSON(row), "secret": secret})
}

func (s *Server) handleAdminUpdateWebhook(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := param(r, "webhookId")
	if row, _ := s.queryOne(ctx, `select id from instance_webhook where id=$1`, id); row == nil {
		httpx.WriteError(w, httpx.NotFound("Webhook not found"))
		return
	}
	var body struct {
		URL        *string  `json:"url"`
		Categories []string `json:"categories"`
		Enabled    *bool    `json:"enabled"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	var urlArg any
	if body.URL != nil {
		url := strings.TrimSpace(*body.URL)
		if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
			httpx.WriteError(w, httpx.BadRequest("Webhook URL must be an http(s) URL"))
			return
		}
		urlArg = url
	}
	var categoriesArg any
	if body.Categories != nil {
		raw, _ := json.Marshal(uniqueStrings(body.Categories))
		categoriesArg = string(raw)
	}
	_, _ = s.Pool.Exec(ctx, `update instance_webhook set url=coalesce($2,url), categories=coalesce($3,categories), enabled=coalesce($4,enabled) where id=$1`,
		id, urlArg, categoriesArg, body.Enabled)
	s.recordAdminAudit(ctx, r, "webhook.updated", "webhook", id, "", nil)
	row, _ := s.queryOne(ctx, `select id, url, categories, enabled, created_at from instance_webhook where id=$1`, id)
	httpx.WriteJSON(w, 200, webhookJSON(row))
}

func (s *Server) handleAdminDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := param(r, "webhookId")
	tag, _ := s.Pool.Exec(ctx, `delete from instance_webhook where id=$1`, id)
	if tag.RowsAffected() == 0 {
		httpx.WriteError(w, httpx.NotFound("Webhook not found"))
		return
	}
	s.recordAdminAudit(ctx, r, "webhook.deleted", "webhook", id, "", nil)
	httpx.WriteJSON(w, 200, map[string]any{"id": id})
}

func (s *Server) handleAdminRotateWebhookSecret(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := param(r, "webhookId")
	if row, _ := s.queryOne(ctx, `select id from instance_webhook where id=$1`, id); row == nil {
		httpx.WriteError(w, httpx.NotFound("Webhook not found"))
		return
	}
	secret := auth.RandomToken(24)
	_, _ = s.Pool.Exec(ctx, `update instance_webhook set signing_secret=$2 where id=$1`, id, secret)
	s.recordAdminAudit(ctx, r, "webhook.secret_rotated", "webhook", id, "", nil)
	row, _ := s.queryOne(ctx, `select id, url, categories, enabled, created_at from instance_webhook where id=$1`, id)
	httpx.WriteJSON(w, 200, map[string]any{"webhook": webhookJSON(row), "secret": secret})
}

func (s *Server) handleAdminWebhookDeliveries(w http.ResponseWriter, r *http.Request) {
	id := param(r, "webhookId")
	rows, _ := s.query(r.Context(), `select id, payload, state, attempts, status_code, error_code, created_at
		from instance_webhook_delivery where webhook_id=$1 order by created_at desc limit 20`, id)
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		action, eventID := "", ""
		if payload, ok := parseJSONValue(row["payload"]).(map[string]any); ok {
			action, _ = payload["action"].(string)
			eventID, _ = payload["id"].(string)
		}
		out = append(out, map[string]any{
			"id": row["id"], "action": action, "eventId": eventID, "state": row["state"],
			"attempts": row["attempts"], "statusCode": row["statusCode"], "errorCode": row["errorCode"],
			"createdAt": row["createdAt"],
		})
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleAdminTestWebhook(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := param(r, "webhookId")
	webhook, err := s.queryOne(ctx, `select id, enabled from instance_webhook where id=$1`, id)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Webhook not found"))
		return
	}
	if !boolean(webhook, "enabled") {
		httpx.WriteError(w, httpx.NewError(409, "Enable the webhook before sending a test."))
		return
	}
	eventID := newID()
	payload, _ := json.Marshal(map[string]any{
		"id": eventID, "action": "webhook.test", "targetType": "webhook", "targetId": id, "createdAt": now(),
	})
	deliveryID := newID()
	_, err = s.Pool.Exec(ctx, `insert into instance_webhook_delivery (id, webhook_id, payload, state, attempts, created_at)
		values($1,$2,$3,'pending',0,now())`, deliveryID, id, string(payload))
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not queue the test delivery"))
		return
	}
	s.recordAdminAudit(ctx, r, "webhook.test_queued", "webhook", id, "", map[string]any{"deliveryId": deliveryID})
	httpx.WriteJSON(w, 202, map[string]any{"id": deliveryID})
}
