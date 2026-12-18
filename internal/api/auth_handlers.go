package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/neurorune/kaneo/internal/auth"
	"github.com/neurorune/kaneo/internal/dbx"
	"github.com/neurorune/kaneo/internal/httpx"
)

func (s *Server) authRoutes(r chi.Router) {
	r.Get("/ok", func(w http.ResponseWriter, r *http.Request) {
		httpx.WriteJSON(w, 200, map[string]any{"ok": true})
	})
	r.Get("/get-session", s.handleGetSession)
	r.Post("/sign-up/email", s.handleSignUpEmail)
	r.Post("/sign-in/email", s.handleSignInEmail)
	r.Post("/sign-in/username", s.handleSignInEmail)
	r.Post("/sign-in/anonymous", s.handleSignInAnonymous)
	r.Post("/sign-in/social", s.handleSocialUnsupported)
	r.Post("/sign-in/email-otp", s.handleSignInEmailOTP)
	r.Post("/sign-out", s.handleSignOut)
	r.Post("/update-user", s.requireUser(s.handleUpdateUser))
	r.Post("/change-password", s.requireUser(s.handleChangePassword))
	r.Post("/request-password-reset", s.handleRequestPasswordReset)
	r.Post("/reset-password", s.handleResetPassword)
	r.Post("/delete-user", s.requireUser(s.handleDeleteUser))
	r.Get("/list-sessions", s.requireUser(s.handleAuthListSessions))
	r.Post("/revoke-session", s.requireUser(s.handleAuthRevokeSession))
	r.Post("/revoke-other-sessions", s.requireUser(s.handleRevokeOtherSessions))
	r.Post("/revoke-sessions", s.requireUser(s.handleRevokeOtherSessions))
	r.Get("/list-accounts", s.requireUser(s.handleListAccounts))
	r.Post("/link-social", s.handleSocialUnsupported)
	r.Post("/email-otp/send-verification-otp", s.handleSendEmailOTP)

	r.Post("/api-key/create", s.requireUser(s.handleCreateAPIKey))
	r.Get("/api-key/list", s.requireUser(s.handleListAPIKeys))
	r.Post("/api-key/delete", s.requireUser(s.handleDeleteAPIKey))
	r.Post("/api-key/update", s.requireUser(s.handleUpdateAPIKey))

	r.Post("/organization/create", s.requireUser(s.handleCreateWorkspace))
	r.Get("/organization/list", s.requireUser(s.handleOrganizationList))
	r.Get("/organization/get-full-organization", s.requireUser(s.handleGetFullOrganization))
	r.Post("/organization/set-active", s.requireUser(s.handleSetActiveOrganization))
	r.Post("/organization/update", s.requireUser(s.handleUpdateOrganization))
	r.Post("/organization/delete", s.requireUser(s.handleDeleteOrganization))
	r.Get("/organization/list-members", s.requireUser(s.handleOrganizationListMembers))
	r.Get("/organization/get-active-member", s.requireUser(s.handleGetActiveMember))
	r.Post("/organization/update-member-role", s.requireUser(s.handleUpdateMemberRole))
	r.Post("/organization/remove-member", s.requireUser(s.handleRemoveMember))
	r.Post("/organization/invite-member", s.requireUser(s.handleInviteMember))
	r.Get("/organization/list-invitations", s.requireUser(s.handleListInvitations))
	r.Get("/organization/list-user-invitations", s.requireUser(s.handleListUserInvitations))
	r.Get("/organization/get-invitation", s.requireUser(s.handleGetOrganizationInvitation))
	r.Post("/organization/accept-invitation", s.requireUser(s.handleAcceptInvitation))
	r.Post("/organization/reject-invitation", s.requireUser(s.handleRejectInvitation))
	r.Post("/organization/cancel-invitation", s.requireUser(s.handleCancelInvitation))
	r.Get("/organization/list-roles", s.requireUser(s.handleListRoles))
	r.Get("/organization/get-role", s.requireUser(s.handleOrganizationRole))
	r.Get("/organization/get-active-member-role", s.requireUser(s.handleActiveMemberRole))
	r.Post("/organization/check-slug", s.requireUser(s.handleCheckOrganizationSlug))
	r.Post("/organization/leave", s.requireUser(s.handleLeaveOrganization))
	r.Get("/organization/list-teams", s.requireUser(s.handleListTeams))
	r.Get("/organization/list-user-teams", s.requireUser(s.handleListUserTeams))
	r.Get("/organization/list-team-members", s.requireUser(s.handleListTeamMembers))
	r.Post("/organization/create-team", s.requireUser(s.handleCreateTeam))
	r.Post("/organization/update-team", s.requireUser(s.handleUpdateTeam))
	r.Post("/organization/remove-team", s.requireUser(s.handleRemoveTeam))
	r.Post("/organization/add-team-member", s.requireUser(s.handleAddTeamMember))
	r.Post("/organization/remove-team-member", s.requireUser(s.handleRemoveTeamMember))
	r.Post("/organization/set-active-team", s.requireUser(s.handleSetActiveTeam))
	r.Get("/device", s.handleDevicePage)
	r.Post("/organization/create-role", s.requireUser(s.handleCreateRole))
	r.Post("/organization/update-role", s.requireUser(s.handleUpdateRole))
	r.Post("/organization/delete-role", s.requireUser(s.handleDeleteRole))
	r.Post("/organization/has-permission", s.requireUser(s.handleHasPermission))

	r.Post("/device/code", s.handleDeviceCode)
	r.Post("/device/approve", s.requireUser(s.handleDeviceApprove))
	r.Post("/device/deny", s.requireUser(s.handleDeviceDeny))
	r.Post("/device/token", s.handleDeviceToken)
}

func authErr(w http.ResponseWriter, status int, message, code string) {
	e := httpx.NewError(status, message)
	if code != "" {
		e.Code = code
	}
	httpx.WriteJSON(w, status, e)
}

func (s *Server) currentSession(r *http.Request) (*auth.Session, *auth.User) {
	id := identityFrom(r.Context())
	if id.User == nil {
		return nil, nil
	}
	return id.Session, id.User
}

func (s *Server) sessionJSON(sess *auth.Session, u *auth.User) map[string]any {
	session := map[string]any{
		"id":                   sess.ID,
		"userId":               sess.UserID,
		"expiresAt":            sess.ExpiresAt,
		"createdAt":            sess.CreatedAt,
		"updatedAt":            sess.UpdatedAt,
		"ipAddress":            sess.IPAddress,
		"userAgent":            sess.UserAgent,
		"activeOrganizationId": sess.ActiveOrganizationID,
		"activeTeamId":         sess.ActiveTeamID,
		"impersonatedBy":       sess.ImpersonatedBy,
	}
	return map[string]any{"session": session, "user": s.userJSON(u)}
}

func (s *Server) userJSON(u *auth.User) map[string]any {
	if u == nil {
		return nil
	}
	return map[string]any{
		"id":            u.ID,
		"name":          u.Name,
		"email":         u.Email,
		"emailVerified": u.EmailVerified,
		"image":         u.Image,
		"createdAt":     u.CreatedAt,
		"updatedAt":     u.UpdatedAt,
		"isAnonymous":   u.IsAnonymous,
		"locale":        u.Locale,
		"role":          u.Role,
		"banned":        u.Banned,
		"banReason":     u.BanReason,
		"banExpires":    u.BanExpires,
	}
}

func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request) {
	sess, u := s.currentSession(r)
	if sess == nil || u == nil {
		httpx.WriteJSON(w, 200, nil)
		return
	}
	httpx.WriteJSON(w, 200, s.sessionJSON(sess, u))
}

type credsBody struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Name     string `json:"name"`
	Locale   string `json:"locale"`
	Remember bool   `json:"rememberMe"`
}

func (s *Server) handleSignUpEmail(w http.ResponseWriter, r *http.Request) {
	if !s.registrationEnabled(r) {
		authErr(w, 403, "Registration is disabled", "REGISTRATION_DISABLED")
		return
	}
	var body credsBody
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	body.Email = strings.TrimSpace(strings.ToLower(body.Email))
	body.Name = strings.TrimSpace(body.Name)
	if body.Email == "" || !strings.Contains(body.Email, "@") {
		authErr(w, 400, "Invalid email", "INVALID_EMAIL")
		return
	}
	if len(body.Password) < 8 {
		authErr(w, 400, "Password must be at least 8 characters", "PASSWORD_TOO_SHORT")
		return
	}
	if body.Name == "" {
		body.Name = strings.Split(body.Email, "@")[0]
	}
	ctx := r.Context()
	if existing, _ := s.Store.FindUserByEmail(ctx, body.Email); existing != nil {
		authErr(w, 422, "User already exists", "USER_ALREADY_EXISTS")
		return
	}
	u := &auth.User{ID: newID(), Name: body.Name, Email: body.Email, EmailVerified: true}
	if body.Locale != "" {
		u.Locale = &body.Locale
	}
	if err := s.Store.CreateUser(ctx, u, body.Password); err != nil {
		if isUniqueViolation(err) {
			authErr(w, 422, "User already exists", "USER_ALREADY_EXISTS")
			return
		}
		logErr("signup", err)
		httpx.WriteError(w, httpx.Internal("Could not create user"))
		return
	}
	sess := s.startSession(w, r, u)
	token := ""
	if sess != nil {
		token = sess.Token
	}
	httpx.WriteJSON(w, 200, map[string]any{"token": token, "user": s.userJSON(u)})
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, u *auth.User) *auth.Session {
	ctx := r.Context()
	sess := &auth.Session{UserID: u.ID, ActiveOrganizationID: defaultOrganization(ctx, s, u.ID)}
	ip := r.RemoteAddr
	if i := strings.LastIndex(ip, ":"); i > 0 {
		ip = ip[:i]
	}
	ua := r.UserAgent()
	if err := s.Store.CreateSession(ctx, sess, ip, ua); err != nil {
		logErr("create session", err)
	}
	s.Auth.SetCookie(w, sess.Token, sess.ExpiresAt)
	return sess
}

func defaultOrganization(ctx context.Context, s *Server, userID string) *string {
	var id string
	err := s.Pool.QueryRow(ctx, `select workspace_id from workspace_member where user_id=$1 order by joined_at asc limit 1`, userID).Scan(&id)
	if err != nil || id == "" {
		return nil
	}
	return &id
}

func (s *Server) handleSignInEmail(w http.ResponseWriter, r *http.Request) {
	var body credsBody
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	body.Email = strings.TrimSpace(strings.ToLower(body.Email))
	ctx := r.Context()
	u, err := s.Store.FindUserByEmail(ctx, body.Email)
	if err != nil {
		authErr(w, 401, "Invalid email or password", "INVALID_EMAIL_OR_PASSWORD")
		return
	}
	if u.Banned != nil && *u.Banned {
		authErr(w, 403, "Your account has been banned", "BANNED_USER")
		return
	}
	hash, err := s.Store.GetPasswordHash(ctx, u.ID)
	if err != nil || !auth.VerifyPassword(hash, body.Password) {
		authErr(w, 401, "Invalid email or password", "INVALID_EMAIL_OR_PASSWORD")
		return
	}
	sess := s.startSession(w, r, u)
	token := ""
	if sess != nil {
		token = sess.Token
	}
	httpx.WriteJSON(w, 200, map[string]any{"redirect": false, "token": token, "url": nil, "user": s.userJSON(u)})
}

func (s *Server) handleSignInAnonymous(w http.ResponseWriter, r *http.Request) {
	if s.Cfg.DisableGuestAccess {
		authErr(w, 403, "Guest access is disabled", "GUEST_ACCESS_DISABLED")
		return
	}
	ctx := r.Context()
	u := &auth.User{
		ID:            newID(),
		Name:          "Guest " + strings.Title(newID()[:6]),
		Email:         newID() + "@kaneo.app",
		EmailVerified: false,
	}
	anon := true
	u.IsAnonymous = &anon
	if err := s.Store.CreateUser(ctx, u, ""); err != nil {
		logErr("anonymous", err)
		httpx.WriteError(w, httpx.Internal("Could not create guest account"))
		return
	}
	s.startSession(w, r, u)
	httpx.WriteJSON(w, 200, map[string]any{"token": "", "user": s.userJSON(u)})
}

func (s *Server) handleSocialUnsupported(w http.ResponseWriter, r *http.Request) {
	authErr(w, 400, "Social sign in is not configured", "PROVIDER_NOT_CONFIGURED")
}

func (s *Server) handleSignOut(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(auth.CookieName); err == nil {
		if token, ok := s.Auth.VerifyCookie(c.Value); ok {
			if sess, _, err := s.Store.GetSession(r.Context(), token); err == nil {
				_ = s.Store.DeleteSession(r.Context(), sess.ID)
			}
		}
	}
	s.Auth.ClearCookie(w)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name   *string `json:"name"`
		Image  *string `json:"image"`
		Locale *string `json:"locale"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, u := s.currentSession(r)
	ctx := r.Context()
	if body.Name != nil && strings.TrimSpace(*body.Name) != "" {
		if _, err := s.Pool.Exec(ctx, `update "user" set name=$2, updated_at=now() where id=$1`, u.ID, strings.TrimSpace(*body.Name)); err != nil {
			httpx.WriteError(w, httpx.Internal("Could not update user"))
			return
		}
	}
	if body.Image != nil {
		_, _ = s.Pool.Exec(ctx, `update "user" set image=$2, updated_at=now() where id=$1`, u.ID, *body.Image)
	}
	if body.Locale != nil && *body.Locale != "" {
		_ = s.Store.UpdateUserLocale(ctx, u.ID, *body.Locale)
	}
	fresh, _ := s.Store.FindUserByID(ctx, u.ID)
	httpx.WriteJSON(w, 200, map[string]any{"status": true, "user": s.userJSON(fresh)})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CurrentPassword     string `json:"currentPassword"`
		NewPassword         string `json:"newPassword"`
		RevokeOtherSessions bool   `json:"revokeOtherSessions"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if len(body.NewPassword) < 8 {
		authErr(w, 400, "Password must be at least 8 characters", "PASSWORD_TOO_SHORT")
		return
	}
	_, u := s.currentSession(r)
	ctx := r.Context()
	hash, err := s.Store.GetPasswordHash(ctx, u.ID)
	if err == nil && !auth.VerifyPassword(hash, body.CurrentPassword) {
		authErr(w, 400, "Invalid password", "INVALID_PASSWORD")
		return
	}
	newHash, err := auth.HashPassword(body.NewPassword)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not hash password"))
		return
	}
	if err := s.Store.UpdatePassword(ctx, u.ID, newHash); err != nil {
		httpx.WriteError(w, httpx.Internal("Could not change password"))
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleRequestPasswordReset(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	ctx := r.Context()
	u, err := s.Store.FindUserByEmail(ctx, strings.ToLower(strings.TrimSpace(body.Email)))
	if err == nil {
		token := auth.RandomToken(32)
		_, _ = s.Pool.Exec(ctx, `insert into verification (id, identifier, value, expires_at, created_at, updated_at) values($1,$2,$3,$4,now(),now())`,
			newID(), "reset-password:"+u.Email, token, time.Now().Add(time.Hour))
		if s.Cfg.HasSMTP() {
			s.sendMail(u.Email, "Reset your Kaneo password", "Use this token to reset your password: "+token)
		}
	}
	httpx.WriteJSON(w, 200, map[string]any{"status": true})
}

func (s *Server) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NewPassword string `json:"newPassword"`
		Token       string `json:"token"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if len(body.NewPassword) < 8 {
		authErr(w, 400, "Password must be at least 8 characters", "PASSWORD_TOO_SHORT")
		return
	}
	ctx := r.Context()
	var email string
	err := s.Pool.QueryRow(ctx, `select identifier from verification where value=$1 and expires_at > now() limit 1`, body.Token).Scan(&email)
	if err != nil {
		authErr(w, 400, "Invalid token", "INVALID_TOKEN")
		return
	}
	email = strings.TrimPrefix(email, "reset-password:")
	u, err := s.Store.FindUserByEmail(ctx, email)
	if err != nil {
		authErr(w, 400, "Invalid token", "INVALID_TOKEN")
		return
	}
	hash, _ := auth.HashPassword(body.NewPassword)
	if err := s.Store.UpdatePassword(ctx, u.ID, hash); err != nil {
		httpx.WriteError(w, httpx.Internal("Could not reset password"))
		return
	}
	_ = s.Store.DeleteUserSessions(ctx, u.ID)
	_, _ = s.Pool.Exec(ctx, `delete from verification where value=$1`, body.Token)
	httpx.WriteJSON(w, 200, map[string]any{"status": true})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	_, u := s.currentSession(r)
	ctx := r.Context()
	for _, q := range []string{
		`delete from session where user_id=$1`,
		`delete from account where user_id=$1`,
		`delete from workspace_member where user_id=$1`,
		`delete from workspace_member_access where user_id=$1`,
		`delete from workspace_member_project where user_id=$1`,
		`delete from apikey where user_id=$1 or reference_id=$1`,
		`delete from notification where user_id=$1`,
		`delete from "user" where id=$1`,
	} {
		_, _ = s.Pool.Exec(ctx, q, u.ID)
	}
	s.Auth.ClearCookie(w)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleAuthListSessions(w http.ResponseWriter, r *http.Request) {
	_, u := s.currentSession(r)
	rows, err := s.query(r.Context(), `select id, user_id, expires_at, created_at, updated_at, ip_address, user_agent from session where user_id=$1 and expires_at > now() order by created_at desc`, u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, 200, obj(rows))
}

func (s *Server) handleAuthRevokeSession(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	_ = s.body(r, &body)
	_, u := s.currentSession(r)
	ctx := r.Context()
	if body.Token != "" {
		_, _ = s.Pool.Exec(ctx, `delete from session where token=$1 and user_id=$2`, body.Token, u.ID)
	}
	httpx.WriteJSON(w, 200, map[string]any{"status": true})
}

func (s *Server) handleRevokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.currentSession(r)
	ctx := r.Context()
	if sess != nil {
		_, _ = s.Pool.Exec(ctx, `delete from session where user_id=$1 and id <> $2`, sess.UserID, sess.ID)
	}
	httpx.WriteJSON(w, 200, map[string]any{"status": true})
}

func (s *Server) handleListAccounts(w http.ResponseWriter, r *http.Request) {
	_, u := s.currentSession(r)
	rows, err := s.query(r.Context(), `select id, provider_id, account_id, created_at, updated_at from account where user_id=$1`, u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, 200, obj(rows))
}

func (s *Server) handleSendEmailOTP(w http.ResponseWriter, r *http.Request) {
	if !s.Cfg.HasSMTP() || s.Cfg.DisableEmailOTPSignIn {
		authErr(w, 400, "Email sign in is not configured", "OTP_DISABLED")
		return
	}
	var body struct {
		Email string `json:"email"`
	}
	_ = s.body(r, &body)
	otp := fmt.Sprintf("%06d", int(time.Now().UnixNano()%1000000))
	_, _ = s.Pool.Exec(r.Context(), `insert into verification (id, identifier, value, expires_at, created_at, updated_at) values($1,$2,$3,$4,now(),now())`,
		newID(), "otp:"+strings.ToLower(body.Email), otp, time.Now().Add(10*time.Minute))
	s.sendMail(body.Email, "Your Kaneo sign in code", "Your code is "+otp)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleSignInEmailOTP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
		OTP   string `json:"otp"`
	}
	_ = s.body(r, &body)
	ctx := r.Context()
	var otp string
	err := s.Pool.QueryRow(ctx, `select value from verification where identifier=$1 and expires_at > now() order by created_at desc limit 1`, "otp:"+strings.ToLower(body.Email)).Scan(&otp)
	if err != nil || otp != body.OTP {
		authErr(w, 401, "Invalid code", "INVALID_OTP")
		return
	}
	_, _ = s.Pool.Exec(ctx, `delete from verification where identifier=$1`, "otp:"+strings.ToLower(body.Email))
	u, err := s.Store.FindUserByEmail(ctx, body.Email)
	if err != nil {
		authErr(w, 401, "No account for this email", "USER_NOT_FOUND")
		return
	}
	s.startSession(w, r, u)
	httpx.WriteJSON(w, 200, map[string]any{"token": "", "user": s.userJSON(u)})
}

// ---- API keys --------------------------------------------------------------

func (s *Server) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name        string `json:"name"`
		Prefix      string `json:"prefix"`
		ExpiresIn   int    `json:"expiresIn"`
		Metadata    any    `json:"metadata"`
		Permissions any    `json:"permissions"`
	}
	_ = s.body(r, &body)
	_, u := s.currentSession(r)
	key := auth.NewAPIKey()
	hash := auth.HashAPIKey(key)
	start := key[:8]
	id := newID()
	perms := "{}"
	if body.Permissions != nil {
		if b, err := jsonBytes(body.Permissions); err == nil {
			perms = string(b)
		}
	}
	var expires *time.Time
	if body.ExpiresIn > 0 {
		t := time.Now().Add(time.Duration(body.ExpiresIn) * time.Second)
		expires = &t
	}
	name := body.Name
	if name == "" {
		name = "API key"
	}
	_, err := s.Pool.Exec(r.Context(), `insert into apikey (id, name, start, prefix, key, user_id, enabled, rate_limit_enabled, request_count, created_at, updated_at, permissions, expires_at, reference_id)
		values($1,$2,$3,$4,$5,$6,true,false,0,now(),now(),$7,$8,$6)`,
		id, name, start, "kaneo_", hash, u.ID, perms, expires)
	if err != nil {
		logErr("api key", err)
		httpx.WriteError(w, httpx.Internal("Could not create API key"))
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{
		"id": id, "name": name, "key": key, "start": start, "prefix": "kaneo_",
		"enabled": true, "expiresAt": expires, "createdAt": time.Now(), "permissions": body.Permissions,
	})
}

func (s *Server) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	_, u := s.currentSession(r)
	rows, err := s.query(r.Context(), `select id, name, start, prefix, enabled, expires_at, created_at, updated_at, request_count, permissions from apikey where user_id=$1 or reference_id=$1 order by created_at desc`, u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	for _, row := range rows {
		if p := str(row, "permissions"); p != "" {
			var parsed any
			if jsonUnmarshal([]byte(p), &parsed) == nil {
				row["permissions"] = parsed
			}
		}
	}
	httpx.WriteJSON(w, 200, map[string]any{"apiKeys": obj(rows), "total": len(rows), "limit": 100, "offset": 0})
}

func (s *Server) handleDeleteAPIKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		KeyID string `json:"keyId"`
		ID    string `json:"id"`
	}
	_ = s.body(r, &body)
	id := body.KeyID
	if id == "" {
		id = body.ID
	}
	_, u := s.currentSession(r)
	tag, err := s.Pool.Exec(r.Context(), `delete from apikey where id=$1 and (user_id=$2 or reference_id=$2)`, id, u.ID)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not delete API key"))
		return
	}
	if tag.RowsAffected() == 0 {
		authErr(w, 404, "API key not found", "API_KEY_NOT_FOUND")
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleUpdateAPIKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		KeyID   string `json:"keyId"`
		Name    string `json:"name"`
		Enabled *bool  `json:"enabled"`
	}
	_ = s.body(r, &body)
	_, u := s.currentSession(r)
	if body.Name != "" {
		_, _ = s.Pool.Exec(r.Context(), `update apikey set name=$2, updated_at=now() where id=$1 and (user_id=$3 or reference_id=$3)`, body.KeyID, body.Name, u.ID)
	}
	if body.Enabled != nil {
		_, _ = s.Pool.Exec(r.Context(), `update apikey set enabled=$2, updated_at=now() where id=$1 and (user_id=$3 or reference_id=$3)`, body.KeyID, *body.Enabled, u.ID)
	}
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

// ---- organization ----------------------------------------------------------

func (s *Server) handleCreateWorkspace(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name     string  `json:"name"`
		Slug     string  `json:"slug"`
		Logo     string  `json:"logo"`
		Metadata jsonRaw `json:"metadata"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, u := s.currentSession(r)
	ctx := r.Context()
	name := strings.TrimSpace(body.Name)
	if name == "" {
		authErr(w, 400, "Workspace name is required", "INVALID_WORKSPACE_NAME")
		return
	}
	slug := strings.TrimSpace(body.Slug)
	if slug == "" {
		slug = slugify(name)
	}
	id := newID()
	desc := ""
	if body.Metadata != nil {
		var m map[string]any
		if jsonUnmarshal(body.Metadata, &m) == nil {
			desc = str(m, "description")
		}
	}
	var logo *string
	if body.Logo != "" {
		logo = &body.Logo
	}
	_, err := s.Pool.Exec(ctx, `insert into workspace (id, name, description, created_at, slug, logo, metadata) values($1,$2,$3,now(),$4,$5,$6)`,
		id, name, desc, slug, logo, string(body.Metadata))
	if err != nil {
		if isUniqueViolation(err) {
			authErr(w, 400, "Workspace slug already taken", "ORGANIZATION_ALREADY_EXISTS")
			return
		}
		logErr("create workspace", err)
		httpx.WriteError(w, httpx.Internal("Could not create workspace"))
		return
	}
	_, _ = s.Pool.Exec(ctx, `insert into workspace_member (id, workspace_id, role, joined_at, user_id) values($1,$2,'owner',now(),$3)`, newID(), id, u.ID)
	s.seedWorkspaceRoles(ctx, id)
	if sess, _ := s.currentSession(r); sess != nil {
		_ = s.Store.SetActiveOrganization(ctx, sess.ID, id)
	}
	ws, _ := s.queryOne(ctx, `select * from workspace where id=$1`, id)
	httpx.WriteJSON(w, 200, workspaceJSON(ws))
}

func workspaceJSON(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := map[string]any{
		"id":          m["id"],
		"name":        m["name"],
		"slug":        m["slug"],
		"logo":        m["logo"],
		"createdAt":   m["createdAt"],
		"description": m["description"],
		"metadata":    m["metadata"],
		"role":        m["role"],
		"archivedAt":  m["archivedAt"],
	}
	return out
}

func (s *Server) handleOrganizationList(w http.ResponseWriter, r *http.Request) {
	_, u := s.currentSession(r)
	rows, err := s.query(r.Context(), `select w.*, m.role from workspace w join workspace_member m on m.workspace_id=w.id where m.user_id=$1 and w.archived_at is null order by w.name`, u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, workspaceJSON(row))
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleGetFullOrganization(w http.ResponseWriter, r *http.Request) {
	orgID := r.URL.Query().Get("organizationId")
	_, u := s.currentSession(r)
	ctx := r.Context()
	if orgID == "" {
		if sess, _ := s.currentSession(r); sess != nil && sess.ActiveOrganizationID != nil {
			orgID = *sess.ActiveOrganizationID
		}
	}
	role, ws, err := s.requireWorkspaceMembership(ctx, orgID, u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	ws["role"] = role
	members, _ := s.query(ctx, `select m.id, m.workspace_id as organization_id, m.user_id, m.role, m.joined_at as created_at,
		u.id as "user_id", u.name, u.email, u.image, u.created_at as user_created_at, u.updated_at as user_updated_at
		from workspace_member m join "user" u on u.id=m.user_id where m.workspace_id=$1 order by m.joined_at`, orgID)
	invites, _ := s.query(ctx, `select id, workspace_id as organization_id, email, role, status, expires_at, inviter_id, created_at, project_access, project_ids from invitation where workspace_id=$1`, orgID)
	out := workspaceJSON(ws)
	out["members"] = shapeMembers(members)
	out["invitations"] = shapeInvitations(invites)
	out["teams"] = []any{}
	httpx.WriteJSON(w, 200, out)
}

func shapeMembers(rows []map[string]any) []map[string]any {
	out := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		out = append(out, map[string]any{
			"id":             r["id"],
			"organizationId": r["organizationId"],
			"userId":         r["userId"],
			"role":           r["role"],
			"createdAt":      r["createdAt"],
			"user": map[string]any{
				"id":        r["user_id"],
				"name":      r["name"],
				"email":     r["email"],
				"image":     r["image"],
				"createdAt": r["user_created_at"],
				"updatedAt": r["user_updated_at"],
			},
		})
	}
	return out
}

func shapeInvitations(rows []map[string]any) []map[string]any {
	out := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		out = append(out, map[string]any{
			"id":             r["id"],
			"organizationId": r["organizationId"],
			"email":          r["email"],
			"role":           r["role"],
			"status":         r["status"],
			"expiresAt":      r["expiresAt"],
			"inviterId":      r["inviterId"],
			"createdAt":      r["createdAt"],
			"projectAccess":  r["projectAccess"],
			"projectIds":     stringSlice(r, "projectIds"),
		})
	}
	return out
}

func (s *Server) handleSetActiveOrganization(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OrganizationID string `json:"organizationId"`
	}
	_ = s.body(r, &body)
	sess, u := s.currentSession(r)
	ctx := r.Context()
	if body.OrganizationID != "" {
		if _, _, err := s.requireWorkspaceMembership(ctx, body.OrganizationID, u.ID); err != nil {
			authErr(w, 403, "You are not a member of this workspace", "FORBIDDEN")
			return
		}
	}
	if sess != nil {
		_ = s.Store.SetActiveOrganization(ctx, sess.ID, body.OrganizationID)
	}
	httpx.WriteJSON(w, 200, map[string]any{"id": body.OrganizationID})
}

func (s *Server) handleUpdateOrganization(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OrganizationID string `json:"organizationId"`
		Data           struct {
			Name     string  `json:"name"`
			Slug     string  `json:"slug"`
			Logo     *string `json:"logo"`
			Metadata jsonRaw `json:"metadata"`
		} `json:"data"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, u := s.currentSession(r)
	ctx := r.Context()
	role, _, err := s.requireWorkspaceMembership(ctx, body.OrganizationID, u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if !strings.Contains(role, "owner") && !strings.Contains(role, "admin") {
		authErr(w, 403, "Missing permission", "FORBIDDEN")
		return
	}
	desc := ""
	if body.Data.Metadata != nil {
		var m map[string]any
		if jsonUnmarshal(body.Data.Metadata, &m) == nil {
			desc = str(m, "description")
		}
	}
	_, err = s.Pool.Exec(ctx, `update workspace set name=coalesce(nullif($2,''), name), slug=coalesce(nullif($3,''), slug), logo=$4, description=$5, metadata=$6 where id=$1`,
		body.OrganizationID, body.Data.Name, body.Data.Slug, body.Data.Logo, desc, string(body.Data.Metadata))
	if err != nil {
		if isUniqueViolation(err) {
			authErr(w, 400, "Workspace slug already taken", "ORGANIZATION_ALREADY_EXISTS")
			return
		}
		httpx.WriteError(w, httpx.Internal("Could not update workspace"))
		return
	}
	ws, _ := s.queryOne(ctx, `select * from workspace where id=$1`, body.OrganizationID)
	httpx.WriteJSON(w, 200, workspaceJSON(ws))
}

func (s *Server) handleDeleteOrganization(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OrganizationID string `json:"organizationId"`
	}
	_ = s.body(r, &body)
	_, u := s.currentSession(r)
	ctx := r.Context()
	role, _, err := s.requireWorkspaceMembership(ctx, body.OrganizationID, u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if !strings.Contains(role, "owner") {
		authErr(w, 403, "Only the workspace owner can delete it", "FORBIDDEN")
		return
	}
	_, err = s.Pool.Exec(ctx, `delete from workspace where id=$1`, body.OrganizationID)
	if err != nil {
		logErr("delete workspace", err)
		httpx.WriteError(w, httpx.Internal("Could not delete workspace"))
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleOrganizationListMembers(w http.ResponseWriter, r *http.Request) {
	orgID := r.URL.Query().Get("organizationId")
	sess, u := s.currentSession(r)
	if orgID == "" && sess != nil && sess.ActiveOrganizationID != nil {
		orgID = *sess.ActiveOrganizationID
	}
	if _, _, err := s.requireWorkspaceMembership(r.Context(), orgID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	rows, err := s.query(r.Context(), `select m.id, m.workspace_id as organization_id, m.user_id, m.role, m.joined_at as created_at,
		u.id as user_id, u.name, u.email, u.image, u.created_at as user_created_at, u.updated_at as user_updated_at
		from workspace_member m join "user" u on u.id=m.user_id where m.workspace_id=$1 order by m.joined_at`, orgID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	members := shapeMembers(rows)
	httpx.WriteJSON(w, 200, map[string]any{"members": members, "total": len(members), "limit": 100, "offset": 0})
}

func (s *Server) handleGetActiveMember(w http.ResponseWriter, r *http.Request) {
	sess, u := s.currentSession(r)
	ctx := r.Context()
	var orgID string
	if q := r.URL.Query().Get("organizationId"); q != "" {
		orgID = q
	} else if sess != nil && sess.ActiveOrganizationID != nil {
		orgID = *sess.ActiveOrganizationID
	}
	if orgID == "" {
		httpx.WriteJSON(w, 200, nil)
		return
	}
	row, err := s.queryOne(ctx, `select m.id, m.workspace_id as organization_id, m.user_id, m.role, m.joined_at as created_at,
		u.id as user_id, u.name, u.email, u.image, u.created_at as user_created_at, u.updated_at as user_updated_at
		from workspace_member m join "user" u on u.id=m.user_id where m.workspace_id=$1 and m.user_id=$2`, orgID, u.ID)
	if err != nil {
		httpx.WriteJSON(w, 200, nil)
		return
	}
	httpx.WriteJSON(w, 200, shapeMembers([]map[string]any{row})[0])
}

func (s *Server) handleUpdateMemberRole(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OrganizationID string          `json:"organizationId"`
		MemberID       string          `json:"memberId"`
		Role           json.RawMessage `json:"role"`
		TeamID         string          `json:"teamId"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	ctx := r.Context()
	arg := identityFrom(r.Context())
	if arg.User == nil {
		authErr(w, 401, "Unauthorized", "UNAUTHORIZED")
		return
	}
	userID := arg.User.ID
	role, _, err := s.requireWorkspaceMembership(ctx, body.OrganizationID, userID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if !strings.Contains(role, "owner") && !strings.Contains(role, "admin") {
		authErr(w, 403, "Missing permission", "FORBIDDEN")
		return
	}
	roles := parseRoles(body.Role)
	if len(roles) == 0 {
		roles = []string{"member"}
	}
	for _, rname := range roles {
		if rname == "owner" && !strings.Contains(role, "owner") {
			authErr(w, 403, "Only owners can grant owner", "FORBIDDEN")
			return
		}
	}
	_, err = s.Pool.Exec(ctx, `update workspace_member set role=$2 where id=$1 and workspace_id=$3`, body.MemberID, strings.Join(roles, ","), body.OrganizationID)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not update role"))
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleRemoveMember(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OrganizationID  string `json:"organizationId"`
		MemberIDOrEmail string `json:"memberIdOrEmail"`
		MemberID        string `json:"memberId"`
	}
	_ = s.body(r, &body)
	_, u := s.currentSession(r)
	ctx := r.Context()
	role, _, err := s.requireWorkspaceMembership(ctx, body.OrganizationID, u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	target := body.MemberIDOrEmail
	if target == "" {
		target = body.MemberID
	}
	if !strings.Contains(role, "owner") && !strings.Contains(role, "admin") {
		authErr(w, 403, "Missing permission", "FORBIDDEN")
		return
	}
	_, err = s.Pool.Exec(ctx, `delete from workspace_member where workspace_id=$1 and (id=$2 or user_id=$2 or user_id in (select id from "user" where email=$2))`, body.OrganizationID, target)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not remove member"))
		return
	}
	_, _ = s.Pool.Exec(ctx, `delete from workspace_member_access where workspace_id=$1 and user_id=$2`, body.OrganizationID, target)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func parseRoles(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var single string
	if jsonUnmarshal(raw, &single) == nil {
		var out []string
		for _, part := range strings.Split(single, ",") {
			if p := strings.TrimSpace(part); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	var many []string
	if jsonUnmarshal(raw, &many) == nil {
		return many
	}
	return nil
}

func (s *Server) handleInviteMember(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OrganizationID string          `json:"organizationId"`
		Email          string          `json:"email"`
		Role           json.RawMessage `json:"role"`
		ProjectAccess  string          `json:"projectAccess"`
		ProjectIDs     []string        `json:"projectIds"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, u := s.currentSession(r)
	ctx := r.Context()
	role, ws, err := s.requireWorkspaceMembership(ctx, body.OrganizationID, u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if !strings.Contains(role, "owner") && !strings.Contains(role, "admin") && !strings.Contains(role, "member") {
		authErr(w, 403, "Missing permission", "FORBIDDEN")
		return
	}
	email := strings.ToLower(strings.TrimSpace(body.Email))
	if email == "" {
		authErr(w, 400, "Email is required", "INVALID_EMAIL")
		return
	}
	roles := parseRoles(body.Role)
	if len(roles) == 0 {
		roles = []string{"member"}
	}
	projectAccess := body.ProjectAccess
	if projectAccess == "" {
		projectAccess = "all"
	}
	projectIDs := body.ProjectIDs
	if projectIDs == nil {
		projectIDs = []string{}
	}
	expiresAt := time.Now().Add(7 * 24 * time.Hour)
	roleList := strings.Join(roles, ",")

	// Re-inviting the same email to the same workspace must not pile up
	// duplicate pending rows: reuse the newest pending invitation instead
	// (extending its expiry even if it had already expired).
	var id string
	err = s.Pool.QueryRow(ctx, `select id from invitation
		where workspace_id=$1 and lower(email)=lower($2) and status='pending'
		order by created_at desc, id desc limit 1`, body.OrganizationID, email).Scan(&id)
	if err != nil && !errors.Is(err, dbx.ErrNoRows) {
		logErr("invite", err)
		httpx.WriteError(w, httpx.Internal("Could not create invitation"))
		return
	}
	if id != "" {
		_, err = s.Pool.Exec(ctx, `update invitation set role=$2, project_access=$3, project_ids=$4, inviter_id=$5, expires_at=$6, created_at=now() where id=$1`,
			id, roleList, projectAccess, projectIDs, u.ID, expiresAt)
	} else {
		id = newID()
		_, err = s.Pool.Exec(ctx, `insert into invitation (id, workspace_id, email, role, status, expires_at, inviter_id, created_at, project_access, project_ids)
			values($1,$2,$3,$4,'pending',$5,$6,now(),$7,$8)`,
			id, body.OrganizationID, email, roleList, expiresAt, u.ID, projectAccess, projectIDs)
	}
	if err != nil {
		logErr("invite", err)
		httpx.WriteError(w, httpx.Internal("Could not create invitation"))
		return
	}
	// Keep at most one pending invitation per workspace+email. Older
	// duplicates are deleted; accepted/canceled/rejected history is untouched.
	if _, err := s.Pool.Exec(ctx, `delete from invitation
		where workspace_id=$1 and lower(email)=lower($2) and status='pending' and id<>$3`,
		body.OrganizationID, email, id); err != nil {
		logErr("invite dedupe", err)
	}
	invite, _ := s.queryOne(ctx, `select id, workspace_id as organization_id, email, role, status, expires_at, inviter_id, created_at, project_access, project_ids from invitation where id=$1`, id)
	if err := s.sendInvitationEmail(email, id, str(ws, "name"), u.Name); err != nil {
		logErr("invitation email", err)
	} else {
		log.Printf("invitation email sent for %s", id)
	}
	httpx.WriteJSON(w, 200, shapeInvitations([]map[string]any{invite})[0])
}

func (s *Server) handleListInvitations(w http.ResponseWriter, r *http.Request) {
	orgID := r.URL.Query().Get("organizationId")
	_, u := s.currentSession(r)
	if _, _, err := s.requireWorkspaceMembership(r.Context(), orgID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	rows, err := s.query(r.Context(), `select id, workspace_id as organization_id, email, role, status, expires_at, inviter_id, created_at, project_access, project_ids from invitation where workspace_id=$1 order by created_at desc`, orgID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, 200, shapeInvitations(rows))
}

func (s *Server) handleListUserInvitations(w http.ResponseWriter, r *http.Request) {
	_, u := s.currentSession(r)
	rows, err := s.query(r.Context(), `select i.id, i.workspace_id as organization_id, i.email, i.role, i.status, i.expires_at, i.inviter_id, i.created_at, i.project_access, i.project_ids, w.name as workspace_name
		from invitation i join workspace w on w.id=i.workspace_id
		where lower(i.email)=lower($1) and i.status='pending' and i.expires_at > now() order by i.created_at desc`, u.Email)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		out = append(out, map[string]any{
			"id":             r["id"],
			"organizationId": r["organizationId"],
			"email":          r["email"],
			"role":           r["role"],
			"status":         r["status"],
			"expiresAt":      r["expiresAt"],
			"inviterId":      r["inviterId"],
			"createdAt":      r["createdAt"],
			"projectAccess":  r["projectAccess"],
			"projectIds":     stringSlice(r, "projectIds"),
			"organization":   map[string]any{"id": r["organizationId"], "name": r["workspaceName"]},
			"workspaceName":  r["workspaceName"],
		})
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleGetOrganizationInvitation(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	row, err := s.queryOne(r.Context(), `select id, workspace_id as organization_id, email, role, status, expires_at, inviter_id, created_at, project_access, project_ids from invitation where id=$1`, id)
	if err != nil {
		authErr(w, 404, "Invitation not found", "INVITATION_NOT_FOUND")
		return
	}
	httpx.WriteJSON(w, 200, shapeInvitations([]map[string]any{row})[0])
}

func (s *Server) handleAcceptInvitation(w http.ResponseWriter, r *http.Request) {
	var body struct {
		InvitationID string `json:"invitationId"`
	}
	_ = s.body(r, &body)
	_, u := s.currentSession(r)
	ctx := r.Context()
	row, err := s.queryOne(ctx, `select * from invitation where id=$1`, body.InvitationID)
	if err != nil {
		authErr(w, 404, "Invitation not found", "INVITATION_NOT_FOUND")
		return
	}
	if !strings.EqualFold(str(row, "email"), u.Email) {
		authErr(w, 403, "This invitation is for another email address", "FORBIDDEN")
		return
	}
	if str(row, "status") != "pending" || timeValue(row, "expiresAt") != nil && timeValue(row, "expiresAt").Before(time.Now()) {
		authErr(w, 400, "Invitation is no longer valid", "INVITATION_EXPIRED")
		return
	}
	wsID := str(row, "workspaceId")
	row["organizationId"] = wsID
	var existing string
	_ = s.Pool.QueryRow(ctx, `select id from workspace_member where workspace_id=$1 and user_id=$2`, wsID, u.ID).Scan(&existing)
	if existing == "" {
		_, _ = s.Pool.Exec(ctx, `insert into workspace_member (id, workspace_id, role, joined_at, user_id) values($1,$2,$3,now(),$4)`, newID(), wsID, str(row, "role"), u.ID)
	}
	_, _ = s.Pool.Exec(ctx, `update invitation set status='accepted' where id=$1`, body.InvitationID)
	// Cancel leftover duplicate pending invitations for the same workspace+email
	// so an accepted user does not keep stale invites.
	_, _ = s.Pool.Exec(ctx, `update invitation set status='canceled' where workspace_id=$1 and lower(email)=lower($2) and status='pending' and id<>$3`, wsID, u.Email, body.InvitationID)
	if pa := str(row, "projectAccess"); pa == "selected" {
		ids := stringSlice(row, "projectIds")
		_, _ = s.Pool.Exec(ctx, `insert into workspace_member_access (id, workspace_id, user_id, project_access, created_at, updated_at) values($1,$2,$3,'selected',now(),now()) on conflict do nothing`, newID(), wsID, u.ID)
		for _, pid := range ids {
			_, _ = s.Pool.Exec(ctx, `insert into workspace_member_project (id, workspace_id, user_id, project_id, created_at) values($1,$2,$3,$4,now())`, newID(), wsID, u.ID, pid)
		}
	}
	if sess, _ := s.currentSession(r); sess != nil {
		_ = s.Store.SetActiveOrganization(ctx, sess.ID, wsID)
	}
	httpx.WriteJSON(w, 200, map[string]any{"invitation": shapeInvitations([]map[string]any{row})[0], "member": map[string]any{"id": newID(), "userId": u.ID, "role": str(row, "role"), "organizationId": wsID}})
}

func (s *Server) handleRejectInvitation(w http.ResponseWriter, r *http.Request) {
	var body struct {
		InvitationID string `json:"invitationId"`
	}
	_ = s.body(r, &body)
	_, _ = s.Pool.Exec(r.Context(), `update invitation set status='rejected' where id=$1`, body.InvitationID)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleCancelInvitation(w http.ResponseWriter, r *http.Request) {
	var body struct {
		InvitationID string `json:"invitationId"`
	}
	_ = s.body(r, &body)
	_, _ = s.Pool.Exec(r.Context(), `update invitation set status='canceled' where id=$1`, body.InvitationID)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleListRoles(w http.ResponseWriter, r *http.Request) {
	orgID := r.URL.Query().Get("organizationId")
	rows, err := s.query(r.Context(), `select id, workspace_id as organization_id, role, permission, created_at, updated_at from workspace_role where workspace_id=$1 order by created_at`, orgID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	for _, row := range rows {
		if p := str(row, "permission"); p != "" {
			var parsed any
			if jsonUnmarshal([]byte(p), &parsed) == nil {
				row["permission"] = parsed
			}
		}
	}
	httpx.WriteJSON(w, 200, obj(rows))
}

func (s *Server) handleCreateRole(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OrganizationID string          `json:"organizationId"`
		Role           string          `json:"role"`
		Permission     json.RawMessage `json:"permission"`
	}
	_ = s.body(r, &body)
	id := newID()
	perm := "{}"
	if len(body.Permission) > 0 {
		perm = string(body.Permission)
	}
	_, err := s.Pool.Exec(r.Context(), `insert into workspace_role (id, workspace_id, role, permission, created_at, updated_at) values($1,$2,$3,$4,now(),now())`,
		id, body.OrganizationID, body.Role, perm)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not create role"))
		return
	}
	httpx.WriteJSON(w, 200, map[string]any{"id": id, "organizationId": body.OrganizationID, "role": body.Role, "permission": body.Permission, "createdAt": time.Now()})
}

func (s *Server) handleUpdateRole(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OrganizationID string          `json:"organizationId"`
		RoleID         string          `json:"roleId"`
		Role           string          `json:"role"`
		Permission     json.RawMessage `json:"permission"`
	}
	_ = s.body(r, &body)
	if len(body.Permission) > 0 {
		_, _ = s.Pool.Exec(r.Context(), `update workspace_role set permission=$2, updated_at=now(), role=coalesce(nullif($3,''),role) where id=$1 and workspace_id=$4`,
			body.RoleID, string(body.Permission), body.Role, body.OrganizationID)
	}
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleDeleteRole(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OrganizationID string `json:"organizationId"`
		RoleID         string `json:"roleId"`
	}
	_ = s.body(r, &body)
	_, _ = s.Pool.Exec(r.Context(), `delete from workspace_role where id=$1 and workspace_id=$2`, body.RoleID, body.OrganizationID)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleHasPermission(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OrganizationID string              `json:"organizationId"`
		Permissions    map[string][]string `json:"permissions"`
	}
	_ = s.body(r, &body)
	_, u := s.currentSession(r)
	ctx := r.Context()
	if body.OrganizationID == "" {
		if sess, _ := s.currentSession(r); sess != nil && sess.ActiveOrganizationID != nil {
			body.OrganizationID = *sess.ActiveOrganizationID
		}
	}
	ok := true
	for resource, actions := range body.Permissions {
		for _, action := range actions {
			if !s.hasPermission(ctx, body.OrganizationID, u.ID, resource, action) {
				ok = false
			}
		}
	}
	httpx.WriteJSON(w, 200, map[string]any{"success": ok, "error": nil})
}

// ---- device flow (minimal) -------------------------------------------------

func (s *Server) handleDeviceCode(w http.ResponseWriter, r *http.Request) {
	code := auth.RandomToken(24)
	userCode := strings.ToUpper(auth.RandomToken(4))
	_, _ = s.Pool.Exec(r.Context(), `insert into device_code (id, device_code, user_code, expires_at, status, created_at, updated_at) values($1,$2,$3,$4,'pending',now(),now())`,
		newID(), code, userCode, time.Now().Add(10*time.Minute))
	httpx.WriteJSON(w, 200, map[string]any{
		"device_code": code, "user_code": userCode,
		"verification_uri": s.Cfg.ClientURL + "/device", "expires_in": 600, "interval": 5,
	})
}

func (s *Server) handleDeviceApprove(w http.ResponseWriter, r *http.Request) {
	var body struct {
		UserCode string `json:"userCode"`
	}
	_ = s.body(r, &body)
	_, u := s.currentSession(r)
	_, _ = s.Pool.Exec(r.Context(), `update device_code set status='approved', user_id=$2, updated_at=now() where upper(user_code)=upper($1)`, body.UserCode, u.ID)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleDeviceDeny(w http.ResponseWriter, r *http.Request) {
	var body struct {
		UserCode string `json:"userCode"`
	}
	_ = s.body(r, &body)
	_, _ = s.Pool.Exec(r.Context(), `update device_code set status='denied', updated_at=now() where upper(user_code)=upper($1)`, body.UserCode)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleDeviceToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DeviceCode string `json:"device_code"`
	}
	_ = s.body(r, &body)
	var status string
	var userID *string
	err := s.Pool.QueryRow(r.Context(), `select status, user_id from device_code where device_code=$1`, body.DeviceCode).Scan(&status, &userID)
	if err != nil {
		authErr(w, 400, "Invalid device code", "INVALID_DEVICE_CODE")
		return
	}
	if status != "approved" || userID == nil {
		httpx.WriteJSON(w, 200, map[string]any{"error": "authorization_pending"})
		return
	}
	u, err := s.Store.FindUserByID(r.Context(), *userID)
	if err != nil {
		authErr(w, 400, "Invalid user", "INVALID_DEVICE_CODE")
		return
	}
	sess := &auth.Session{UserID: u.ID}
	_ = s.Store.CreateSession(r.Context(), sess, "", "device")
	httpx.WriteJSON(w, 200, map[string]any{"access_token": sess.Token, "token_type": "Bearer", "expires_in": int(auth.SessionLifetime.Seconds()), "user": s.userJSON(u)})
}

var _ = errors.Is
var _ = dbx.ErrNoRows
