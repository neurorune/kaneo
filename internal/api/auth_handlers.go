package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"net/url"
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
	r.Get("/verify-email", s.handleVerifyEmail)
	r.Post("/verify-email", s.handleVerifyEmail)
	r.Post("/send-verification-email", s.handleSendVerificationEmail)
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

// ---- shared auth flow helpers ----------------------------------------------

const (
	otpLifetime               = 5 * time.Minute
	otpMaxAttempts            = 5
	emailVerificationLifetime = 24 * time.Hour
	passwordResetLifetime     = time.Hour
)

// registrationPolicy is the subset of instance_settings that gates account
// creation and email confirmation.
type registrationPolicy struct {
	RegistrationEnabled         bool
	PasswordRegistrationEnabled bool
	RequireEmailVerification    bool
}

func (s *Server) registrationPolicy(ctx context.Context) registrationPolicy {
	st := s.instanceSettings(ctx)
	return registrationPolicy{
		RegistrationEnabled:         boolean(st, "registrationEnabled"),
		PasswordRegistrationEnabled: boolean(st, "passwordRegistrationEnabled"),
		RequireEmailVerification:    boolean(st, "requireEmailVerification"),
	}
}

// instanceName is the configured product name used in outgoing mail.
func (s *Server) instanceName(ctx context.Context) string {
	var name string
	_ = s.Pool.QueryRow(ctx, `select coalesce(nullif(instance_name,''),'Kaneo') from instance_settings where id='instance'`).Scan(&name)
	if strings.TrimSpace(name) == "" {
		return "Kaneo"
	}
	return name
}

// isFirstRealUser reports whether no non-anonymous account exists yet. Guests
// never take the bootstrap administrator role away from the first real user.
func (s *Server) isFirstRealUser(ctx context.Context) (bool, error) {
	var realUsers int
	if err := s.Pool.QueryRow(ctx, `select count(*) from "user" where coalesce(is_anonymous,0)=0`).Scan(&realUsers); err != nil {
		return false, err
	}
	return realUsers == 0, nil
}

// assignBootstrapAdminRole promotes the first registered account.
func (s *Server) assignBootstrapAdminRole(ctx context.Context, u *auth.User) error {
	first, err := s.isFirstRealUser(ctx)
	if err != nil {
		return err
	}
	if first {
		role := "admin"
		u.Role = &role
	}
	return nil
}

// validPendingInvitation reports whether email holds (or invitationID names)
// a usable invitation to a non-archived workspace.
func (s *Server) validPendingInvitation(ctx context.Context, email, invitationID string) bool {
	var n int
	err := s.Pool.QueryRow(ctx, `select count(*) from invitation i join workspace w on w.id=i.workspace_id
		where lower(i.email)=lower($1) and i.status='pending' and i.expires_at > now()
		and w.archived_at is null and ($2='' or i.id=$2)`, email, invitationID).Scan(&n)
	return err == nil && n > 0
}

// randomOTP returns a cryptographically random six digit code.
func randomOTP() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

// hashOTP derives the stored verifier from the server secret, so a database
// leak does not expose a six digit code to an offline search.
func (s *Server) hashOTP(code string) string {
	mac := hmac.New(sha256.New, []byte(s.Auth.Secret))
	_, _ = mac.Write([]byte(code))
	return hex.EncodeToString(mac.Sum(nil))
}

// otpMatches compares the verifier of code against the stored one in constant
// time.
func (s *Server) otpMatches(storedHash, code string) bool {
	return subtle.ConstantTimeCompare([]byte(storedHash), []byte(s.hashOTP(code))) == 1
}

// createEmailVerificationToken stores a single-use token for userID.
func (s *Server) createEmailVerificationToken(ctx context.Context, userID string) (string, error) {
	token := auth.RandomToken(32)
	if _, err := s.Pool.Exec(ctx, `delete from verification where identifier like 'email-verification:%' and value=$1`, userID); err != nil {
		return "", err
	}
	_, err := s.Pool.Exec(ctx, `insert into verification (id, identifier, value, expires_at, created_at, updated_at)
		values($1,$2,$3,$4,now(),now())`, newID(), "email-verification:"+token, userID, time.Now().Add(emailVerificationLifetime))
	return token, err
}

// sendVerificationEmail mails a confirmation link. callbackURL is where the
// browser lands after confirming; empty means the web sign-in page.
func (s *Server) sendVerificationEmail(ctx context.Context, u *auth.User, callbackURL string) error {
	if u == nil {
		return fmt.Errorf("no user to verify")
	}
	token, err := s.createEmailVerificationToken(ctx, u.ID)
	if err != nil {
		return err
	}
	callback := s.safeCallbackURL(callbackURL)
	link := strings.TrimRight(s.Cfg.APIURL, "/") + "/api/auth/verify-email?token=" + url.QueryEscape(token) + "&callbackURL=" + url.QueryEscape(callback)
	subject, body := verificationEmail(s.instanceName(ctx), link, emailVerificationLifetime)
	return s.sendMail(u.Email, subject, body)
}

// safeCallbackURL only allows redirects back to the configured web or API
// origin, preventing the verification link from becoming an open redirect.
func (s *Server) safeCallbackURL(raw string) string {
	def := strings.TrimRight(s.Cfg.ClientURL, "/") + "/auth/sign-in"
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return def
	}
	origin := strings.ToLower(u.Scheme + "://" + u.Host)
	for _, base := range []string{s.Cfg.ClientURL, s.Cfg.APIURL} {
		b, err := url.Parse(base)
		if err != nil {
			continue
		}
		if origin == strings.ToLower(b.Scheme+"://"+b.Host) {
			return raw
		}
	}
	return def
}

func redirectWithError(w http.ResponseWriter, r *http.Request, callback, code string) {
	u, err := url.Parse(callback)
	if err != nil {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	q := u.Query()
	q.Set("error", code)
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// handleVerifyEmail consumes a verification token and redirects the browser
// to the web app. Better Auth exposes this as GET /verify-email.
func (s *Server) handleVerifyEmail(w http.ResponseWriter, r *http.Request) {
	callback := s.safeCallbackURL(r.URL.Query().Get("callbackURL"))
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	if token == "" {
		redirectWithError(w, r, callback, "invalid_token")
		return
	}
	ctx := r.Context()
	var userID string
	if err := s.Pool.QueryRow(ctx, `delete from verification where identifier=$1 and expires_at > now() returning value`,
		"email-verification:"+token).Scan(&userID); err != nil {
		redirectWithError(w, r, callback, "invalid_token")
		return
	}
	_, _ = s.Pool.Exec(ctx, `delete from verification where identifier like 'email-verification:%' and value=$1`, userID)
	if _, err := s.Pool.Exec(ctx, `update "user" set email_verified=1, updated_at=now() where id=$1`, userID); err != nil {
		logErr("verify email", err)
		redirectWithError(w, r, callback, "invalid_token")
		return
	}
	http.Redirect(w, r, callback, http.StatusFound)
}

// handleSendVerificationEmail re-sends the confirmation link. It intentionally
// reports success for unknown or already verified addresses so the endpoint
// cannot be used to enumerate accounts.
func (s *Server) handleSendVerificationEmail(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email       string `json:"email"`
		CallbackURL string `json:"callbackURL"`
	}
	_ = s.body(r, &body)
	ctx := r.Context()
	email := strings.ToLower(strings.TrimSpace(body.Email))
	if email == "" {
		if u := userFrom(ctx); u != nil {
			email = strings.ToLower(u.Email)
		}
	}
	if email != "" {
		if u, err := s.Store.FindUserByEmail(ctx, email); err == nil && !u.EmailVerified {
			if err := s.sendVerificationEmail(ctx, u, body.CallbackURL); err != nil {
				logErr("send verification email", err)
			}
		}
	}
	httpx.WriteJSON(w, 200, map[string]any{"status": true})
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
		// Better Auth answers with a literal JSON null, which the web client
		// expects when signed out.
		httpx.WriteJSON(w, 200, json.RawMessage("null"))
		return
	}
	httpx.WriteJSON(w, 200, s.sessionJSON(sess, u))
}

type credsBody struct {
	Email        string `json:"email"`
	Password     string `json:"password"`
	Name         string `json:"name"`
	Locale       string `json:"locale"`
	Remember     bool   `json:"rememberMe"`
	InvitationID string `json:"invitationId"`
}

func (s *Server) handleSignUpEmail(w http.ResponseWriter, r *http.Request) {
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
	if len(body.Password) > 128 {
		authErr(w, 400, "Password must be at most 128 characters", "PASSWORD_TOO_LONG")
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
	first, err := s.isFirstRealUser(ctx)
	if err != nil {
		logErr("signup count users", err)
		httpx.WriteError(w, httpx.Internal("Could not create user"))
		return
	}
	policy := s.registrationPolicy(ctx)
	if !first {
		if !policy.PasswordRegistrationEnabled {
			authErr(w, 403, "Local account registration is disabled", "LOCAL_REGISTRATION_DISABLED")
			return
		}
		if !policy.RegistrationEnabled {
			invitationID := strings.TrimSpace(r.Header.Get("x-invitation-id"))
			if invitationID == "" {
				invitationID = strings.TrimSpace(body.InvitationID)
			}
			if invitationID == "" {
				invitationID = strings.TrimSpace(r.URL.Query().Get("invitationId"))
			}
			if invitationID == "" || !s.validPendingInvitation(ctx, body.Email, invitationID) {
				authErr(w, 403, "Registration is currently disabled. Please use a valid invitation link to create an account.", "REGISTRATION_NOT_ALLOWED")
				return
			}
		}
	}
	// When the instance requires a confirmed email, new password sign-ups
	// start unverified and get no session until the link is used.
	needsVerification := !first && policy.RequireEmailVerification
	u := &auth.User{ID: newID(), Name: body.Name, Email: body.Email, EmailVerified: !needsVerification}
	if body.Locale != "" {
		u.Locale = &body.Locale
	}
	if err := s.assignBootstrapAdminRole(ctx, u); err != nil {
		logErr("signup count users", err)
		httpx.WriteError(w, httpx.Internal("Could not create user"))
		return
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
	if needsVerification {
		if _, err := s.Pool.Exec(ctx, `update "user" set email_verified=0, email_verification_required=1 where id=$1`, u.ID); err != nil {
			logErr("signup verification flag", err)
		}
		u.EmailVerified = false
		if err := s.sendVerificationEmail(ctx, u, ""); err != nil {
			logErr("signup verification email", err)
		}
		httpx.WriteJSON(w, 200, map[string]any{"token": "", "user": s.userJSON(u)})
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

// accountBanActive reports whether a ban is in force (an expired ban is not).
func accountBanActive(u *auth.User) bool {
	if u == nil || u.Banned == nil || !*u.Banned {
		return false
	}
	return u.BanExpires == nil || u.BanExpires.After(time.Now())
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
	if accountBanActive(u) {
		authErr(w, 403, "Your account has been banned", "BANNED_USER")
		return
	}
	hash, err := s.Store.GetPasswordHash(ctx, u.ID)
	if err != nil || !auth.VerifyPassword(hash, body.Password) {
		authErr(w, 401, "Invalid email or password", "INVALID_EMAIL_OR_PASSWORD")
		return
	}
	if s.registrationPolicy(ctx).RequireEmailVerification {
		var required, verified bool
		_ = s.Pool.QueryRow(ctx, `select email_verification_required, email_verified from "user" where id=$1`, u.ID).Scan(&required, &verified)
		if required && !verified {
			if err := s.sendVerificationEmail(ctx, u, ""); err != nil {
				logErr("sign-in verification email", err)
			}
			authErr(w, 403, "Email is not verified", "EMAIL_NOT_VERIFIED")
			return
		}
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
		Name   *string         `json:"name"`
		Image  json.RawMessage `json:"image"`
		Locale *string         `json:"locale"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, u := s.currentSession(r)
	ctx := r.Context()
	if body.Name != nil {
		name := strings.TrimSpace(*body.Name)
		if name == "" {
			authErr(w, 400, "Name is required", "INVALID_NAME")
			return
		}
		if _, err := s.Pool.Exec(ctx, `update "user" set name=$2, updated_at=now() where id=$1`, u.ID, name); err != nil {
			httpx.WriteError(w, httpx.Internal("Could not update user"))
			return
		}
	}
	// image distinguishes an omitted field from an explicit null, which
	// clears the avatar (the web client sends {image: null} when removing it).
	if len(body.Image) > 0 {
		if string(body.Image) == "null" {
			if _, err := s.Pool.Exec(ctx, `update "user" set image=null, updated_at=now() where id=$1`, u.ID); err != nil {
				httpx.WriteError(w, httpx.Internal("Could not update user"))
				return
			}
		} else {
			var image string
			if err := jsonUnmarshal(body.Image, &image); err != nil {
				authErr(w, 400, "Invalid image", "INVALID_IMAGE")
				return
			}
			if _, err := s.Pool.Exec(ctx, `update "user" set image=$2, updated_at=now() where id=$1`, u.ID, image); err != nil {
				httpx.WriteError(w, httpx.Internal("Could not update user"))
				return
			}
		}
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
	if len(body.NewPassword) > 128 {
		authErr(w, 400, "Password must be at most 128 characters", "PASSWORD_TOO_LONG")
		return
	}
	sess, u := s.currentSession(r)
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
	// better-auth keeps the current session and drops the rest on request.
	if body.RevokeOtherSessions {
		if sess != nil {
			_, _ = s.Pool.Exec(ctx, `delete from session where user_id=$1 and id<>$2`, u.ID, sess.ID)
		} else {
			_ = s.Store.DeleteUserSessions(ctx, u.ID)
		}
	}
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleRequestPasswordReset(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email      string `json:"email"`
		RedirectTo string `json:"redirectTo"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	// Upstream refuses the request when no mail transport exists instead of
	// silently generating an unusable link.
	if !s.Cfg.HasSMTP() {
		authErr(w, 403, "Password reset requires email delivery to be configured", "EMAIL_DELIVERY_NOT_CONFIGURED")
		return
	}
	ctx := r.Context()
	u, err := s.Store.FindUserByEmail(ctx, strings.ToLower(strings.TrimSpace(body.Email)))
	if err == nil {
		token := auth.RandomToken(32)
		// Only the newest link stays valid, in either stored format.
		_, _ = s.Pool.Exec(ctx, `delete from verification where identifier=$1 or (identifier like 'reset-password:%' and value=$2)`,
			"reset-password:"+u.Email, u.ID)
		_, _ = s.Pool.Exec(ctx, `insert into verification (id, identifier, value, expires_at, created_at, updated_at) values($1,$2,$3,$4,now(),now())`,
			newID(), "reset-password:"+u.Email, token, time.Now().Add(passwordResetLifetime))
		if err := s.sendPasswordResetEmail(u.Email, s.instanceName(ctx), token); err != nil {
			logErr("password reset email", err)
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
	if len(body.NewPassword) > 128 {
		authErr(w, 400, "Password must be at most 128 characters", "PASSWORD_TOO_LONG")
		return
	}
	token := strings.TrimSpace(body.Token)
	if token == "" {
		authErr(w, 400, "Invalid token", "INVALID_TOKEN")
		return
	}
	ctx := r.Context()
	// Two stored shapes are accepted: the upstream one (identifier holds the
	// token, value the user id) and the older local one used by admin mail
	// (identifier holds the email, value the token). Deleting the row as part
	// of the lookup makes the token single use.
	var userID, email string
	if err := s.Pool.QueryRow(ctx, `delete from verification where identifier=$1 and expires_at > now() returning value`,
		"reset-password:"+token).Scan(&userID); err != nil {
		var identifier string
		if err := s.Pool.QueryRow(ctx, `delete from verification where value=$1 and identifier like 'reset-password:%' and expires_at > now() returning identifier`,
			token).Scan(&identifier); err != nil {
			authErr(w, 400, "Invalid token", "INVALID_TOKEN")
			return
		}
		email = strings.TrimPrefix(identifier, "reset-password:")
	}
	var u *auth.User
	var err error
	if userID != "" {
		u, err = s.Store.FindUserByID(ctx, userID)
	} else {
		u, err = s.Store.FindUserByEmail(ctx, email)
	}
	if err != nil {
		authErr(w, 400, "Invalid token", "INVALID_TOKEN")
		return
	}
	hash, _ := auth.HashPassword(body.NewPassword)
	if err := s.Store.UpdatePassword(ctx, u.ID, hash); err != nil {
		httpx.WriteError(w, httpx.Internal("Could not reset password"))
		return
	}
	// Upstream sets revokeSessionsOnPasswordReset, so every old session dies.
	_ = s.Store.DeleteUserSessions(ctx, u.ID)
	_, _ = s.Pool.Exec(ctx, `delete from verification where identifier like 'reset-password:%' and (identifier=$1 or value=$2)`, "reset-password:"+u.Email, u.ID)
	httpx.WriteJSON(w, 200, map[string]any{"status": true})
}

// roleIncludesOwner reports whether a comma separated role list has owner.
func roleIncludesOwner(role string) bool {
	for _, part := range strings.Split(role, ",") {
		if strings.TrimSpace(part) == "owner" {
			return true
		}
	}
	return false
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	sess, u := s.currentSession(r)
	ctx := r.Context()
	// Account deletion is a session-only operation: API keys must not be able
	// to destroy the account that owns them.
	if sess == nil {
		authErr(w, 401, "Unauthorized", "UNAUTHORIZED")
		return
	}
	// better-auth requires a fresh session for account deletion; the web app
	// maps SESSION_EXPIRED to a re-authentication prompt.
	if time.Since(sess.CreatedAt) > 24*time.Hour {
		authErr(w, 400, "Session is not fresh. Please sign in again.", "SESSION_EXPIRED")
		return
	}
	memberships, err := s.query(ctx, `select m.workspace_id, m.role, w.name as workspace_name
		from workspace_member m join workspace w on w.id=m.workspace_id where m.user_id=$1`, u.ID)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not delete account"))
		return
	}
	var deleteWorkspaces, leaveWorkspaces []string
	var blocked []string
	for _, m := range memberships {
		wsID := str(m, "workspaceId")
		var memberCount int
		if err := s.Pool.QueryRow(ctx, `select count(*) from workspace_member where workspace_id=$1`, wsID).Scan(&memberCount); err != nil {
			httpx.WriteError(w, httpx.Internal("Could not delete account"))
			return
		}
		ownerCount := 0
		if roleRows, err := s.query(ctx, `select role from workspace_member where workspace_id=$1`, wsID); err == nil {
			for _, row := range roleRows {
				if roleIncludesOwner(str(row, "role")) {
					ownerCount++
				}
			}
		}
		switch {
		case memberCount <= 1:
			// The last member's workspaces go with the account (upstream plan).
			deleteWorkspaces = append(deleteWorkspaces, wsID)
		case roleIncludesOwner(str(m, "role")) && ownerCount <= 1:
			blocked = append(blocked, str(m, "workspaceName"))
		default:
			leaveWorkspaces = append(leaveWorkspaces, wsID)
		}
	}
	if len(blocked) > 0 {
		quoted := make([]string, len(blocked))
		for i, name := range blocked {
			quoted[i] = `"` + name + `"`
		}
		authErr(w, 409, "You are the only owner of "+strings.Join(quoted, ", ")+". Transfer ownership or delete it before deleting your account.", "SOLE_WORKSPACE_OWNER")
		return
	}
	for _, wsID := range deleteWorkspaces {
		if _, err := s.Pool.Exec(ctx, `delete from workspace where id=$1`, wsID); err != nil {
			logErr("delete account workspace", err)
			httpx.WriteError(w, httpx.Internal("Could not delete account"))
			return
		}
	}
	for _, wsID := range leaveWorkspaces {
		_, _ = s.Pool.Exec(ctx, `delete from workspace_member where workspace_id=$1 and user_id=$2`, wsID, u.ID)
	}
	for _, q := range []string{
		`delete from session where user_id=$1`,
		`delete from apikey where user_id=$1 or reference_id=$1`,
		`delete from notification where user_id=$1`,
	} {
		_, _ = s.Pool.Exec(ctx, q, u.ID)
	}
	if _, err := s.Pool.Exec(ctx, `delete from "user" where id=$1`, u.ID); err != nil {
		logErr("delete account", err)
		httpx.WriteError(w, httpx.Internal("Could not delete account"))
		return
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
		Type  string `json:"type"`
	}
	_ = s.body(r, &body)
	email := strings.ToLower(strings.TrimSpace(body.Email))
	if email == "" || !strings.Contains(email, "@") {
		authErr(w, 400, "Invalid email", "INVALID_EMAIL")
		return
	}
	if body.Type != "" && body.Type != "sign-in" {
		authErr(w, 400, "Unsupported verification type", "INVALID_OTP_TYPE")
		return
	}
	ctx := r.Context()
	u, _ := s.Store.FindUserByEmail(ctx, email)
	policy := s.registrationPolicy(ctx)
	deliver := true
	if !policy.PasswordRegistrationEnabled {
		deliver = u != nil
	} else if !policy.RegistrationEnabled {
		first, _ := s.isFirstRealUser(ctx)
		deliver = first || u != nil || s.validPendingInvitation(ctx, email, r.Header.Get("x-invitation-id"))
	}
	// Banned accounts never receive a usable code.
	if deliver && (u == nil || !accountBanActive(u)) {
		code, err := randomOTP()
		if err != nil {
			httpx.WriteError(w, httpx.Internal("Could not create code"))
			return
		}
		_, _ = s.Pool.Exec(ctx, `delete from verification where identifier=$1`, "otp:"+email)
		_, _ = s.Pool.Exec(ctx, `delete from verification where identifier=$1`, "otp-attempts:"+email)
		_, err = s.Pool.Exec(ctx, `insert into verification (id, identifier, value, expires_at, created_at, updated_at) values($1,$2,$3,$4,now(),now())`,
			newID(), "otp:"+email, s.hashOTP(code), time.Now().Add(otpLifetime))
		if err != nil {
			logErr("email otp", err)
			httpx.WriteError(w, httpx.Internal("Could not create code"))
			return
		}
		subject, text := otpEmail(s.instanceName(ctx), code, otpLifetime)
		if err := s.sendMail(email, subject, text); err != nil {
			logErr("email otp delivery", err)
		}
	}
	// The response never reveals whether the address can sign in.
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleSignInEmailOTP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
		OTP   string `json:"otp"`
		Name  string `json:"name"`
	}
	_ = s.body(r, &body)
	email := strings.ToLower(strings.TrimSpace(body.Email))
	code := strings.TrimSpace(body.OTP)
	if email == "" || !strings.Contains(email, "@") || code == "" {
		authErr(w, 401, "Invalid code", "INVALID_OTP")
		return
	}
	ctx := r.Context()
	identifier := "otp:" + email
	var storedHash string
	var expires time.Time
	if err := s.Pool.QueryRow(ctx, `select value, expires_at from verification where identifier=$1 order by created_at desc limit 1`, identifier).
		Scan(&storedHash, &expires); err != nil {
		authErr(w, 401, "Invalid code", "INVALID_OTP")
		return
	}
	if !expires.After(time.Now()) {
		_, _ = s.Pool.Exec(ctx, `delete from verification where identifier=$1`, identifier)
		authErr(w, 401, "Code expired", "OTP_EXPIRED")
		return
	}
	attempts := 0
	var attemptValue string
	if err := s.Pool.QueryRow(ctx, `select value from verification where identifier=$1`, "otp-attempts:"+email).Scan(&attemptValue); err == nil {
		fmt.Sscanf(attemptValue, "%d", &attempts)
	}
	if attempts >= otpMaxAttempts {
		_, _ = s.Pool.Exec(ctx, `delete from verification where identifier=$1`, identifier)
		authErr(w, 429, "Too many attempts", "TOO_MANY_ATTEMPTS")
		return
	}
	if !s.otpMatches(storedHash, code) {
		attempts++
		_, _ = s.Pool.Exec(ctx, `delete from verification where identifier=$1`, "otp-attempts:"+email)
		_, _ = s.Pool.Exec(ctx, `insert into verification (id, identifier, value, expires_at, created_at, updated_at) values($1,$2,$3,$4,now(),now())`,
			newID(), "otp-attempts:"+email, fmt.Sprintf("%d", attempts), time.Now().Add(otpLifetime))
		if attempts >= otpMaxAttempts {
			_, _ = s.Pool.Exec(ctx, `delete from verification where identifier=$1`, identifier)
			authErr(w, 429, "Too many attempts", "TOO_MANY_ATTEMPTS")
			return
		}
		authErr(w, 401, "Invalid code", "INVALID_OTP")
		return
	}
	_, _ = s.Pool.Exec(ctx, `delete from verification where identifier=$1`, identifier)
	_, _ = s.Pool.Exec(ctx, `delete from verification where identifier=$1`, "otp-attempts:"+email)

	u, err := s.Store.FindUserByEmail(ctx, email)
	if err == nil {
		if accountBanActive(u) {
			authErr(w, 403, "Your account has been banned", "BANNED_USER")
			return
		}
		// Receiving the code proves control of the address.
		if !u.EmailVerified {
			_ = s.Store.SetEmailVerified(ctx, u.ID, true)
			u.EmailVerified = true
		}
		sess := s.startSession(w, r, u)
		token := ""
		if sess != nil {
			token = sess.Token
		}
		httpx.WriteJSON(w, 200, map[string]any{"token": token, "user": s.userJSON(u)})
		return
	}

	// First-time code sign-in creates the account, subject to the same
	// registration policy as a password sign-up.
	first, ferr := s.isFirstRealUser(ctx)
	if ferr != nil {
		httpx.WriteError(w, httpx.Internal("Could not create user"))
		return
	}
	policy := s.registrationPolicy(ctx)
	if !first {
		if !policy.PasswordRegistrationEnabled {
			authErr(w, 403, "Local account registration is disabled", "LOCAL_REGISTRATION_DISABLED")
			return
		}
		if !policy.RegistrationEnabled && !s.validPendingInvitation(ctx, email, r.Header.Get("x-invitation-id")) {
			authErr(w, 403, "Registration is currently disabled. Please use a valid invitation link to create an account.", "REGISTRATION_NOT_ALLOWED")
			return
		}
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = strings.Split(email, "@")[0]
	}
	nu := &auth.User{ID: newID(), Name: name, Email: email, EmailVerified: true}
	if err := s.assignBootstrapAdminRole(ctx, nu); err != nil {
		httpx.WriteError(w, httpx.Internal("Could not create user"))
		return
	}
	if err := s.Store.CreateUser(ctx, nu, ""); err != nil {
		if !isUniqueViolation(err) {
			logErr("email otp create user", err)
			httpx.WriteError(w, httpx.Internal("Could not create user"))
			return
		}
		nu, err = s.Store.FindUserByEmail(ctx, email)
		if err != nil {
			httpx.WriteError(w, httpx.Internal("Could not create user"))
			return
		}
	}
	sess := s.startSession(w, r, nu)
	token := ""
	if sess != nil {
		token = sess.Token
	}
	httpx.WriteJSON(w, 200, map[string]any{"token": token, "user": s.userJSON(nu)})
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
	if !s.workspaceCreationAllowed(ctx, u.ID) {
		authErr(w, 403, "Workspace creation is restricted to administrators", "WORKSPACE_CREATION_RESTRICTED")
		return
	}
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
	var metadata any
	if len(body.Metadata) > 0 {
		metadata = string(body.Metadata)
	}
	_, err := s.Pool.Exec(ctx, `insert into workspace (id, name, description, created_at, slug, logo, metadata) values($1,$2,$3,now(),$4,$5,$6)`,
		id, name, desc, slug, logo, metadata)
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
	visibleInvites := make([]map[string]any, 0, len(invites))
	for _, inv := range invites {
		if s.canViewInvitation(ctx, u, orgID, str(inv, "role")) {
			visibleInvites = append(visibleInvites, inv)
		}
	}
	out := workspaceJSON(ws)
	out["members"] = shapeMembers(members)
	out["invitations"] = shapeInvitations(visibleInvites)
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
				"id":        r["userId"],
				"name":      r["name"],
				"email":     r["email"],
				"image":     r["image"],
				"createdAt": r["userCreatedAt"],
				"updatedAt": r["userUpdatedAt"],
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
			Name        *string         `json:"name"`
			Slug        *string         `json:"slug"`
			Logo        json.RawMessage `json:"logo"`
			Description *string         `json:"description"`
			Metadata    json.RawMessage `json:"metadata"`
		} `json:"data"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, u := s.currentSession(r)
	ctx := r.Context()
	if _, _, err := s.requireWorkspaceMembership(ctx, body.OrganizationID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if !s.hasPermission(ctx, body.OrganizationID, u.ID, "workspace", "update") {
		authErr(w, 403, "Missing permission", "FORBIDDEN")
		return
	}
	current, err := s.queryOne(ctx, `select * from workspace where id=$1`, body.OrganizationID)
	if err != nil {
		httpx.WriteError(w, httpx.NotFound("Workspace not found"))
		return
	}
	name, slug := str(current, "name"), str(current, "slug")
	description := str(current, "description")
	var logo any
	if current["logo"] != nil {
		logo = str(current, "logo")
	}
	metadataRaw := str(current, "metadata")
	if body.Data.Name != nil {
		name = strings.TrimSpace(*body.Data.Name)
		if name == "" {
			authErr(w, 400, "Workspace name is required", "INVALID_WORKSPACE_NAME")
			return
		}
	}
	if body.Data.Slug != nil {
		slug = strings.TrimSpace(*body.Data.Slug)
		if slug == "" {
			authErr(w, 400, "Workspace slug is required", "INVALID_WORKSPACE_SLUG")
			return
		}
	}
	if len(body.Data.Logo) > 0 {
		if string(body.Data.Logo) == "null" {
			logo = nil
		} else {
			var value string
			if err := jsonUnmarshal(body.Data.Logo, &value); err != nil {
				authErr(w, 400, "Invalid logo", "INVALID_LOGO")
				return
			}
			logo = value
		}
	}
	if body.Data.Description != nil {
		description = *body.Data.Description
	}
	// Metadata is merged, not replaced, and only an explicit description
	// field wins over the description carried inside metadata.
	if len(body.Data.Metadata) > 0 && string(body.Data.Metadata) != "null" {
		merged := map[string]any{}
		if metadataRaw != "" {
			_ = jsonUnmarshal([]byte(metadataRaw), &merged)
		}
		var incoming map[string]any
		if err := jsonUnmarshal(body.Data.Metadata, &incoming); err != nil {
			authErr(w, 400, "Invalid metadata", "INVALID_METADATA")
			return
		}
		for k, v := range incoming {
			merged[k] = v
		}
		if body.Data.Description == nil {
			if d, ok := incoming["description"].(string); ok {
				description = d
			}
		}
		if b, err := json.Marshal(merged); err == nil {
			metadataRaw = string(b)
		}
	}
	var metadata any
	if metadataRaw != "" {
		metadata = metadataRaw
	}
	if _, err := s.Pool.Exec(ctx, `update workspace set name=$2, slug=$3, logo=$4, description=$5, metadata=$6 where id=$1`,
		body.OrganizationID, name, slug, logo, description, metadata); err != nil {
		if isUniqueViolation(err) {
			authErr(w, 400, "Workspace slug already taken", "ORGANIZATION_ALREADY_EXISTS")
			return
		}
		logErr("update workspace", err)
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
	roles := normalizeRoles(parseRoles(body.Role))
	if len(roles) == 0 {
		roles = []string{"member"}
	}
	callerOwner := roleIncludesOwner(role)
	var targetRole string
	if err := s.Pool.QueryRow(ctx, `select role from workspace_member where id=$1 and workspace_id=$2`, body.MemberID, body.OrganizationID).Scan(&targetRole); err != nil {
		authErr(w, 404, "Member not found", "MEMBER_NOT_FOUND")
		return
	}
	// Only owners may touch an owner membership or grant the owner role.
	if roleIncludesOwner(targetRole) && !callerOwner {
		authErr(w, 403, "Only owners can change an owner", "FORBIDDEN")
		return
	}
	for _, rname := range roles {
		if rname == "owner" && !callerOwner {
			authErr(w, 403, "Only owners can grant owner", "FORBIDDEN")
			return
		}
		if !s.workspaceRoleAssignable(ctx, body.OrganizationID, rname) {
			authErr(w, 400, "Unknown role: "+rname, "INVALID_ROLE_NAME")
			return
		}
	}
	if roleIncludesOwner(targetRole) && !roleIncludesOwner(strings.Join(roles, ",")) {
		var otherOwners int
		_ = s.Pool.QueryRow(ctx, `select count(*) from workspace_member where workspace_id=$1 and id<>$2 and (',' || lower(coalesce(role,'')) || ',') like '%,owner,%'`, body.OrganizationID, body.MemberID).Scan(&otherOwners)
		if otherOwners == 0 {
			authErr(w, 400, "Workspace must have at least one owner", "LAST_OWNER")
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
	if !roleIncludesOwner(role) && !strings.Contains(role, "admin") {
		authErr(w, 403, "Missing permission", "FORBIDDEN")
		return
	}
	var targetMemberID, targetUserID, targetRole string
	if err := s.Pool.QueryRow(ctx, `select m.id, m.user_id, m.role from workspace_member m join "user" x on x.id=m.user_id
		where m.workspace_id=$1 and (m.id=$2 or m.user_id=$2 or lower(x.email)=lower($2)) limit 1`,
		body.OrganizationID, target).Scan(&targetMemberID, &targetUserID, &targetRole); err != nil {
		authErr(w, 404, "Member not found", "MEMBER_NOT_FOUND")
		return
	}
	if roleIncludesOwner(targetRole) {
		if !roleIncludesOwner(role) {
			authErr(w, 403, "Only owners can remove an owner", "FORBIDDEN")
			return
		}
		var owners int
		rows, _ := s.query(ctx, `select role from workspace_member where workspace_id=$1`, body.OrganizationID)
		for _, row := range rows {
			if roleIncludesOwner(str(row, "role")) {
				owners++
			}
		}
		if owners <= 1 {
			authErr(w, 403, "You cannot remove the only owner of the workspace", "YOU_CANNOT_LEAVE_THE_ORGANIZATION_AS_THE_ONLY_OWNER")
			return
		}
	}
	_, err = s.Pool.Exec(ctx, `delete from workspace_member where id=$1 and workspace_id=$2`, targetMemberID, body.OrganizationID)
	if err != nil {
		httpx.WriteError(w, httpx.Internal("Could not remove member"))
		return
	}
	_, _ = s.Pool.Exec(ctx, `delete from workspace_member_access where workspace_id=$1 and user_id=$2`, body.OrganizationID, targetUserID)
	_, _ = s.Pool.Exec(ctx, `delete from workspace_member_project where workspace_id=$1 and user_id=$2`, body.OrganizationID, targetUserID)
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

// normalizeRoles trims, drops empties and removes duplicates in order.
func normalizeRoles(roles []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(roles))
	for _, role := range roles {
		role = strings.TrimSpace(role)
		if role == "" || seen[role] {
			continue
		}
		seen[role] = true
		out = append(out, role)
	}
	return out
}

// workspaceRoleAssignable reports whether role can be held in the workspace.
func (s *Server) workspaceRoleAssignable(ctx context.Context, workspaceID, role string) bool {
	switch role {
	case "owner", "admin", "member", "viewer":
		return true
	}
	var n int
	err := s.Pool.QueryRow(ctx, `select count(*) from workspace_role where workspace_id=$1 and role=$2`, workspaceID, role).Scan(&n)
	return err == nil && n > 0
}

// assertWorkspaceActive rejects operations on archived workspaces.
func (s *Server) assertWorkspaceActive(ctx context.Context, workspaceID string) error {
	ws, err := s.queryOne(ctx, `select archived_at from workspace where id=$1`, workspaceID)
	if err != nil {
		return httpx.NotFound("Workspace not found")
	}
	if ws["archivedAt"] != nil {
		return httpx.NewError(403, "Workspace is archived").WithCode("WORKSPACE_ARCHIVED")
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
		Resend         bool            `json:"resend"`
	}
	if err := s.body(r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	_, u := s.currentSession(r)
	ctx := r.Context()
	callerRole, ws, err := s.requireWorkspaceMembership(ctx, body.OrganizationID, u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if ws["archivedAt"] != nil {
		authErr(w, 403, "Workspace is archived", "WORKSPACE_ARCHIVED")
		return
	}
	// Inviting is governed by the invitation:create permission.
	if !s.hasPermission(ctx, body.OrganizationID, u.ID, "invitation", "create") {
		authErr(w, 403, "Missing permission", "MISSING_PERMISSION")
		return
	}
	email := strings.ToLower(strings.TrimSpace(body.Email))
	if email == "" || !strings.Contains(email, "@") {
		authErr(w, 400, "Email is required", "INVALID_EMAIL")
		return
	}
	roles := normalizeRoles(parseRoles(body.Role))
	if len(roles) == 0 {
		roles = []string{"member"}
	}
	callerOwner := roleIncludesOwner(callerRole)
	for _, role := range roles {
		if role == "owner" && !callerOwner {
			authErr(w, 403, "Only workspace owners can invite owners", "YOU_ARE_NOT_ALLOWED_TO_INVITE_USER_WITH_THIS_ROLE")
			return
		}
		if !s.workspaceRoleAssignable(ctx, body.OrganizationID, role) {
			authErr(w, 400, "Unknown role: "+role, "INVALID_ROLE_NAME")
			return
		}
	}
	var existingMember string
	_ = s.Pool.QueryRow(ctx, `select m.id from workspace_member m join "user" x on x.id=m.user_id
		where m.workspace_id=$1 and lower(x.email)=lower($2) limit 1`, body.OrganizationID, email).Scan(&existingMember)
	if existingMember != "" {
		authErr(w, 400, "User is already a member of this workspace", "USER_IS_ALREADY_A_MEMBER_OF_THIS_ORGANIZATION")
		return
	}
	projectAccess := body.ProjectAccess
	if projectAccess == "" {
		projectAccess = "all"
	}
	if projectAccess != "all" && projectAccess != "selected" {
		authErr(w, 400, "Invalid project access", "INVALID_PROJECT_ACCESS")
		return
	}
	projectIDs := body.ProjectIDs
	if projectIDs == nil {
		projectIDs = []string{}
	}
	// better-auth's default invitation lifetime is 48 hours.
	expiresAt := time.Now().Add(48 * time.Hour)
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
	if s.Cfg.HasSMTP() {
		if err := s.sendInvitationEmail(invitationEmail{
			To:            email,
			InvitationID:  id,
			WorkspaceName: str(ws, "name"),
			InviterName:   u.Name,
			InviterEmail:  u.Email,
			Role:          roleList,
			ExpiresAt:     expiresAt,
			InstanceName:  s.instanceName(ctx),
		}); err != nil {
			logErr("invitation email", err)
			// The invitation is saved; the caller can resend after fixing SMTP.
			authErr(w, 502, "Invitation saved, but email delivery failed. Check SMTP settings and resend the invitation.", "INVITATION_EMAIL_FAILED")
			return
		}
		log.Printf("invitation email sent for %s", id)
	} else {
		log.Printf("invitation %s created without SMTP", id)
	}
	httpx.WriteJSON(w, 200, shapeInvitations([]map[string]any{invite})[0])
}

// canViewInvitation mirrors upstream's hideInvitationsFromNonInviters:
// invitation IDs authorize acceptance, so only members who may invite (and,
// for owner invitations, owners) see them. Instance admins see everything.
func (s *Server) canViewInvitation(ctx context.Context, u *auth.User, workspaceID, role string) bool {
	var instanceAdmin bool
	_ = s.Pool.QueryRow(ctx, `select coalesce(role,'') like '%admin%' from "user" where id=$1`, u.ID).Scan(&instanceAdmin)
	if instanceAdmin {
		return true
	}
	if !s.hasPermission(ctx, workspaceID, u.ID, "invitation", "create") {
		return false
	}
	normalized := strings.Join(normalizeRoles(strings.Split(role, ",")), ",")
	if roleIncludesOwner(normalized) {
		var memberRole string
		_ = s.Pool.QueryRow(ctx, `select role from workspace_member where workspace_id=$1 and user_id=$2`, workspaceID, u.ID).Scan(&memberRole)
		if !roleIncludesOwner(memberRole) {
			return false
		}
	}
	return true
}

func (s *Server) handleListInvitations(w http.ResponseWriter, r *http.Request) {
	orgID := r.URL.Query().Get("organizationId")
	_, u := s.currentSession(r)
	ctx := r.Context()
	if _, _, err := s.requireWorkspaceMembership(ctx, orgID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	rows, err := s.query(ctx, `select id, workspace_id as organization_id, email, role, status, expires_at, inviter_id, created_at, project_access, project_ids from invitation where workspace_id=$1 order by created_at desc`, orgID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	visible := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		if s.canViewInvitation(ctx, u, orgID, str(row, "role")) {
			visible = append(visible, row)
		}
	}
	httpx.WriteJSON(w, 200, shapeInvitations(visible))
}

func (s *Server) handleListUserInvitations(w http.ResponseWriter, r *http.Request) {
	_, u := s.currentSession(r)
	rows, err := s.query(r.Context(), `select i.id, i.workspace_id as organization_id, i.email, i.role, i.status, i.expires_at, i.inviter_id, i.created_at, i.project_access, i.project_ids, w.name as workspace_name
		from invitation i join workspace w on w.id=i.workspace_id and w.archived_at is null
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

// roleHasCanonicalOwner reports whether role literally contains an owner
// token (no surrounding whitespace). Upstream uses this to quarantine legacy
// stored grants such as " owner" that would otherwise become real owners.
func roleHasCanonicalOwner(role string) bool {
	for _, part := range strings.Split(role, ",") {
		if part == "owner" {
			return true
		}
	}
	return false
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
	wsID := str(row, "workspaceId")
	if err := s.assertWorkspaceActive(ctx, wsID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if str(row, "status") != "pending" {
		authErr(w, 400, "Invitation is no longer valid", "INVITATION_NOT_PENDING")
		return
	}
	if exp := timeValue(row, "expiresAt"); exp != nil && exp.Before(time.Now()) {
		authErr(w, 400, "Invitation has expired", "INVITATION_EXPIRED")
		return
	}
	var existing string
	_ = s.Pool.QueryRow(ctx, `select id from workspace_member where workspace_id=$1 and user_id=$2`, wsID, u.ID).Scan(&existing)
	if existing != "" {
		authErr(w, 400, "You are already a member of this workspace", "USER_IS_ALREADY_A_MEMBER_OF_THIS_ORGANIZATION")
		return
	}
	role := strings.Join(normalizeRoles(strings.Split(str(row, "role"), ",")), ",")
	if roleIncludesOwner(role) && !roleHasCanonicalOwner(str(row, "role")) {
		authErr(w, 403, "A workspace owner must review this role before it can be used.", "OWNER_ROLE_REVIEW_REQUIRED")
		return
	}
	if role == "" {
		role = "member"
	}
	memberID := newID()
	if _, err := s.Pool.Exec(ctx, `insert into workspace_member (id, workspace_id, role, joined_at, user_id) values($1,$2,$3,now(),$4)`,
		memberID, wsID, role, u.ID); err != nil {
		logErr("accept invitation member", err)
		httpx.WriteError(w, httpx.Internal("Could not join workspace"))
		return
	}
	_, _ = s.Pool.Exec(ctx, `update invitation set status='accepted' where id=$1`, body.InvitationID)
	// Cancel leftover duplicate pending invitations for the same workspace+email
	// so an accepted user does not keep stale invites.
	_, _ = s.Pool.Exec(ctx, `update invitation set status='canceled' where workspace_id=$1 and lower(email)=lower($2) and status='pending' and id<>$3`, wsID, u.Email, body.InvitationID)
	if pa := str(row, "projectAccess"); pa == "selected" {
		ids := stringSlice(row, "projectIds")
		_, _ = s.Pool.Exec(ctx, `insert into workspace_member_access (id, workspace_id, user_id, project_access, created_at, updated_at)
			values($1,$2,$3,'selected',now(),now())
			on conflict (workspace_id, user_id) do update set project_access='selected', updated_at=now()`, newID(), wsID, u.ID)
		_, _ = s.Pool.Exec(ctx, `delete from workspace_member_project where workspace_id=$1 and user_id=$2`, wsID, u.ID)
		for _, pid := range ids {
			_, _ = s.Pool.Exec(ctx, `insert into workspace_member_project (id, workspace_id, user_id, project_id, created_at)
				values($1,$2,$3,$4,now()) on conflict do nothing`, newID(), wsID, u.ID, pid)
		}
	}
	if sess, _ := s.currentSession(r); sess != nil {
		_ = s.Store.SetActiveOrganization(ctx, sess.ID, wsID)
	}
	row["organizationId"] = wsID
	row["status"] = "accepted"
	httpx.WriteJSON(w, 200, map[string]any{
		"invitation": shapeInvitations([]map[string]any{row})[0],
		"member": map[string]any{
			"id":             memberID,
			"userId":         u.ID,
			"organizationId": wsID,
			"role":           role,
			"createdAt":      time.Now(),
		},
	})
}

func (s *Server) handleRejectInvitation(w http.ResponseWriter, r *http.Request) {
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
	// Only the invitee may reject an invitation.
	if !strings.EqualFold(str(row, "email"), u.Email) {
		authErr(w, 403, "This invitation is for another email address", "FORBIDDEN")
		return
	}
	if err := s.assertWorkspaceActive(ctx, str(row, "workspaceId")); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if str(row, "status") != "pending" {
		authErr(w, 400, "Invitation is no longer valid", "INVITATION_NOT_PENDING")
		return
	}
	_, _ = s.Pool.Exec(ctx, `update invitation set status='rejected' where id=$1`, body.InvitationID)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleCancelInvitation(w http.ResponseWriter, r *http.Request) {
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
	wsID := str(row, "workspaceId")
	if err := s.assertWorkspaceActive(ctx, wsID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	// The inviter can always cancel; otherwise invitation:cancel is needed.
	allowed := str(row, "inviterId") == u.ID || s.hasPermission(ctx, wsID, u.ID, "invitation", "cancel")
	if !allowed {
		authErr(w, 403, "Missing permission", "MISSING_PERMISSION")
		return
	}
	if str(row, "status") != "pending" {
		authErr(w, 400, "Invitation is no longer valid", "INVITATION_NOT_PENDING")
		return
	}
	_, _ = s.Pool.Exec(ctx, `update invitation set status='canceled' where id=$1`, body.InvitationID)
	httpx.WriteJSON(w, 200, map[string]any{"success": true})
}

// workspaceRoleNameError validates a role name like upstream's
// checkWorkspaceRoleName (trimmed, <=64 chars, no commas or control chars).
func workspaceRoleNameError(name string) string {
	if strings.TrimSpace(name) == "" {
		return "Role name is required."
	}
	if len(name) > 64 {
		return "Role name must be 64 characters or fewer."
	}
	if strings.Contains(name, ",") {
		return "Role name may not contain commas."
	}
	for _, c := range name {
		if c < 0x20 || c == 0x7f {
			return "Role name contains invalid characters."
		}
	}
	return ""
}

func normalizePermission(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return "{}", nil
	}
	var parsed map[string][]string
	if err := jsonUnmarshal(raw, &parsed); err != nil {
		return "", err
	}
	if parsed == nil {
		parsed = map[string][]string{}
	}
	b, err := json.Marshal(parsed)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func roleJSON(row map[string]any) map[string]any {
	if row == nil {
		return nil
	}
	var permission any = map[string]any{}
	if p := str(row, "permission"); p != "" {
		var parsed any
		if jsonUnmarshal([]byte(p), &parsed) == nil {
			permission = parsed
		}
	}
	return map[string]any{
		"id":             row["id"],
		"organizationId": row["organizationId"],
		"role":           row["role"],
		"permission":     permission,
		"createdAt":      row["createdAt"],
		"updatedAt":      row["updatedAt"],
	}
}

func (s *Server) handleListRoles(w http.ResponseWriter, r *http.Request) {
	orgID := r.URL.Query().Get("organizationId")
	_, u := s.currentSession(r)
	ctx := r.Context()
	if _, _, err := s.requireWorkspaceMembership(ctx, orgID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if !s.hasPermission(ctx, orgID, u.ID, "ac", "read") {
		authErr(w, 403, "Missing permission", "MISSING_PERMISSION")
		return
	}
	rows, err := s.query(ctx, `select id, workspace_id as organization_id, role, permission, created_at, updated_at from workspace_role where workspace_id=$1 order by created_at`, orgID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, roleJSON(row))
	}
	httpx.WriteJSON(w, 200, out)
}

func (s *Server) handleCreateRole(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OrganizationID string          `json:"organizationId"`
		Role           string          `json:"role"`
		Permission     json.RawMessage `json:"permission"`
	}
	_ = s.body(r, &body)
	_, u := s.currentSession(r)
	ctx := r.Context()
	if _, _, err := s.requireWorkspaceMembership(ctx, body.OrganizationID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if !s.hasPermission(ctx, body.OrganizationID, u.ID, "ac", "create") {
		authErr(w, 403, "Missing permission", "MISSING_PERMISSION")
		return
	}
	// Better Auth lowercases role names before saving them.
	name := strings.ToLower(strings.TrimSpace(body.Role))
	if msg := workspaceRoleNameError(name); msg != "" {
		authErr(w, 400, msg, "INVALID_ROLE_NAME")
		return
	}
	if name == "owner" {
		authErr(w, 400, "The owner role is reserved", "RESERVED_ROLE_NAME")
		return
	}
	var exists int
	_ = s.Pool.QueryRow(ctx, `select count(*) from workspace_role where workspace_id=$1 and lower(role)=lower($2)`, body.OrganizationID, name).Scan(&exists)
	if exists > 0 {
		authErr(w, 409, "Role already exists", "ROLE_ALREADY_EXISTS")
		return
	}
	perm, err := normalizePermission(body.Permission)
	if err != nil {
		authErr(w, 400, "Invalid permission payload", "INVALID_PERMISSION")
		return
	}
	id := newID()
	if _, err := s.Pool.Exec(ctx, `insert into workspace_role (id, workspace_id, role, permission, created_at, updated_at) values($1,$2,$3,$4,now(),now())`,
		id, body.OrganizationID, name, perm); err != nil {
		if isUniqueViolation(err) {
			authErr(w, 409, "Role already exists", "ROLE_ALREADY_EXISTS")
			return
		}
		httpx.WriteError(w, httpx.Internal("Could not create role"))
		return
	}
	row, _ := s.queryOne(ctx, `select id, workspace_id as organization_id, role, permission, created_at, updated_at from workspace_role where id=$1`, id)
	httpx.WriteJSON(w, 200, roleJSON(row))
}

func (s *Server) handleUpdateRole(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OrganizationID string          `json:"organizationId"`
		RoleID         string          `json:"roleId"`
		RoleName       string          `json:"roleName"`
		Role           string          `json:"role"`
		Permission     json.RawMessage `json:"permission"`
		Data           struct {
			RoleName   string          `json:"roleName"`
			Permission json.RawMessage `json:"permission"`
		} `json:"data"`
	}
	_ = s.body(r, &body)
	_, u := s.currentSession(r)
	ctx := r.Context()
	if _, _, err := s.requireWorkspaceMembership(ctx, body.OrganizationID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if !s.hasPermission(ctx, body.OrganizationID, u.ID, "ac", "update") {
		authErr(w, 403, "Missing permission", "MISSING_PERMISSION")
		return
	}
	roleName := body.Data.RoleName
	if roleName == "" {
		roleName = body.RoleName
	}
	if roleName == "" {
		roleName = body.Role
	}
	var target map[string]any
	var err error
	if body.RoleID != "" {
		target, err = s.queryOne(ctx, `select id, workspace_id as organization_id, role, permission, created_at, updated_at from workspace_role where id=$1 and workspace_id=$2`, body.RoleID, body.OrganizationID)
	} else {
		target, err = s.queryOne(ctx, `select id, workspace_id as organization_id, role, permission, created_at, updated_at from workspace_role where workspace_id=$1 and lower(role)=lower($2)`, body.OrganizationID, roleName)
	}
	if err != nil {
		authErr(w, 404, "Role not found", "ROLE_NOT_FOUND")
		return
	}
	targetID := str(target, "id")
	currentName := str(target, "role")
	if currentName == "owner" {
		authErr(w, 403, "The owner role cannot be modified", "RESERVED_ROLE_NAME")
		return
	}
	permRaw := body.Data.Permission
	if len(permRaw) == 0 {
		permRaw = body.Permission
	}
	if len(permRaw) > 0 {
		perm, err := normalizePermission(permRaw)
		if err != nil {
			authErr(w, 400, "Invalid permission payload", "INVALID_PERMISSION")
			return
		}
		if _, err := s.Pool.Exec(ctx, `update workspace_role set permission=$2, updated_at=now() where id=$1`, targetID, perm); err != nil {
			httpx.WriteError(w, httpx.Internal("Could not update role"))
			return
		}
	}
	if newName := strings.ToLower(strings.TrimSpace(roleName)); newName != "" && newName != currentName {
		if msg := workspaceRoleNameError(newName); msg != "" {
			authErr(w, 400, msg, "INVALID_ROLE_NAME")
			return
		}
		if newName == "owner" {
			authErr(w, 400, "The owner role is reserved", "RESERVED_ROLE_NAME")
			return
		}
		var exists int
		_ = s.Pool.QueryRow(ctx, `select count(*) from workspace_role where workspace_id=$1 and lower(role)=lower($2)`, body.OrganizationID, newName).Scan(&exists)
		if exists > 0 {
			authErr(w, 400, "Role already exists", "ROLE_ALREADY_EXISTS")
			return
		}
		if _, err := s.Pool.Exec(ctx, `update workspace_role set role=$2, updated_at=now() where id=$1`, targetID, newName); err != nil {
			httpx.WriteError(w, httpx.Internal("Could not update role"))
			return
		}
	}
	row, _ := s.queryOne(ctx, `select id, workspace_id as organization_id, role, permission, created_at, updated_at from workspace_role where id=$1`, targetID)
	httpx.WriteJSON(w, 200, roleJSON(row))
}

func (s *Server) handleDeleteRole(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OrganizationID string `json:"organizationId"`
		RoleID         string `json:"roleId"`
		RoleName       string `json:"roleName"`
		Role           string `json:"role"`
	}
	_ = s.body(r, &body)
	_, u := s.currentSession(r)
	ctx := r.Context()
	if _, _, err := s.requireWorkspaceMembership(ctx, body.OrganizationID, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if !s.hasPermission(ctx, body.OrganizationID, u.ID, "ac", "delete") {
		authErr(w, 403, "Missing permission", "MISSING_PERMISSION")
		return
	}
	roleName := body.RoleName
	if roleName == "" {
		roleName = body.Role
	}
	var target map[string]any
	var err error
	if body.RoleID != "" {
		target, err = s.queryOne(ctx, `select id, role from workspace_role where id=$1 and workspace_id=$2`, body.RoleID, body.OrganizationID)
	} else {
		target, err = s.queryOne(ctx, `select id, role from workspace_role where workspace_id=$1 and lower(role)=lower($2)`, body.OrganizationID, roleName)
	}
	if err != nil {
		authErr(w, 404, "Role not found", "ROLE_NOT_FOUND")
		return
	}
	if str(target, "role") == "owner" {
		authErr(w, 403, "The owner role cannot be deleted", "RESERVED_ROLE_NAME")
		return
	}
	if _, err := s.Pool.Exec(ctx, `delete from workspace_role where id=$1 and workspace_id=$2`, str(target, "id"), body.OrganizationID); err != nil {
		httpx.WriteError(w, httpx.Internal("Could not delete role"))
		return
	}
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
