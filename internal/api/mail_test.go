package api

import (
	"context"
	"encoding/json"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestParseMailSender(t *testing.T) {
	tests := []struct {
		name       string
		raw        string
		fallback   string
		wantName   string
		wantAddr   string
		wantHeader string
		wantErr    string
	}{
		{
			name:       "bare address uses default display name",
			raw:        "hello@mirainikki.xyz",
			wantName:   "Kaneo",
			wantAddr:   "hello@mirainikki.xyz",
			wantHeader: "Kaneo <hello@mirainikki.xyz>",
		},
		{
			name:       "empty falls back to smtp user",
			raw:        "",
			fallback:   "hello@mirainikki.xyz",
			wantName:   "Kaneo",
			wantAddr:   "hello@mirainikki.xyz",
			wantHeader: "Kaneo <hello@mirainikki.xyz>",
		},
		{
			name:       "bare address in quotes",
			raw:        `"hello@mirainikki.xyz"`,
			wantName:   "Kaneo",
			wantAddr:   "hello@mirainikki.xyz",
			wantHeader: "Kaneo <hello@mirainikki.xyz>",
		},
		{
			name:       "display name",
			raw:        "itsplan <hello@mirainikki.xyz>",
			wantName:   "itsplan",
			wantAddr:   "hello@mirainikki.xyz",
			wantHeader: "itsplan <hello@mirainikki.xyz>",
		},
		{
			name:       "quoted display name",
			raw:        `"itsplan" <hello@mirainikki.xyz>`,
			wantName:   "itsplan",
			wantAddr:   "hello@mirainikki.xyz",
			wantHeader: "itsplan <hello@mirainikki.xyz>",
		},
		{
			name:       "quotes around whole value",
			raw:        `"itsplan <hello@mirainikki.xyz>"`,
			wantName:   "itsplan",
			wantAddr:   "hello@mirainikki.xyz",
			wantHeader: "itsplan <hello@mirainikki.xyz>",
		},
		{
			name:       "display name with comma is quoted",
			raw:        "Doe, Jane <jane@example.com>",
			wantName:   "Doe, Jane",
			wantAddr:   "jane@example.com",
			wantHeader: `"Doe, Jane" <jane@example.com>`,
		},
		{
			name:       "quoted display name with comma",
			raw:        `"Doe, Jane" <jane@example.com>`,
			wantName:   "Doe, Jane",
			wantAddr:   "jane@example.com",
			wantHeader: `"Doe, Jane" <jane@example.com>`,
		},
		{
			name:       "escaped quotes in display name",
			raw:        `"Doe \"JD\" Smith" <jane@example.com>`,
			wantName:   `Doe "JD" Smith`,
			wantAddr:   "jane@example.com",
			wantHeader: `"Doe \"JD\" Smith" <jane@example.com>`,
		},
		{
			name:       "non-ascii display name is encoded",
			raw:        "Mira みら <mira@example.com>",
			wantName:   "Mira みら",
			wantAddr:   "mira@example.com",
			wantHeader: mime.QEncoding.Encode("utf-8", "Mira みら") + " <mira@example.com>",
		},
		{
			name:       "crlf is sanitized",
			raw:        "Kaneo\r\nBcc: evil@example.com <hello@mirainikki.xyz>",
			wantName:   "Kaneo Bcc: evil@example.com",
			wantAddr:   "hello@mirainikki.xyz",
			wantHeader: `"Kaneo Bcc: evil@example.com" <hello@mirainikki.xyz>`,
		},
		{
			name:       "whitespace inside address is removed",
			raw:        "Name < hello@mirainikki.xyz >",
			wantName:   "Name",
			wantAddr:   "hello@mirainikki.xyz",
			wantHeader: "Name <hello@mirainikki.xyz>",
		},
		{
			name:    "missing at sign",
			raw:     "not-an-address",
			wantErr: "not a valid email address",
		},
		{
			name:    "empty domain",
			raw:     "user@",
			wantErr: "not a valid email address",
		},
		{
			name:    "empty sender",
			wantErr: "smtp sender is not configured",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sender, err := parseMailSender(tt.raw, tt.fallback)
			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("parseMailSender(%q, %q) = %+v, want error containing %q", tt.raw, tt.fallback, sender, tt.wantErr)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %q, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseMailSender(%q, %q) returned unexpected error: %v", tt.raw, tt.fallback, err)
			}
			if sender.Name != tt.wantName {
				t.Errorf("Name = %q, want %q", sender.Name, tt.wantName)
			}
			if sender.Address != tt.wantAddr {
				t.Errorf("Address = %q, want %q", sender.Address, tt.wantAddr)
			}
			if header := sender.Header(); header != tt.wantHeader {
				t.Errorf("Header() = %q, want %q", header, tt.wantHeader)
			}
			if header := sender.Header(); strings.ContainsAny(header, "\r\n") {
				t.Errorf("Header() = %q contains CR/LF", header)
			}
			if strings.ContainsAny(sender.Address, "\r\n <>") {
				t.Errorf("Address = %q contains unsafe characters", sender.Address)
			}
		})
	}
}

func TestAuthEmailBodiesCarryUsableLinks(t *testing.T) {
	link := "https://app.example.com/auth/reset-password?token=abc123"
	subject, body := passwordResetEmail("Kaneo", link, time.Hour)
	if !strings.Contains(subject, "Kaneo") {
		t.Errorf("reset subject = %q, want instance name", subject)
	}
	if !strings.Contains(body, link) {
		t.Errorf("reset body does not contain the link:\n%s", body)
	}
	if !strings.Contains(body, "1 hour") {
		t.Errorf("reset body does not mention the lifetime:\n%s", body)
	}

	verify := "https://api.example.com/api/auth/verify-email?token=xyz&callbackURL=%2Fauth%2Fsign-in"
	_, body = verificationEmail("Kaneo", verify, 24*time.Hour)
	if !strings.Contains(body, verify) {
		t.Errorf("verification body does not contain the link:\n%s", body)
	}
	if !strings.Contains(body, "24 hours") && !strings.Contains(body, "1 day") {
		t.Errorf("verification body does not mention the lifetime:\n%s", body)
	}

	_, body = otpEmail("Kaneo", "123456", 5*time.Minute)
	if !strings.Contains(body, "123456") || !strings.Contains(body, "5 minutes") {
		t.Errorf("otp body missing code or lifetime:\n%s", body)
	}

	subject, body = invitationEmailContent(invitationEmail{
		InvitationID:  "inv1",
		WorkspaceName: "Team",
		InviterName:   "Ada",
		InviterEmail:  "ada@example.com",
		Role:          "admin,member",
		ExpiresAt:     time.Date(2026, 2, 3, 4, 5, 0, 0, time.UTC),
		InstanceName:  "Kaneo",
	}, "https://app.example.com")
	if !strings.Contains(subject, "Ada") || !strings.Contains(subject, "Team") {
		t.Errorf("invitation subject = %q", subject)
	}
	for _, want := range []string{"https://app.example.com/invitation/accept/inv1", "Ada (ada@example.com)", "admin, member", "February 3, 2026"} {
		if !strings.Contains(body, want) {
			t.Errorf("invitation body missing %q:\n%s", want, body)
		}
	}
}

func TestRandomOTPIsSixDigitsAndVaries(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 40; i++ {
		code, err := randomOTP()
		if err != nil {
			t.Fatalf("randomOTP: %v", err)
		}
		if len(code) != 6 {
			t.Fatalf("randomOTP = %q, want 6 digits", code)
		}
		for _, c := range code {
			if c < '0' || c > '9' {
				t.Fatalf("randomOTP = %q, want digits only", code)
			}
		}
		seen[code] = true
	}
	if len(seen) < 2 {
		t.Fatal("randomOTP produced the same code 40 times")
	}
}

func storeOTP(t *testing.T, s *Server, email, code string, expires time.Time) {
	t.Helper()
	if _, err := s.Pool.Exec(context.Background(), `insert into verification (id, identifier, value, expires_at, created_at, updated_at) values($1,$2,$3,$4,now(),now())`,
		newID(), "otp:"+email, s.hashOTP(code), expires); err != nil {
		t.Fatalf("store otp: %v", err)
	}
}

func setInstanceSetting(t *testing.T, s *Server, column string, value any) {
	t.Helper()
	if _, err := s.Pool.Exec(context.Background(), `insert into instance_settings (id, `+column+`) values('instance',$1)
		on conflict (id) do update set `+column+`=$1`, value); err != nil {
		t.Fatalf("set instance setting %s: %v", column, err)
	}
}

func TestEmailOTPSignInCreatesFirstUser(t *testing.T) {
	s := newSignupTestServer(t)
	client, base := newSignupTestClient(t, s.Router())
	storeOTP(t, s, "first@example.com", "123456", time.Now().Add(time.Minute))

	resp, body := postJSONBody(t, client, base+"/api/auth/sign-in/email-otp", map[string]any{
		"email": "first@example.com", "otp": "123456", "name": "First",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("otp sign-in: status %d body %s", resp.StatusCode, body)
	}
	var out struct {
		Token string `json:"token"`
		User  struct {
			ID            string  `json:"id"`
			EmailVerified bool    `json:"emailVerified"`
			Role          *string `json:"role"`
		} `json:"user"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode otp response: %v", err)
	}
	if out.Token == "" {
		t.Fatal("otp sign-in returned an empty token")
	}
	if out.User.Role == nil || *out.User.Role != "admin" {
		t.Fatalf("first otp user role = %v, want admin", out.User.Role)
	}
	if !out.User.EmailVerified {
		t.Fatal("otp sign-in did not mark the email verified")
	}
	// The code is single use.
	resp, _ = postJSONBody(t, client, base+"/api/auth/sign-in/email-otp", map[string]any{
		"email": "first@example.com", "otp": "123456",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("reused otp status = %d, want 401", resp.StatusCode)
	}
	var users int
	if err := s.Pool.QueryRow(context.Background(), `select count(*) from "user"`).Scan(&users); err != nil {
		t.Fatalf("count users: %v", err)
	}
	if users != 1 {
		t.Fatalf("users = %d, want 1", users)
	}
}

func TestEmailOTPLocksAfterTooManyAttempts(t *testing.T) {
	s := newSignupTestServer(t)
	client, base := newSignupTestClient(t, s.Router())
	storeOTP(t, s, "lock@example.com", "654321", time.Now().Add(time.Minute))
	for i := 1; i <= otpMaxAttempts; i++ {
		resp, _ := postJSONBody(t, client, base+"/api/auth/sign-in/email-otp", map[string]any{
			"email": "lock@example.com", "otp": "000000",
		})
		want := http.StatusUnauthorized
		if i == otpMaxAttempts {
			want = http.StatusTooManyRequests
		}
		if resp.StatusCode != want {
			t.Fatalf("attempt %d status = %d, want %d", i, resp.StatusCode, want)
		}
	}
}

func TestEmailOTPRespectsRegistrationPolicyAndInvitations(t *testing.T) {
	s := newSignupTestServer(t)
	adminClient, base := newSignupTestClient(t, s.Router())
	signUp(t, adminClient, base, "admin@example.com")
	setInstanceSetting(t, s, "registration_enabled", false)

	storeOTP(t, s, "stranger@example.com", "111111", time.Now().Add(time.Minute))
	resp, body := postJSONBody(t, adminClient, base+"/api/auth/sign-in/email-otp", map[string]any{
		"email": "stranger@example.com", "otp": "111111",
	})
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "REGISTRATION_NOT_ALLOWED") {
		t.Fatalf("uninvited otp sign-in: status %d body %s", resp.StatusCode, body)
	}

	ctx := context.Background()
	var adminID string
	if err := s.Pool.QueryRow(ctx, `select id from "user" where email='admin@example.com'`).Scan(&adminID); err != nil {
		t.Fatalf("find admin: %v", err)
	}
	wsID, invID := newID(), newID()
	if _, err := s.Pool.Exec(ctx, `insert into workspace (id, name, slug, created_at) values($1,'Invite','invite',now())`, wsID); err != nil {
		t.Fatalf("insert workspace: %v", err)
	}
	if _, err := s.Pool.Exec(ctx, `insert into invitation (id, workspace_id, email, role, status, expires_at, inviter_id, created_at)
		values($1,$2,'stranger@example.com','member','pending',$3,$4,now())`, invID, wsID, time.Now().Add(time.Hour), adminID); err != nil {
		t.Fatalf("insert invitation: %v", err)
	}
	storeOTP(t, s, "stranger@example.com", "222222", time.Now().Add(time.Minute))
	resp, body = postJSONBody(t, adminClient, base+"/api/auth/sign-in/email-otp", map[string]any{
		"email": "stranger@example.com", "otp": "222222", "name": "Stranger",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("invited otp sign-in: status %d body %s", resp.StatusCode, body)
	}
}

func TestEmailVerificationRequiredFlow(t *testing.T) {
	s := newSignupTestServer(t)
	adminClient, base := newSignupTestClient(t, s.Router())
	signUp(t, adminClient, base, "admin@example.com")
	setInstanceSetting(t, s, "require_email_verification", true)

	client, _ := newSignupTestClient(t, s.Router())
	resp, body := postJSONBody(t, client, base+"/api/auth/sign-up/email", map[string]any{
		"email": "second@example.com", "password": "password123", "name": "Second",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sign-up: status %d body %s", resp.StatusCode, body)
	}
	var signup struct {
		Token string `json:"token"`
		User  struct {
			EmailVerified bool `json:"emailVerified"`
		} `json:"user"`
	}
	if err := json.Unmarshal(body, &signup); err != nil {
		t.Fatalf("decode sign-up: %v", err)
	}
	if signup.Token != "" || signup.User.EmailVerified {
		t.Fatalf("verification sign-up = token %q verified %v, want no session and unverified", signup.Token, signup.User.EmailVerified)
	}
	ctx := context.Background()
	var required bool
	if err := s.Pool.QueryRow(ctx, `select email_verification_required from "user" where email='second@example.com'`).Scan(&required); err != nil || !required {
		t.Fatalf("email_verification_required = %v (err %v), want true", required, err)
	}

	resp, body = postJSONBody(t, client, base+"/api/auth/sign-in/email", map[string]any{
		"email": "second@example.com", "password": "password123",
	})
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "EMAIL_NOT_VERIFIED") {
		t.Fatalf("unverified sign-in: status %d body %s", resp.StatusCode, body)
	}

	var identifier string
	if err := s.Pool.QueryRow(ctx, `select identifier from verification where identifier like 'email-verification:%' order by created_at desc limit 1`).Scan(&identifier); err != nil {
		t.Fatalf("find verification token: %v", err)
	}
	token := strings.TrimPrefix(identifier, "email-verification:")
	noRedirect := &http.Client{
		Jar: client.Jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := noRedirect.Get(base + "/api/auth/verify-email?token=" + url.QueryEscape(token))
	if err != nil {
		t.Fatalf("verify email: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("verify email status = %d, want 302", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); !strings.HasSuffix(loc, "/auth/sign-in") {
		t.Fatalf("verify redirect = %q, want the web sign-in page", loc)
	}
	var verified bool
	if err := s.Pool.QueryRow(ctx, `select email_verified from "user" where email='second@example.com'`).Scan(&verified); err != nil || !verified {
		t.Fatalf("email_verified = %v (err %v), want true", verified, err)
	}
	resp, body = postJSONBody(t, client, base+"/api/auth/sign-in/email", map[string]any{
		"email": "second@example.com", "password": "password123",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verified sign-in: status %d body %s", resp.StatusCode, body)
	}
}

func TestResetPasswordTokenIsSingleUseInBothFormats(t *testing.T) {
	s := newSignupTestServer(t)
	client, base := newSignupTestClient(t, s.Router())
	signUp(t, client, base, "reset@example.com")
	ctx := context.Background()

	if _, err := s.Pool.Exec(ctx, `insert into verification (id, identifier, value, expires_at, created_at, updated_at) values($1,$2,$3,$4,now(),now())`,
		newID(), "reset-password:reset@example.com", "tok-local", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("insert local token: %v", err)
	}
	resp, body := postJSONBody(t, client, base+"/api/auth/reset-password", map[string]any{"token": "tok-local", "newPassword": "newpassword123"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reset with local token: status %d body %s", resp.StatusCode, body)
	}
	resp, body = postJSONBody(t, client, base+"/api/auth/reset-password", map[string]any{"token": "tok-local", "newPassword": "anotherpass123"})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "INVALID_TOKEN") {
		t.Fatalf("reused token: status %d body %s", resp.StatusCode, body)
	}

	var userID string
	if err := s.Pool.QueryRow(ctx, `select id from "user" where email='reset@example.com'`).Scan(&userID); err != nil {
		t.Fatalf("find user: %v", err)
	}
	if _, err := s.Pool.Exec(ctx, `insert into verification (id, identifier, value, expires_at, created_at, updated_at) values($1,$2,$3,$4,now(),now())`,
		newID(), "reset-password:tok-upstream", userID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("insert upstream token: %v", err)
	}
	resp, body = postJSONBody(t, client, base+"/api/auth/reset-password", map[string]any{"token": "tok-upstream", "newPassword": "thirdpassword123"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reset with upstream token: status %d body %s", resp.StatusCode, body)
	}
}

func TestUpdateUserClearsImageWithNull(t *testing.T) {
	s := newSignupTestServer(t)
	client, base := newSignupTestClient(t, s.Router())
	signUp(t, client, base, "avatar@example.com")
	ctx := context.Background()

	if resp, body := postJSONBody(t, client, base+"/api/auth/update-user", map[string]any{"image": "https://example.com/a.png"}); resp.StatusCode != http.StatusOK {
		t.Fatalf("set image: status %d body %s", resp.StatusCode, body)
	}
	var image any
	if err := s.Pool.QueryRow(ctx, `select image from "user" where email='avatar@example.com'`).Scan(&image); err != nil || image != "https://example.com/a.png" {
		t.Fatalf("image = %v (err %v), want the URL", image, err)
	}
	if resp, body := postJSONBody(t, client, base+"/api/auth/update-user", map[string]any{"image": nil}); resp.StatusCode != http.StatusOK {
		t.Fatalf("clear image: status %d body %s", resp.StatusCode, body)
	}
	image = "sentinel"
	if err := s.Pool.QueryRow(ctx, `select image from "user" where email='avatar@example.com'`).Scan(&image); err != nil || image != nil {
		t.Fatalf("image after null = %v (err %v), want nil", image, err)
	}
}

func TestChangePasswordRevokesOtherSessions(t *testing.T) {
	s := newSignupTestServer(t)
	first, base := newSignupTestClient(t, s.Router())
	signUp(t, first, base, "sessions@example.com")
	second, _ := newSignupTestClient(t, s.Router())
	if resp, body := postJSONBody(t, second, base+"/api/auth/sign-in/email", map[string]any{
		"email": "sessions@example.com", "password": "password123",
	}); resp.StatusCode != http.StatusOK {
		t.Fatalf("second sign-in: status %d body %s", resp.StatusCode, body)
	}
	ctx := context.Background()
	var userID string
	if err := s.Pool.QueryRow(ctx, `select id from "user" where email='sessions@example.com'`).Scan(&userID); err != nil {
		t.Fatalf("find user: %v", err)
	}
	var before int
	if err := s.Pool.QueryRow(ctx, `select count(*) from session where user_id=$1`, userID).Scan(&before); err != nil || before != 2 {
		t.Fatalf("sessions before = %d (err %v), want 2", before, err)
	}
	if resp, body := postJSONBody(t, first, base+"/api/auth/change-password", map[string]any{
		"currentPassword": "password123", "newPassword": "newpassword123", "revokeOtherSessions": true,
	}); resp.StatusCode != http.StatusOK {
		t.Fatalf("change password: status %d body %s", resp.StatusCode, body)
	}
	var after int
	if err := s.Pool.QueryRow(ctx, `select count(*) from session where user_id=$1`, userID).Scan(&after); err != nil || after != 1 {
		t.Fatalf("sessions after = %d (err %v), want 1", after, err)
	}
	_, body := getJSON(t, second, base+"/api/auth/get-session")
	if strings.TrimSpace(string(body)) != "null" {
		t.Fatalf("revoked session still resolves: %s", body)
	}
}

func TestInviteMemberAuthorization(t *testing.T) {
	s := newSignupTestServer(t)
	ownerClient, base := newSignupTestClient(t, s.Router())
	signUp(t, ownerClient, base, "owner@example.com")

	resp, body := postJSONBody(t, ownerClient, base+"/api/auth/organization/create", map[string]any{"name": "Team"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create workspace: status %d body %s", resp.StatusCode, body)
	}
	var ws struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &ws); err != nil {
		t.Fatalf("decode workspace: %v", err)
	}

	resp, body = postJSONBody(t, ownerClient, base+"/api/auth/organization/invite-member", map[string]any{
		"organizationId": ws.ID, "email": "friend@example.com", "role": "member",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("owner invite: status %d body %s", resp.StatusCode, body)
	}
	resp, body = postJSONBody(t, ownerClient, base+"/api/auth/organization/invite-member", map[string]any{
		"organizationId": ws.ID, "email": "second-owner@example.com", "role": "owner",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("owner invite owner: status %d body %s", resp.StatusCode, body)
	}

	memberClient, _ := newSignupTestClient(t, s.Router())
	signUp(t, memberClient, base, "member@example.com")
	ctx := context.Background()
	var memberID string
	if err := s.Pool.QueryRow(ctx, `select id from "user" where email='member@example.com'`).Scan(&memberID); err != nil {
		t.Fatalf("find member: %v", err)
	}
	if _, err := s.Pool.Exec(ctx, `insert into workspace_member (id, workspace_id, role, joined_at, user_id) values($1,$2,'member',now(),$3)`,
		newID(), ws.ID, memberID); err != nil {
		t.Fatalf("add member: %v", err)
	}

	resp, body = postJSONBody(t, memberClient, base+"/api/auth/organization/invite-member", map[string]any{
		"organizationId": ws.ID, "email": "other@example.com", "role": "member",
	})
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "MISSING_PERMISSION") {
		t.Fatalf("member invite: status %d body %s", resp.StatusCode, body)
	}

	if _, err := s.Pool.Exec(ctx, `update workspace_member set role='admin' where workspace_id=$1 and user_id=$2`, ws.ID, memberID); err != nil {
		t.Fatalf("promote member: %v", err)
	}
	resp, body = postJSONBody(t, memberClient, base+"/api/auth/organization/invite-member", map[string]any{
		"organizationId": ws.ID, "email": "third-owner@example.com", "role": "owner",
	})
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "YOU_ARE_NOT_ALLOWED_TO_INVITE_USER_WITH_THIS_ROLE") {
		t.Fatalf("admin invite owner: status %d body %s", resp.StatusCode, body)
	}
	resp, body = postJSONBody(t, memberClient, base+"/api/auth/organization/invite-member", map[string]any{
		"organizationId": ws.ID, "email": "another@example.com", "role": "member",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin invite member: status %d body %s", resp.StatusCode, body)
	}
	resp, body = postJSONBody(t, memberClient, base+"/api/auth/organization/invite-member", map[string]any{
		"organizationId": ws.ID, "email": "member@example.com", "role": "member",
	})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "USER_IS_ALREADY_A_MEMBER_OF_THIS_ORGANIZATION") {
		t.Fatalf("invite existing member: status %d body %s", resp.StatusCode, body)
	}
}

func TestDeleteAccountWorkspacePlan(t *testing.T) {
	s := newSignupTestServer(t)
	ownerClient, base := newSignupTestClient(t, s.Router())
	signUp(t, ownerClient, base, "leaver@example.com")
	createWorkspace := func(name string) string {
		t.Helper()
		resp, body := postJSONBody(t, ownerClient, base+"/api/auth/organization/create", map[string]any{"name": name})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("create workspace %s: status %d body %s", name, resp.StatusCode, body)
		}
		var ws struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(body, &ws); err != nil {
			t.Fatalf("decode workspace: %v", err)
		}
		return ws.ID
	}
	soloID := createWorkspace("Solo")
	sharedID := createWorkspace("Shared")

	otherClient, _ := newSignupTestClient(t, s.Router())
	signUp(t, otherClient, base, "stayer@example.com")
	ctx := context.Background()
	var otherID string
	if err := s.Pool.QueryRow(ctx, `select id from "user" where email='stayer@example.com'`).Scan(&otherID); err != nil {
		t.Fatalf("find other user: %v", err)
	}
	if _, err := s.Pool.Exec(ctx, `insert into workspace_member (id, workspace_id, role, joined_at, user_id) values($1,$2,'member',now(),$3)`,
		newID(), sharedID, otherID); err != nil {
		t.Fatalf("add other member: %v", err)
	}

	resp, body := postJSONBody(t, ownerClient, base+"/api/auth/delete-user", map[string]any{})
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(body), "SOLE_WORKSPACE_OWNER") {
		t.Fatalf("delete with sole ownership: status %d body %s", resp.StatusCode, body)
	}

	if _, err := s.Pool.Exec(ctx, `update workspace_member set role='owner' where workspace_id=$1 and user_id=$2`, sharedID, otherID); err != nil {
		t.Fatalf("promote other owner: %v", err)
	}
	resp, body = postJSONBody(t, ownerClient, base+"/api/auth/delete-user", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete account: status %d body %s", resp.StatusCode, body)
	}
	var n int
	if err := s.Pool.QueryRow(ctx, `select count(*) from workspace where id=$1`, soloID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("solo workspace rows = %d (err %v), want it deleted", n, err)
	}
	if err := s.Pool.QueryRow(ctx, `select count(*) from workspace where id=$1`, sharedID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("shared workspace rows = %d (err %v), want it kept", n, err)
	}
	if err := s.Pool.QueryRow(ctx, `select count(*) from "user" where email='leaver@example.com'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("deleted user rows = %d (err %v), want 0", n, err)
	}
	_, body = getJSON(t, ownerClient, base+"/api/auth/get-session")
	if strings.TrimSpace(string(body)) != "null" {
		t.Fatalf("deleted account session still resolves: %s", body)
	}
}

func TestUpdateOrganizationKeepsOmittedFields(t *testing.T) {
	s := newSignupTestServer(t)
	client, base := newSignupTestClient(t, s.Router())
	signUp(t, client, base, "workspace@example.com")
	resp, body := postJSONBody(t, client, base+"/api/auth/organization/create", map[string]any{
		"name": "Original", "metadata": map[string]any{"description": "desc1", "keep": "yes"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create workspace: status %d body %s", resp.StatusCode, body)
	}
	var ws struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &ws); err != nil {
		t.Fatalf("decode workspace: %v", err)
	}
	ctx := context.Background()
	read := func() (name, desc, meta string) {
		t.Helper()
		if err := s.Pool.QueryRow(ctx, `select name, coalesce(description,''), coalesce(metadata,'') from workspace where id=$1`, ws.ID).
			Scan(&name, &desc, &meta); err != nil {
			t.Fatalf("read workspace: %v", err)
		}
		return name, desc, meta
	}
	resp, body = postJSONBody(t, client, base+"/api/auth/organization/update", map[string]any{
		"organizationId": ws.ID, "data": map[string]any{"name": "Renamed"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rename: status %d body %s", resp.StatusCode, body)
	}
	if name, desc, meta := read(); name != "Renamed" || desc != "desc1" || !strings.Contains(meta, `"keep":"yes"`) {
		t.Fatalf("after rename name=%q desc=%q meta=%q", name, desc, meta)
	}
	resp, body = postJSONBody(t, client, base+"/api/auth/organization/update", map[string]any{
		"organizationId": ws.ID, "data": map[string]any{"description": ""},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("clear description: status %d body %s", resp.StatusCode, body)
	}
	if name, desc, _ := read(); name != "Renamed" || desc != "" {
		t.Fatalf("after clear name=%q desc=%q", name, desc)
	}
	resp, body = postJSONBody(t, client, base+"/api/auth/organization/update", map[string]any{
		"organizationId": ws.ID, "data": map[string]any{"metadata": map[string]any{"description": "desc2"}},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update metadata: status %d body %s", resp.StatusCode, body)
	}
	if _, desc, meta := read(); desc != "desc2" || !strings.Contains(meta, `"keep":"yes"`) {
		t.Fatalf("after metadata desc=%q meta=%q", desc, meta)
	}
}
