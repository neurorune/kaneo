// Package auth implements the Better Auth compatible session, credential and
// API-key primitives the web client relies on.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/text/unicode/norm"

	"github.com/neurorune/kaneo/internal/httpx"
)

const (
	CookieName      = "better-auth.session_token"
	SessionLifetime = 7 * 24 * time.Hour
	// SessionRefreshAge mirrors better-auth's default session updateAge: a
	// session in use is refreshed (and its expiry extended) about once a day.
	SessionRefreshAge = 24 * time.Hour
)

// Service provides the cookie signing primitives. Database access lives in
// Store (see db.go) so handlers can share one pool.
type Service struct {
	Secret string
	Secure bool
}

type User struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Email         string     `json:"email"`
	EmailVerified bool       `json:"emailVerified"`
	Image         *string    `json:"image"`
	CreatedAt     time.Time  `json:"createdAt"`
	UpdatedAt     time.Time  `json:"updatedAt"`
	IsAnonymous   *bool      `json:"isAnonymous"`
	Locale        *string    `json:"locale"`
	Role          *string    `json:"role"`
	Banned        *bool      `json:"banned"`
	BanReason     *string    `json:"banReason"`
	BanExpires    *time.Time `json:"banExpires"`
}

type Session struct {
	ID                   string    `json:"id"`
	Token                string    `json:"token"`
	UserID               string    `json:"userId"`
	ExpiresAt            time.Time `json:"expiresAt"`
	CreatedAt            time.Time `json:"createdAt"`
	UpdatedAt            time.Time `json:"updatedAt"`
	IPAddress            *string   `json:"ipAddress"`
	UserAgent            *string   `json:"userAgent"`
	ActiveOrganizationID *string   `json:"activeOrganizationId"`
	ActiveTeamID         *string   `json:"activeTeamId"`
	ImpersonatedBy       *string   `json:"impersonatedBy"`
}

type SessionView struct {
	Session Session `json:"session"`
	User    User    `json:"user"`
}

// HashPassword mirrors the bcrypt cost used by the upstream API.
func HashPassword(password string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(password), 10)
	return string(b), err
}

// VerifyPassword accepts both bcrypt (Kaneo's configured hash) and the
// better-auth default scrypt format (salt:hex) so imported databases keep
// working.
func VerifyPassword(hash, password string) bool {
	if strings.HasPrefix(hash, "$2a$") || strings.HasPrefix(hash, "$2b$") || strings.HasPrefix(hash, "$2y$") {
		return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
	}
	parts := strings.SplitN(hash, ":", 2)
	if len(parts) != 2 {
		return false
	}
	salt, want := parts[0], parts[1]
	key, err := scrypt.Key([]byte(norm.NFKC.String(password)), []byte(salt), 16384, 16, 1, 64)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(key)), []byte(want)) == 1
}

func Sign(token, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(token))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func signedValue(token, secret string) string {
	return token + "." + Sign(token, secret)
}

func (s *Service) VerifyCookie(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	idx := strings.LastIndex(raw, ".")
	if idx <= 0 {
		return "", false
	}
	token, sig := raw[:idx], raw[idx+1:]
	if subtle.ConstantTimeCompare([]byte(sig), []byte(Sign(token, s.Secret))) != 1 {
		return "", false
	}
	return token, true
}

func (s *Service) SetCookie(w http.ResponseWriter, token string, expires time.Time) {
	c := &http.Cookie{
		Name:     CookieName,
		Value:    signedValue(token, s.Secret),
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.Secure,
		Expires:  expires.UTC(),
	}
	http.SetCookie(w, c)
	// Cookie cache is disabled upstream; clear any stale copy.
	http.SetCookie(w, &http.Cookie{Name: "better-auth.session_data", Value: "", Path: "/", MaxAge: -1})
}

func (s *Service) ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: s.Secure})
	http.SetCookie(w, &http.Cookie{Name: "better-auth.session_data", Value: "", Path: "/", MaxAge: -1})
}

// ---- persistence (implemented against *dbx.Pool in db.go) ----

type UserRepo interface {
	FindUserByEmail(ctx context.Context, email string) (*User, error)
	FindUserByID(ctx context.Context, id string) (*User, error)
	CreateUser(ctx context.Context, u *User, password string) error
	UpdateUserNameEmail(ctx context.Context, id, name, email string) error
	UpdateUserLocale(ctx context.Context, id, locale string) error
	CreateSession(ctx context.Context, s *Session, ip, ua string) error
	GetSession(ctx context.Context, token string) (*Session, *User, error)
	TouchSession(ctx context.Context, id string) error
	RefreshSession(ctx context.Context, id string, expiresAt time.Time) error
	DeleteSession(ctx context.Context, id string) error
	DeleteUserSessions(ctx context.Context, userID string) error
	ListUserSessions(ctx context.Context, userID string) ([]Session, error)
	SetActiveOrganization(ctx context.Context, sessionID, orgID string) error
	UpdatePassword(ctx context.Context, userID, hash string) error
	SetEmailVerified(ctx context.Context, userID string, v bool) error
}

func RandomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// HashAPIKey matches @better-auth/api-key's default key hasher: SHA-256 then
// base64url without padding.
func HashAPIKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func NewAPIKey() string {
	return "kaneo_" + strings.ToLower(RandomToken(32))
}

var ErrNotFound = errors.New("not found")
var ErrInvalidCredentials = httpx.Unauthorized("Invalid email or password")
