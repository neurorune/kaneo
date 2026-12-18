// Package config loads runtime configuration from the environment.
//
// The variable names mirror the upstream Kaneo deployment so an existing
// docker-compose.yaml / .env keeps working with the Go binary.
package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Port int

	// DatabasePath is the SQLite database file (or DSN).
	DatabasePath string

	// AuthSecret protects session cookies (>= 32 chars upstream).
	AuthSecret string

	// APIURL is the public base URL of the API (no /api suffix).
	APIURL    string
	ClientURL string

	CORSOrigins []string

	UploadDir string
	WebDir    string

	IsCloud bool

	// SMTP is optional; without it email delivery is disabled.
	SMTPHost     string
	SMTPPort     int
	SMTPUser     string
	SMTPPassword string
	SMTPFrom     string
	SMTPTLS      bool
	SMTPStartTLS bool

	DisableGuestAccess          bool
	DisableEmailOTPSignIn       bool
	DisableRegistration         bool
	DisablePasswordRegistration bool
	DisableWorkspaceCreation    bool
	DisableLoginForm            bool
	DemoMode                    bool
	GithubOAuthClientID         string
	GithubOAuthClientSecret     string
	GoogleClientID              string
	GoogleClientSecret          string
	DiscordClientID             string
	DiscordClientSecret         string

	RepoRevision string
	Version      string
	StartedAt    time.Time
}

func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}

func envBool(key string, def bool) bool {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return def
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return def
	}
}

func envInt(key string, def int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func fileOrEnv(key string) string {
	if path := os.Getenv(key + "_FILE"); path != "" {
		if b, err := os.ReadFile(path); err == nil {
			return strings.TrimSpace(string(b))
		}
	}
	return os.Getenv(key)
}

// sqlitePath normalizes a SQLite DSN to something the driver accepts. Plain
// paths and file: DSNs pass through; sqlite:// and sqlite: prefixes are
// stripped.
func sqlitePath(dsn string) string {
	switch {
	case strings.HasPrefix(dsn, "file:"):
		return dsn
	case strings.HasPrefix(dsn, "sqlite://"):
		return strings.TrimPrefix(dsn, "sqlite://")
	case strings.HasPrefix(dsn, "sqlite:"):
		return strings.TrimPrefix(dsn, "sqlite:")
	default:
		return dsn
	}
}

// databasePath resolves the SQLite database location. DATABASE_PATH wins,
// then SQLITE_PATH, then KANEO_DB_PATH. A DATABASE_URL is honored only when it
// is not a PostgreSQL URL, so old Postgres settings fall back to the default
// file instead of being mistaken for a SQLite path.
func databasePath() string {
	for _, key := range []string{"DATABASE_PATH", "SQLITE_PATH", "KANEO_DB_PATH"} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return sqlitePath(v)
		}
	}
	if v := strings.TrimSpace(os.Getenv("DATABASE_URL")); v != "" {
		lower := strings.ToLower(v)
		if !strings.HasPrefix(lower, "postgres://") && !strings.HasPrefix(lower, "postgresql://") {
			return sqlitePath(v)
		}
	}
	return "./data/kaneo.db"
}

func Load() (*Config, error) {
	cfg := &Config{
		Port:         envInt("PORT", envInt("API_PORT", 1337)),
		DatabasePath: databasePath(),
		AuthSecret:   fileOrEnv("AUTH_SECRET"),
		APIURL:       strings.TrimRight(env("KANEO_API_URL", "http://localhost:1337"), "/"),
		ClientURL:    strings.TrimRight(env("KANEO_CLIENT_URL", "http://localhost:5173"), "/"),
		UploadDir:    env("UPLOAD_DIR", "./data/uploads"),
		WebDir:       os.Getenv("WEB_DIR"),
		IsCloud:      envBool("KANEO_CLOUD", false),

		SMTPHost:     os.Getenv("SMTP_HOST"),
		SMTPPort:     envInt("SMTP_PORT", 587),
		SMTPUser:     os.Getenv("SMTP_USER"),
		SMTPPassword: os.Getenv("SMTP_PASSWORD"),
		SMTPFrom:     env("SMTP_FROM", os.Getenv("SMTP_USER")),
		SMTPTLS:      envBool("SMTP_SECURE", false),
		SMTPStartTLS: envBool("SMTP_REQUIRE_TLS", true),

		DisableGuestAccess:          envBool("DISABLE_GUEST_ACCESS", false),
		DisableEmailOTPSignIn:       envBool("DISABLE_EMAIL_OTP_SIGN_IN", false),
		DisableRegistration:         envBool("DISABLE_REGISTRATION", false),
		DisablePasswordRegistration: envBool("DISABLE_PASSWORD_REGISTRATION", false),
		DisableWorkspaceCreation:    envBool("DISABLE_WORKSPACE_CREATION", false),
		DisableLoginForm:            envBool("DISABLE_LOGIN_FORM", false),
		DemoMode:                    envBool("DEMO_MODE", false),
		GithubOAuthClientID:         env("GITHUB_OAUTH_CLIENT_ID", os.Getenv("GITHUB_CLIENT_ID")),
		GithubOAuthClientSecret:     env("GITHUB_OAUTH_CLIENT_SECRET", os.Getenv("GITHUB_CLIENT_SECRET")),
		GoogleClientID:              os.Getenv("GOOGLE_CLIENT_ID"),
		GoogleClientSecret:          os.Getenv("GOOGLE_CLIENT_SECRET"),
		DiscordClientID:             os.Getenv("DISCORD_CLIENT_ID"),
		DiscordClientSecret:         os.Getenv("DISCORD_CLIENT_SECRET"),

		RepoRevision: env("KANEO_REVISION", "eefc0f2cf17d09c5bb6e9edd743ffdae6cf59c73"),
		Version:      env("KANEO_VERSION", "2.53.0"),
		StartedAt:    time.Now(),
	}

	secret := fileOrEnv("BETTER_AUTH_SECRET")
	if secret == "" {
		secret = cfg.AuthSecret
	}
	if secret == "" {
		// Match the bundled image: a random secret keeps the process usable but
		// sessions become invalid after a restart.
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		secret = hex.EncodeToString(b)
		fmt.Fprintln(os.Stderr, "WARNING: AUTH_SECRET is not set; using an ephemeral one. Sessions will not survive a restart.")
	}
	if len(secret) < 32 {
		return nil, fmt.Errorf("AUTH_SECRET is less than 32 characters, please generate a new one")
	}
	cfg.AuthSecret = secret

	origins := strings.TrimSpace(os.Getenv("CORS_ORIGINS"))
	if origins != "" {
		for _, o := range strings.Split(origins, ",") {
			if o = strings.TrimSpace(o); o != "" {
				cfg.CORSOrigins = append(cfg.CORSOrigins, o)
			}
		}
	} else {
		cfg.CORSOrigins = []string{cfg.ClientURL}
	}
	if u, err := url.Parse(cfg.APIURL); err == nil && u.Scheme != "" && u.Host != "" {
		origin := u.Scheme + "://" + u.Host
		found := false
		for _, o := range cfg.CORSOrigins {
			if strings.TrimRight(o, "/") == origin {
				found = true
			}
		}
		if !found {
			cfg.CORSOrigins = append(cfg.CORSOrigins, origin)
		}
	}
	return cfg, nil
}

// HasSMTP reports whether outbound mail can be delivered.
func (c *Config) HasSMTP() bool { return c.SMTPHost != "" }
