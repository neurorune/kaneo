package config

import (
	"strings"
	"testing"
)

func baseEnv(t *testing.T) {
	t.Helper()
	t.Setenv("AUTH_SECRET", strings.Repeat("s", 32))
	for _, key := range []string{
		"DISABLE_REGISTRATION", "DISABLE_PASSWORD_REGISTRATION",
		"DISABLE_WORKSPACE_CREATION", "DISABLE_LOGIN_FORM", "DEMO_MODE",
	} {
		t.Setenv(key, "")
	}
}

func TestLoadAuthDisableEnv(t *testing.T) {
	baseEnv(t)
	t.Setenv("DISABLE_REGISTRATION", "true")
	t.Setenv("DISABLE_PASSWORD_REGISTRATION", "1")
	t.Setenv("DISABLE_WORKSPACE_CREATION", "true")
	t.Setenv("DISABLE_LOGIN_FORM", "true")
	t.Setenv("DEMO_MODE", "true")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.DisableRegistration || !cfg.DisablePasswordRegistration ||
		!cfg.DisableWorkspaceCreation || !cfg.DisableLoginForm || !cfg.DemoMode {
		t.Fatalf("expected every DISABLE_* flag, got %+v", cfg)
	}
}

func TestLoadDisableEnvOnlyLocksWhenTrue(t *testing.T) {
	baseEnv(t)
	t.Setenv("DISABLE_REGISTRATION", "false")
	t.Setenv("DISABLE_WORKSPACE_CREATION", "0")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.DisableRegistration || cfg.DisableWorkspaceCreation {
		t.Fatalf("false values must not lock settings, got %+v", cfg)
	}
}
