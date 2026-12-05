package config

import (
	"path/filepath"
	"testing"
)

func TestStateDirPrecedence(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	t.Run("override wins", func(t *testing.T) {
		t.Setenv(EnvStateDir, "/custom")
		t.Setenv("XDG_STATE_HOME", "/xdg")
		got, err := StateDir()
		if err != nil || got != "/custom" {
			t.Fatalf("StateDir() = %q, %v; want /custom", got, err)
		}
	})

	t.Run("xdg next", func(t *testing.T) {
		t.Setenv(EnvStateDir, "")
		t.Setenv("XDG_STATE_HOME", "/xdg")
		got, err := StateDir()
		if err != nil || got != filepath.Join("/xdg", "nocturn") {
			t.Fatalf("StateDir() = %q, %v", got, err)
		}
	})

	t.Run("relative xdg is rejected", func(t *testing.T) {
		t.Setenv(EnvStateDir, "")
		t.Setenv("XDG_STATE_HOME", "relative/dir")
		if _, err := StateDir(); err == nil {
			t.Fatal("expected an error for a relative XDG_STATE_HOME")
		}
	})

	t.Run("home fallback", func(t *testing.T) {
		t.Setenv(EnvStateDir, "")
		t.Setenv("XDG_STATE_HOME", "")
		got, err := StateDir()
		want := filepath.Join(home, ".local", "state", "nocturn")
		if err != nil || got != want {
			t.Fatalf("StateDir() = %q, %v; want %q", got, err, want)
		}
	})
}

func TestAuditPath(t *testing.T) {
	t.Setenv(EnvStateDir, "/state")
	got, err := AuditPath()
	if err != nil || got != filepath.Join("/state", "audit.log") {
		t.Fatalf("AuditPath() = %q, %v", got, err)
	}
}
