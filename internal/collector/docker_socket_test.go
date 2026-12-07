package collector

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultDockerSocket(t *testing.T) {
	touch := func(t *testing.T, path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("DOCKER_HOST wins", func(t *testing.T) {
		t.Setenv("DOCKER_HOST", "unix:///custom/docker.sock")
		t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
		if got := DefaultDockerSocket(); got != "/custom/docker.sock" {
			t.Errorf("got %q", got)
		}
	})

	t.Run("a tcp DOCKER_HOST is ignored", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("DOCKER_HOST", "tcp://10.0.0.1:2375")
		t.Setenv("XDG_RUNTIME_DIR", dir)
		touch(t, filepath.Join(dir, "docker.sock"))
		if got := DefaultDockerSocket(); got != filepath.Join(dir, "docker.sock") {
			t.Errorf("got %q", got)
		}
	})

	t.Run("rootless docker", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("DOCKER_HOST", "")
		t.Setenv("XDG_RUNTIME_DIR", dir)
		touch(t, filepath.Join(dir, "docker.sock"))
		if got := DefaultDockerSocket(); got != filepath.Join(dir, "docker.sock") {
			t.Errorf("got %q", got)
		}
	})

	t.Run("podman", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("DOCKER_HOST", "")
		t.Setenv("XDG_RUNTIME_DIR", dir)
		touch(t, filepath.Join(dir, "podman", "podman.sock"))
		if got := DefaultDockerSocket(); got != filepath.Join(dir, "podman", "podman.sock") {
			t.Errorf("got %q", got)
		}
	})

	t.Run("falls back to the classic path", func(t *testing.T) {
		t.Setenv("DOCKER_HOST", "")
		t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
		if got := DefaultDockerSocket(); got != "/var/run/docker.sock" {
			t.Errorf("got %q", got)
		}
	})
}
