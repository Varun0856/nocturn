package collector

import (
	"os"
	"path/filepath"
	"strings"
)

// DefaultDockerSocket finds the container engine's socket. It honours
// DOCKER_HOST when that names a unix socket, then looks for rootless Docker
// and Podman under $XDG_RUNTIME_DIR, and finally uses the classic
// /var/run/docker.sock. Podman's Docker-compatible API works with this
// package, which matters on distributions such as Fedora.
func DefaultDockerSocket() string {
	if host := os.Getenv("DOCKER_HOST"); strings.HasPrefix(host, "unix://") {
		return strings.TrimPrefix(host, "unix://")
	}

	var candidates []string
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		candidates = append(candidates,
			filepath.Join(dir, "docker.sock"),
			filepath.Join(dir, "podman", "podman.sock"),
		)
	}
	candidates = append(candidates, "/var/run/docker.sock")

	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return "/var/run/docker.sock"
}
