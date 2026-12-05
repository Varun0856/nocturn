// Package config decides where nocturn keeps its files.
//
// It follows the XDG Base Directory convention so nothing is written outside
// the user's own directories, and every path can be overridden by an
// environment variable for tests and unusual setups.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	// EnvStateDir overrides the directory that holds the audit log.
	EnvStateDir = "NOCTURN_STATE_DIR"

	auditFileName = "audit.log"
	appDirName    = "nocturn"
)

// StateDir returns the directory for data that should survive restarts but
// is not configuration: the audit log today, incident history later.
//
// Order: $NOCTURN_STATE_DIR, then $XDG_STATE_HOME/nocturn, then
// ~/.local/state/nocturn.
func StateDir() (string, error) {
	if d := os.Getenv(EnvStateDir); d != "" {
		return d, nil
	}
	if d := os.Getenv("XDG_STATE_HOME"); d != "" {
		if !filepath.IsAbs(d) {
			return "", fmt.Errorf("config: XDG_STATE_HOME must be an absolute path, got %q", d)
		}
		return filepath.Join(d, appDirName), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", errors.Join(errors.New("config: cannot find home directory"), err)
	}
	return filepath.Join(home, ".local", "state", appDirName), nil
}

// AuditPath returns the full path of the audit log.
func AuditPath() (string, error) {
	dir, err := StateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, auditFileName), nil
}
