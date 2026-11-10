package collector

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// listUnitsCmd shows services that are active or failed. --plain and
// --no-legend make the output one clean row per unit.
const listUnitsCmd = "systemctl list-units --type=service --no-pager --plain --no-legend"

// Unit is one systemd service.
type Unit struct {
	Name        string
	Load        string // loaded, not-found, ...
	Active      string // active, inactive, failed, ...
	Sub         string // running, exited, dead, failed, ...
	Description string
}

// SystemdCollector lists systemd services by running systemctl through a Runner.
type SystemdCollector struct {
	runner Runner
}

// NewSystemdCollector uses the given Runner (SafeRunner in production).
func NewSystemdCollector(r Runner) *SystemdCollector {
	return &SystemdCollector{runner: r}
}

// Collect returns the active and failed services.
func (s *SystemdCollector) Collect(ctx context.Context) ([]Unit, error) {
	out, err := s.runner.Run(ctx, listUnitsCmd)
	if err != nil {
		// systemctl can exist on machines that are not running systemd
		// (containers, WSL), so match its messages as well as a missing binary.
		msg := err.Error()
		if errors.Is(err, exec.ErrNotFound) ||
			strings.Contains(msg, "System has not been booted with systemd") ||
			strings.Contains(msg, "Failed to connect to bus") {
			return nil, fmt.Errorf("systemd: %w", ErrUnavailable)
		}
		return nil, fmt.Errorf("systemd: %w", err)
	}
	return parseUnits(out), nil
}

// parseUnits turns `systemctl list-units` rows into Units. Each row is
// "UNIT LOAD ACTIVE SUB DESCRIPTION..." and the description may hold spaces.
func parseUnits(out string) []Unit {
	var units []Unit
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		// Some systemd versions mark failed units with a leading bullet.
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(line, "●"), "*"))
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		units = append(units, Unit{
			Name:        fields[0],
			Load:        fields[1],
			Active:      fields[2],
			Sub:         fields[3],
			Description: strings.Join(fields[4:], " "),
		})
	}
	return units
}
