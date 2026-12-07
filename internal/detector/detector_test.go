package detector

import (
	"errors"
	"fmt"
	"testing"

	"github.com/Varun0856/nocturn/internal/collector"
)

func testConfig() Config {
	c := DefaultConfig()
	c.CPUs = 4
	return c
}

// healthy is a snapshot that should produce no findings.
func healthy() collector.Snapshot {
	return collector.Snapshot{
		System: collector.SystemStats{
			Load1: 0.1, Load5: 0.1, Load15: 0.1,
			MemTotal: 1000, MemAvailable: 700,
			DiskTotal: 1000, DiskFree: 700,
		},
		Errors: map[string]error{},
	}
}

func withContainer(c collector.Container) func(*collector.Snapshot) {
	return func(s *collector.Snapshot) { s.Containers = []collector.Container{c} }
}

func withUnit(u collector.Unit) func(*collector.Snapshot) {
	return func(s *collector.Snapshot) { s.Units = []collector.Unit{u} }
}

func only(t *testing.T, got []Finding) Finding {
	t.Helper()
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(got), got)
	}
	return got[0]
}

func TestHealthyHasNoFindings(t *testing.T) {
	snap := healthy()
	snap.Containers = []collector.Container{
		{Name: "api", State: "running", Status: "Up 2 hours"},
		{Name: "job", State: "exited", Status: "Exited (0) 1 hour ago"},
	}
	snap.Units = []collector.Unit{{Name: "nginx.service", Active: "active", Sub: "running"}}
	snap.Errors["docker"] = fmt.Errorf("docker: %w", collector.ErrUnavailable)

	if got := Detect(snap, testConfig()); len(got) != 0 {
		t.Fatalf("expected no findings, got %+v", got)
	}
}

func TestRules(t *testing.T) {
	tests := []struct {
		name   string
		change func(*collector.Snapshot)
		wantID string
		want   Severity
	}{
		{"memory warning", func(s *collector.Snapshot) { s.System.MemAvailable = 150 }, "memory", Warning},
		{"memory critical", func(s *collector.Snapshot) { s.System.MemAvailable = 50 }, "memory", Critical},
		{"disk warning", func(s *collector.Snapshot) { s.System.DiskFree = 100 }, "disk", Warning},
		{"disk critical", func(s *collector.Snapshot) { s.System.DiskFree = 20 }, "disk", Critical},
		{"load warning", func(s *collector.Snapshot) { s.System.Load5 = 7 }, "load", Warning},
		{"load critical", func(s *collector.Snapshot) { s.System.Load5 = 13 }, "load", Critical},

		{"failed unit",
			withUnit(collector.Unit{Name: "nginx.service", Active: "failed", Sub: "failed"}),
			"unit-failed:nginx.service", Critical},
		{"restarting unit",
			withUnit(collector.Unit{Name: "api.service", Active: "activating", Sub: "auto-restart"}),
			"unit-restarting:api.service", Warning},

		{"restarting container",
			withContainer(collector.Container{Name: "api", State: "restarting", Status: "Restarting (1) 5 seconds ago"}),
			"container-restarting:api", Critical},
		{"dead container",
			withContainer(collector.Container{Name: "api", State: "dead"}),
			"container-dead:api", Critical},
		{"container exited with error",
			withContainer(collector.Container{Name: "api", State: "exited", Status: "Exited (1) 3 minutes ago"}),
			"container-exited:api", Warning},
		{"container stopped by SIGTERM",
			withContainer(collector.Container{Name: "api", State: "exited", Status: "Exited (143) 3 minutes ago"}),
			"container-exited:api", Info},
		{"unhealthy container",
			withContainer(collector.Container{Name: "api", State: "running", Status: "Up 2 hours (unhealthy)"}),
			"container-unhealthy:api", Warning},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			snap := healthy()
			tt.change(&snap)
			f := only(t, Detect(snap, testConfig()))
			if f.ID != tt.wantID || f.Severity != tt.want {
				t.Errorf("got %s/%s, want %s/%s", f.ID, f.Severity, tt.wantID, tt.want)
			}
		})
	}
}

func TestLogRefs(t *testing.T) {
	snap := healthy()
	snap.Units = []collector.Unit{{Name: "nginx.service", Active: "failed", Sub: "failed"}}
	f := only(t, Detect(snap, testConfig()))
	if f.Logs == nil || *f.Logs != (LogRef{Kind: LogSystemd, Name: "nginx.service"}) {
		t.Errorf("unit logs = %+v", f.Logs)
	}

	snap = healthy()
	withContainer(collector.Container{Name: "api", State: "dead"})(&snap)
	f = only(t, Detect(snap, testConfig()))
	if f.Logs == nil || *f.Logs != (LogRef{Kind: LogDocker, Name: "api"}) {
		t.Errorf("container logs = %+v", f.Logs)
	}
}

func TestUnnamedContainerUsesID(t *testing.T) {
	snap := healthy()
	withContainer(collector.Container{ID: "abcdef123456", State: "restarting"})(&snap)
	f := only(t, Detect(snap, testConfig()))
	if f.ID != "container-restarting:abcdef123456" || f.Logs.Name != "abcdef123456" {
		t.Errorf("finding = %+v", f)
	}
}

func TestOOMHint(t *testing.T) {
	snap := healthy()
	withContainer(collector.Container{Name: "api", State: "exited", Status: "Exited (137) 1 minute ago"})(&snap)
	f := only(t, Detect(snap, testConfig()))
	if f.Severity != Warning || !contains(f.Detail, "out-of-memory") {
		t.Errorf("finding = %+v", f)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestCollectorErrors(t *testing.T) {
	snap := healthy()
	snap.Errors["docker"] = errors.New("docker: permission denied")
	snap.Errors["systemd"] = fmt.Errorf("systemd: %w", collector.ErrUnavailable)

	f := only(t, Detect(snap, testConfig()))
	if f.ID != "collector:docker" || f.Severity != Warning {
		t.Errorf("finding = %+v", f)
	}
}

func TestSystemErrorSkipsSystemRules(t *testing.T) {
	snap := healthy()
	snap.System.MemAvailable = 0 // would be critical
	snap.Errors["system"] = errors.New("system: boom")

	f := only(t, Detect(snap, testConfig()))
	if f.ID != "collector:system" {
		t.Errorf("finding = %+v; want only the collector error", f)
	}
}

func TestSortedMostUrgentFirst(t *testing.T) {
	snap := healthy()
	snap.System.DiskFree = 100                                                          // warning
	snap.Units = []collector.Unit{{Name: "x.service", Active: "failed", Sub: "failed"}} // critical
	snap.Containers = []collector.Container{
		{Name: "a", State: "exited", Status: "Exited (143) 1 minute ago"}, // info
	}

	got := Detect(snap, testConfig())
	want := []Severity{Critical, Warning, Info}
	if len(got) != len(want) {
		t.Fatalf("got %d findings: %+v", len(got), got)
	}
	for i := range want {
		if got[i].Severity != want[i] {
			t.Errorf("position %d = %s, want %s", i, got[i].Severity, want[i])
		}
	}
}

func TestZeroThresholdsDisableRules(t *testing.T) {
	snap := healthy()
	snap.System.MemAvailable = 0
	snap.System.DiskFree = 0
	snap.System.Load5 = 100

	if got := Detect(snap, Config{}); len(got) != 0 {
		t.Fatalf("expected no findings with all thresholds off, got %+v", got)
	}
}

func TestSeverityString(t *testing.T) {
	for sev, want := range map[Severity]string{Info: "info", Warning: "warning", Critical: "critical"} {
		if got := sev.String(); got != want {
			t.Errorf("Severity(%d) = %q, want %q", sev, got, want)
		}
	}
}

func TestIgnoredContainersAndUnitsRaiseNoFindings(t *testing.T) {
	snap := healthy()
	snap.Containers = []collector.Container{
		{Name: "buildkit-1", State: "restarting"},
		{Name: "api", State: "restarting"},
	}
	snap.Units = []collector.Unit{
		{Name: "fwupd-refresh.service", Active: "failed", Sub: "failed"},
		{Name: "nginx.service", Active: "failed", Sub: "failed"},
	}
	cfg := testConfig()
	cfg.IgnoreContainers = []string{"buildkit*"}
	cfg.IgnoreUnits = []string{"fwupd-*.service"}

	want := map[string]bool{"container-restarting:api": true, "unit-failed:nginx.service": true}
	got := Detect(snap, cfg)
	if len(got) != len(want) {
		t.Fatalf("got %d findings, want %d: %+v", len(got), len(want), got)
	}
	for _, f := range got {
		if !want[f.ID] {
			t.Errorf("unexpected finding %s", f.ID)
		}
	}
}

func TestUnnamedContainersAreIgnoredByID(t *testing.T) {
	snap := healthy()
	snap.Containers = []collector.Container{{ID: "abcdef123456", State: "restarting"}}
	cfg := testConfig()
	cfg.IgnoreContainers = []string{"abcdef*"}
	if got := Detect(snap, cfg); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestMatchesAny(t *testing.T) {
	tests := []struct {
		patterns []string
		name     string
		want     bool
	}{
		{[]string{"api"}, "api", true},
		{[]string{"api"}, "api-2", false}, // whole names only
		{[]string{"api*"}, "api-2", true},
		{[]string{"a?i"}, "api", true},
		{[]string{"*.mount"}, "home.mount", true},
		{[]string{"x", "y*"}, "yes", true},
		{[]string{"[oops"}, "anything", false}, // malformed: matches nothing
		{nil, "api", false},
	}
	for _, tt := range tests {
		if got := matchesAny(tt.patterns, tt.name); got != tt.want {
			t.Errorf("matchesAny(%q, %q) = %v, want %v", tt.patterns, tt.name, got, tt.want)
		}
	}
}
