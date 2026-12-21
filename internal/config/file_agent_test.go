package config

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseDuration(t *testing.T) {
	tests := map[string]time.Duration{
		"30s":  30 * time.Second,
		"5m":   5 * time.Minute,
		"24h":  24 * time.Hour,
		"7d":   7 * 24 * time.Hour,
		"1.5d": 36 * time.Hour,
		"0d":   0,
		"0":    0,
	}
	for in, want := range tests {
		if got, err := ParseDuration(in); err != nil || got != want {
			t.Errorf("ParseDuration(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "d", "xd", "-1d", "7days", "soon"} {
		if _, err := ParseDuration(bad); err == nil {
			t.Errorf("ParseDuration(%q) should fail", bad)
		}
	}
}

func TestTheNewDefaults(t *testing.T) {
	f := DefaultFile()
	if f.AgentInterval() != 30*time.Second || f.AgentRetention() != 14*24*time.Hour {
		t.Errorf("agent defaults = %v / %v", f.AgentInterval(), f.AgentRetention())
	}
	th := f.Thresholds
	if th.InodesWarn != 90 || th.PressureMemoryWarn != 10 || th.Zombies != 10 || th.KernelWindow != "24h" ||
		th.DiskFullWarn != "7d" || th.MemoryLeakGrowth != 1.5 || th.Anomaly != 4 {
		t.Errorf("thresholds = %+v", th)
	}
}

func TestNewSettingsCanBeChanged(t *testing.T) {
	f, err := Parse([]byte(`
[thresholds]
inodes_warn = 80
pressure_io_warn = 15.5
zombies = 3
kernel_window = "6h"
disk_full_warn = "14d"
disk_full_crit = "2d"
memory_leak_growth = 2
anomaly = 0

[agent]
interval = "1m"
retention = "30d"
path = "/srv/nocturn/m.db"
`))
	if err != nil {
		t.Fatal(err)
	}
	th := f.Thresholds
	if th.InodesWarn != 80 || th.PressureIOWarn != 15.5 || th.Zombies != 3 || th.KernelWindow != "6h" ||
		th.DiskFullWarn != "14d" || th.DiskFullCrit != "2d" || th.MemoryLeakGrowth != 2 || th.Anomaly != 0 {
		t.Errorf("thresholds = %+v", th)
	}
	if f.AgentInterval() != time.Minute || f.AgentRetention() != 30*24*time.Hour {
		t.Errorf("agent = %v / %v", f.AgentInterval(), f.AgentRetention())
	}
	if p, err := f.MetricsPath(); err != nil || p != "/srv/nocturn/m.db" {
		t.Errorf("MetricsPath = %q, %v", p, err)
	}
}

func TestNewSettingsAreValidated(t *testing.T) {
	tests := []struct{ name, doc, want string }{
		{"inodes order", "[thresholds]\ninodes_warn = 99.0\ninodes_crit = 90.0", "inodes_warn"},
		{"pressure over 100", "[thresholds]\npressure_io_crit = 150.0", "pressure_io"},
		{"process memory order", "[thresholds]\nprocess_memory_warn = 80.0\nprocess_memory_crit = 60.0", "process_memory_warn"},
		{"negative zombies", "[thresholds]\nzombies = -1", "must not be negative"},
		{"bad kernel window", "[thresholds]\nkernel_window = \"a day\"", "kernel_window"},
		{"bad disk full", "[thresholds]\ndisk_full_warn = \"soon\"", "disk_full_warn"},
		{"crit not shorter", "[thresholds]\ndisk_full_warn = \"1d\"\ndisk_full_crit = \"2d\"", "shorter"},
		{"leak growth of one", "[thresholds]\nmemory_leak_growth = 1.0", "memory_leak_growth"},
		{"negative leak growth", "[thresholds]\nmemory_leak_growth = -1.0", "memory_leak_growth"},
		{"negative anomaly", "[thresholds]\nanomaly = -2.0", "anomaly"},
		{"fast agent", "[agent]\ninterval = \"1s\"", "agent.interval"},
		{"bad agent interval", "[agent]\ninterval = \"often\"", "agent.interval"},
		{"short retention", "[agent]\nretention = \"10m\"", "agent.retention"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.doc))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestZeroTurnsTheNewRulesOffWithoutAnError(t *testing.T) {
	doc := "[thresholds]\ninodes_warn = 0.0\nzombies = 0\ndisk_full_warn = \"0\"\ndisk_full_crit = \"0s\"\nmemory_leak_growth = 0.0\nanomaly = 0.0\nkernel_window = \"0s\"\n"
	if _, err := Parse([]byte(doc)); err != nil {
		t.Fatalf("zero must be a valid way to switch things off: %v", err)
	}
}

func TestMetricsPathDefaultsToTheStateDirectory(t *testing.T) {
	t.Setenv(EnvStateDir, "/var/lib/nocturn")
	got, err := DefaultFile().MetricsPath()
	if err != nil || got != filepath.Join("/var/lib/nocturn", "metrics.db") {
		t.Errorf("MetricsPath = %q, %v", got, err)
	}
}

func TestTemplateMentionsEverySetting(t *testing.T) {
	for _, key := range []string{
		"inodes_warn", "pressure_cpu_warn", "pressure_memory_crit", "pressure_io_warn", "process_memory_warn",
		"zombies", "close_wait", "syn_recv", "kernel_window", "disk_full_warn", "disk_full_crit",
		"memory_leak_growth", "anomaly", "[agent]", "interval", "retention", "path",
	} {
		if !strings.Contains(Template, key) {
			t.Errorf("the template does not mention %q", key)
		}
	}
}

func TestMetricsListen(t *testing.T) {
	if DefaultFile().Agent.MetricsListen != "" {
		t.Error("no port should be opened by default")
	}
	f, err := Parse([]byte("[agent]\nmetrics_listen = \"127.0.0.1:9477\"\n"))
	if err != nil || f.Agent.MetricsListen != "127.0.0.1:9477" {
		t.Fatalf("%+v, %v", f.Agent, err)
	}
	for _, bad := range []string{"9477", "localhost", "http://x:1"} {
		if _, err := Parse([]byte("[agent]\nmetrics_listen = \"" + bad + "\"\n")); err == nil || !strings.Contains(err.Error(), "metrics_listen") {
			t.Errorf("%q: err = %v", bad, err)
		}
	}
	if !strings.Contains(Template, "metrics_listen") {
		t.Error("the template does not mention metrics_listen")
	}
}
