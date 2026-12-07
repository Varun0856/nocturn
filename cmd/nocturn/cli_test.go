package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/detector"
)

func TestHelp(t *testing.T) {
	for _, args := range [][]string{{"help"}, {"--help"}, {"-h"}, nil} {
		out, err := runWith(t, "", args...)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		for _, want := range []string{"Usage:", "dashboard", "status", "doctor", "explain", "exec", "audit", "config", "version", "--config"} {
			if !strings.Contains(out, want) {
				t.Errorf("%v: help is missing %q:\n%s", args, want, out)
			}
		}
	}
}

func TestHelpForOneCommand(t *testing.T) {
	for _, args := range [][]string{{"help", "doctor"}, {"doctor", "--help"}, {"doctor", "-h"}} {
		out, err := runWith(t, "", args...)
		if err != nil || !strings.Contains(out, "nocturn doctor") || !strings.Contains(out, "--json") || !strings.Contains(out, "Exit status") {
			t.Errorf("%v: out = %q, err = %v", args, out, err)
		}
	}
	for _, name := range []string{"dashboard", "status", "explain", "exec", "audit", "config", "version"} {
		out, err := runWith(t, "", name, "--help")
		if err != nil || !strings.Contains(out, "Usage: nocturn "+name) {
			t.Errorf("%s --help: out = %q, err = %v", name, out, err)
		}
	}
	if _, err := runWith(t, "", "help", "nope"); err == nil {
		t.Error("help for an unknown command should fail")
	}
}

func TestVersion(t *testing.T) {
	for _, args := range [][]string{{"--version"}, {"-v"}, {"version"}} {
		out, err := runWith(t, "", args...)
		if err != nil || strings.TrimSpace(out) != "nocturn dev" {
			t.Errorf("%v: out = %q, err = %v", args, out, err)
		}
	}
}

func TestMistakesPointToHelp(t *testing.T) {
	tests := map[string][]string{
		"unknown command":  {"explode"},
		"unknown option":   {"--explode", "status"},
		"unknown flag":     {"doctor", "--bogus"},
		"stray argument":   {"status", "extra"},
		"stray on doctor":  {"doctor", "extra"},
		"stray on version": {"version", "extra"},
		"dashboard extra":  {"dashboard", "extra"},
		"config nothing":   {"config", "bogus"},
	}
	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := runWith(t, "", args...)
			if err == nil || !strings.Contains(err.Error(), "nocturn help") {
				t.Errorf("err = %v, want it to point to nocturn help", err)
			}
		})
	}
}

func TestConfigFlagNeedsAValue(t *testing.T) {
	for _, args := range [][]string{{"--config"}, {"--config="}} {
		if _, err := runWith(t, "", args...); err == nil {
			t.Errorf("%v: expected an error", args)
		}
	}
}

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestConfigLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "config.toml")
	t.Setenv("NOCTURN_CONFIG", path)
	t.Setenv("NOCTURN_LLM_MODEL", "")

	out, err := runWith(t, "", "config", "path")
	if err != nil || strings.TrimSpace(out) != path {
		t.Fatalf("path: %q, %v", out, err)
	}

	out, err = runWith(t, "", "config", "check")
	if err != nil || !strings.Contains(out, "defaults are in use") || !strings.Contains(out, "none set") {
		t.Fatalf("check before init: %q, %v", out, err)
	}

	if out, err = runWith(t, "", "config", "init"); err != nil || !strings.Contains(out, "wrote") {
		t.Fatalf("init: %q, %v", out, err)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("config file mode = %v, err = %v; want 0600", info.Mode().Perm(), err)
		}
	}

	if _, err = runWith(t, "", "config", "init"); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("a second init must not overwrite: %v", err)
	}
	if err := os.WriteFile(path, []byte("# mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = runWith(t, "", "config", "init", "--force"); err != nil {
		t.Fatalf("init --force: %v", err)
	}
	if data, _ := os.ReadFile(path); !strings.Contains(string(data), "[thresholds]") {
		t.Errorf("--force should have written the template, got:\n%s", data)
	}

	out, err = runWith(t, "", "config", "check")
	if err != nil || !strings.Contains(out, "ok: "+path) {
		t.Fatalf("check after init: %q, %v", out, err)
	}

	out, err = runWith(t, "", "config", "show")
	if err != nil || !strings.Contains(out, "[thresholds]") || !strings.Contains(out, "memory_warn") || !strings.Contains(out, path) {
		t.Fatalf("show: %q, %v", out, err)
	}
}

func TestConfigCheckFindsMistakes(t *testing.T) {
	tests := map[string]struct{ doc, want string }{
		"unknown table":   {"[thresholdz]\nmemory_warn = 70.0\n", "thresholdz"},
		"misspelt key":    {"[thresholds]\nmemory_warning = 70.0\n", "memory_warning"},
		"warn above crit": {"[thresholds]\nmemory_warn = 95.0\nmemory_crit = 90.0\n", "memory_warn"},
		"bad refresh":     {"[dashboard]\nrefresh = \"fast\"\n", "dashboard.refresh"},
		"syntax error":    {"[dashboard\n", ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Setenv("NOCTURN_CONFIG", writeConfig(t, tt.doc))
			_, err := runWith(t, "", "config", "check")
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestConfigCheckValidatesTheModel(t *testing.T) {
	t.Setenv("NOCTURN_LLM_MODEL", "")
	t.Setenv("NOCTURN_LLM_URL", "")
	t.Setenv("NOCTURN_LLM_ALLOW_REMOTE", "")

	t.Setenv("NOCTURN_CONFIG", writeConfig(t, "[llm]\nmodel = \"llama3.2\"\n"))
	out, err := runWith(t, "", "config", "check")
	if err != nil || !strings.Contains(out, "model: llama3.2 at http://127.0.0.1:11434") {
		t.Fatalf("out = %q, err = %v", out, err)
	}

	t.Setenv("NOCTURN_CONFIG", writeConfig(t, "[llm]\nmodel = \"x\"\nurl = \"http://example.com:11434\"\n"))
	if _, err = runWith(t, "", "config", "check"); err == nil || !strings.Contains(err.Error(), "not a local address") {
		t.Fatalf("a remote server must be refused unless allowed: %v", err)
	}
}

func TestConfigShowNamesEnvironmentOverrides(t *testing.T) {
	t.Setenv("NOCTURN_CONFIG", writeConfig(t, ""))
	t.Setenv("NOCTURN_LLM_MODEL", "llama3.2")
	out, err := runWith(t, "", "config", "show")
	if err != nil || !strings.Contains(out, "overridden by the environment: NOCTURN_LLM_MODEL") {
		t.Fatalf("out = %q, err = %v", out, err)
	}
}

func TestConfigFlagBeatsEnvironment(t *testing.T) {
	t.Setenv("NOCTURN_CONFIG", filepath.Join(t.TempDir(), "env.toml"))
	flagged := writeConfig(t, "")
	out, err := runWith(t, "", "--config", flagged, "config", "path")
	if err != nil || strings.TrimSpace(out) != flagged {
		t.Fatalf("out = %q, err = %v", out, err)
	}
	// The option applies to one run only.
	if out, _ = runWith(t, "", "config", "path"); strings.TrimSpace(out) == flagged {
		t.Error("--config leaked into the next run")
	}
}

func TestSummarize(t *testing.T) {
	f := func(sev detector.Severity) detector.Finding { return detector.Finding{Severity: sev} }
	tests := []struct {
		name     string
		findings []detector.Finding
		status   string
		code     int
	}{
		{"nothing", nil, "healthy", 0},
		{"info only", []detector.Finding{f(detector.Info)}, "healthy", 0},
		{"warning", []detector.Finding{f(detector.Info), f(detector.Warning)}, "warning", exitWarning},
		{"critical", []detector.Finding{f(detector.Warning), f(detector.Critical)}, "critical", exitCritical},
		{"critical first", []detector.Finding{f(detector.Critical), f(detector.Warning)}, "critical", exitCritical},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, code := summarize(tt.findings)
			if status != tt.status || code != tt.code {
				t.Errorf("summarize = %q, %d; want %q, %d", status, code, tt.status, tt.code)
			}
		})
	}
}

func TestDoctorJSON(t *testing.T) {
	var out bytes.Buffer
	findings := []detector.Finding{
		{ID: "unit-failed:nginx.service", Severity: detector.Critical, Subject: "nginx.service", Title: "Service nginx.service has failed", Detail: "web server"},
		{ID: "disk", Severity: detector.Warning, Subject: "disk", Title: "Disk is 88% full"},
	}
	if err := writeDoctorJSON(&out, findings); err != nil {
		t.Fatal(err)
	}
	var got jsonDoctor
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("not valid JSON: %v\n%s", err, out.String())
	}
	if got.Status != "critical" || len(got.Findings) != 2 {
		t.Fatalf("got %+v", got)
	}
	if first := got.Findings[0]; first.ID != "unit-failed:nginx.service" || first.Severity != "critical" || first.Detail != "web server" {
		t.Errorf("first finding = %+v", first)
	}
	if strings.Contains(out.String(), `"detail": ""`) {
		t.Error("an empty detail should be left out")
	}

	out.Reset()
	if err := writeDoctorJSON(&out, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"findings": []`) || !strings.Contains(out.String(), `"healthy"`) {
		t.Errorf("an empty result should say so with [], not null:\n%s", out.String())
	}
}

func sampleSnapshot() collector.Snapshot {
	return collector.Snapshot{
		Time: time.Date(2026, 12, 6, 10, 42, 5, 0, time.UTC),
		System: collector.SystemStats{
			Load1: 0.5, Load5: 0.6, Load15: 0.7,
			MemTotal: 8 << 30, MemAvailable: 4 << 30,
			DiskTotal: 100 << 30, DiskFree: 40 << 30,
			Uptime: 90 * time.Minute,
		},
		Containers: []collector.Container{{ID: "abc", Name: "web", Image: "nginx", State: "running", Status: "Up 2 hours"}},
		Units:      []collector.Unit{{Name: "nginx.service", Active: "failed", Sub: "failed", Description: "web"}},
		Errors:     map[string]error{},
	}
}

func TestBuildStatusJSON(t *testing.T) {
	cpu := 37.5
	data, err := json.Marshal(buildStatus(sampleSnapshot(), &cpu))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	sys, ok := got["system"].(map[string]any)
	if !ok {
		t.Fatalf("no system section: %s", data)
	}
	if sys["cpu_percent"] != 37.5 || sys["memory_used_percent"] != 50.0 || sys["disk_used_percent"] != 60.0 || sys["uptime_seconds"] != 5400.0 {
		t.Errorf("system = %v", sys)
	}
	if cs, _ := got["containers"].([]any); len(cs) != 1 {
		t.Errorf("containers = %v", got["containers"])
	}
	if us, _ := got["units"].([]any); len(us) != 1 {
		t.Errorf("units = %v", got["units"])
	}
	if _, has := got["errors"]; has {
		t.Error("no errors, so no errors key")
	}
}

func TestBuildStatusJSONWithFailures(t *testing.T) {
	snap := sampleSnapshot()
	snap.Containers, snap.Units = nil, nil
	snap.Errors = map[string]error{"system": errors.New("boom"), "docker": nil}

	data, _ := json.Marshal(buildStatus(snap, nil))
	var got jsonStatus
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.System != nil {
		t.Error("a failed system source should have no system section")
	}
	if got.Errors["system"] != "boom" || len(got.Errors) != 1 {
		t.Errorf("errors = %v", got.Errors)
	}
	if !strings.Contains(string(data), `"containers":[]`) || !strings.Contains(string(data), `"units":[]`) {
		t.Errorf("empty lists should be [], not null: %s", data)
	}
}

func TestPrintStatusStripsControlCharacters(t *testing.T) {
	snap := sampleSnapshot()
	snap.Containers = []collector.Container{{Name: "evil\x1b[2J", State: "running", Status: "Up\x1b]0;pwned\x07"}}
	snap.Units = []collector.Unit{{Name: "x\x1b[2J.service", Active: "failed"}}
	snap.Errors["docker"] = nil

	var out bytes.Buffer
	printStatus(&out, snap, nil)
	if strings.Contains(out.String(), "\x1b") {
		t.Errorf("an escape character from machine data reached the terminal: %q", out.String())
	}
	for _, want := range []string{"nocturn status", "memory", "disk /", "docker", "systemd", "1 services, 1 failed"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("status is missing %q:\n%s", want, out.String())
		}
	}
}

func TestExitCode(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantCode   int
		wantStderr string
	}{
		{"success", nil, 0, ""},
		{"silent warning", &exitError{code: exitWarning}, exitWarning, ""},
		{"silent critical", &exitError{code: exitCritical}, exitCritical, ""},
		{"wrapped", fmt.Errorf("while checking: %w", &exitError{code: exitCritical}), exitCritical, ""},
		{"with message", &exitError{code: 3, err: errors.New("bad")}, 3, "error: bad"},
		{"plain error", errors.New("boom"), 1, "error: boom"},
		{"interrupted", context.Canceled, 130, "interrupted"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stderr bytes.Buffer
			if got := exitCode(tt.err, &stderr); got != tt.wantCode {
				t.Errorf("code = %d, want %d", got, tt.wantCode)
			}
			if got := strings.TrimSpace(stderr.String()); got != tt.wantStderr {
				t.Errorf("stderr = %q, want %q", got, tt.wantStderr)
			}
		})
	}
}
