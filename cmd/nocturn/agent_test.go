package main

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Varun0856/nocturn/internal/store"
)

// seedHistory writes a day of readings in which a disk is filling quickly,
// and a few findings.
func seedHistory(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "metrics.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	now := time.Now()
	for i := 0; i < 288; i++ { // 24 hours at 5-minute steps
		ts := now.Add(-time.Duration(288-i) * 5 * time.Minute)
		err := db.Append(ts, map[string]float64{
			"cpu.percent":         20 + float64(i%10),
			"mem.used_percent":    50,
			"load.5":              0.4,
			"disk.used_percent:/": 60 + float64(i)/50,
			"disk.free_bytes:/":   float64(100<<30) - float64(i)*float64(100<<20), // 100 MiB every 5 minutes
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	db.ObserveFindings(now.Add(-3*time.Hour), []store.FindingInput{{ID: "unit-failed:nginx.service", Severity: 2, Title: "Service nginx.service has failed"}})
	db.ObserveFindings(now.Add(-2*time.Hour), nil) // nginx recovered
	db.ObserveFindings(now.Add(-time.Hour), []store.FindingInput{{ID: "disk", Severity: 1, Title: "Disk is 88% full"}})
	return path
}

func TestAgentHelp(t *testing.T) {
	for _, args := range [][]string{{"agent"}, {"agent", "--help"}, {"help", "agent"}} {
		out, err := runWith(t, "", args...)
		if err != nil || !strings.Contains(out, "Usage: nocturn agent") || !strings.Contains(out, "systemctl enable --now") {
			t.Errorf("%v: %q, %v", args, out, err)
		}
	}
	if _, err := runWith(t, "", "agent", "explode"); err == nil || !strings.Contains(err.Error(), "nocturn help agent") {
		t.Errorf("err = %v", err)
	}
}

func TestAgentUnit(t *testing.T) {
	out, err := runWith(t, "", "agent", "unit")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"[Unit]", "[Service]", "[Install]",
		"ExecStart=/usr/bin/nocturn agent run",
		"StateDirectory=nocturn", "NOCTURN_STATE_DIR=/var/lib/nocturn",
		"Restart=on-failure", "NoNewPrivileges=yes", "ProtectSystem=strict",
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the unit is missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "@BINARY@") {
		t.Error("a placeholder was left in the unit")
	}

	out, _ = runWith(t, "", "agent", "unit", "--binary", "/opt/nocturn/bin/nocturn")
	if !strings.Contains(out, "ExecStart=/opt/nocturn/bin/nocturn agent run") {
		t.Errorf("--binary was ignored:\n%s", out)
	}
	if _, err := runWith(t, "", "agent", "unit", "--binary", "/opt/my nocturn"); err == nil {
		t.Error("a path with a space cannot go into the unit unquoted")
	}
}

func TestAgentRunRejectsBadSettings(t *testing.T) {
	hermetic(t)
	db := filepath.Join(t.TempDir(), "m.db")
	if _, err := runWith(t, "", "agent", "run", "--db", db, "--interval", "1s"); err == nil || !strings.Contains(err.Error(), "at least") {
		t.Errorf("a one-second interval: %v", err)
	}
	if _, err := runWith(t, "", "agent", "run", "--db", db, "--retention", "10m"); err == nil || !strings.Contains(err.Error(), "at least") {
		t.Errorf("ten minutes of history: %v", err)
	}
	if _, err := runWith(t, "", "agent", "run", "--db", db, "--retention", "soon"); err == nil {
		t.Error("a retention that is not a duration")
	}
	if _, err := runWith(t, "", "agent", "run", "extra"); err == nil {
		t.Error("stray arguments")
	}
}

func TestAgentStatus(t *testing.T) {
	hermetic(t)

	// No history at all.
	missing := filepath.Join(t.TempDir(), "none.db")
	out, err := runWith(t, "", "agent", "status", "--db", missing)
	var ee *exitError
	if !errors.As(err, &ee) || ee.code != 3 || !strings.Contains(out, "no history yet") || !strings.Contains(out, "nocturn agent run") {
		t.Errorf("no history: out = %q, err = %v", out, err)
	}

	// History, but nobody recording.
	path := seedHistory(t)
	out, err = runWith(t, "", "agent", "status", "--db", path)
	if !errors.As(err, &ee) || ee.code != 3 {
		t.Errorf("err = %v, want exit status 3 when the agent is not running", err)
	}
	for _, want := range []string{"history", "agent      not running", "recorded", "readings of 5 metrics", "kept for   14d"} {
		if !strings.Contains(out, want) {
			t.Errorf("status is missing %q:\n%s", want, out)
		}
	}

	// An agent that is alive.
	db, _ := store.Open(path)
	db.ClaimAgent(4242, 30*time.Second, time.Now())
	db.Close()
	out, err = runWith(t, "", "agent", "status", "--db", path)
	if err != nil || !strings.Contains(out, "agent      running (pid 4242), recording every 30s") {
		t.Errorf("a running agent: out = %q, err = %v", out, err)
	}
}

func TestTrendsText(t *testing.T) {
	hermetic(t)
	path := seedHistory(t)
	out, err := runWith(t, "", "trends", "--db", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"history", "recorded", "agent NOT running", "showing the last 1d 0h",
		"METRIC", "NOW", "MIN", "AVG", "MAX", "OVER TIME",
		"CPU", "Memory", "Disk /", "Load (5 min)",
		"trends", "WARNING", "Filesystem / will be full in about",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("trends is missing %q:\n%s", want, out)
		}
	}
	if !strings.ContainsAny(out, "▁▂▃▄▅▆▇█") {
		t.Errorf("there should be a chart:\n%s", out)
	}
	if strings.Contains(out, "TCP connections") {
		t.Errorf("a metric with no readings should not be listed:\n%s", out)
	}
}

func TestTrendsWindowAndMistakes(t *testing.T) {
	hermetic(t)
	path := seedHistory(t)

	out, err := runWith(t, "", "trends", "--db", path, "--hours", "48")
	if err != nil || !strings.Contains(out, "only") || !strings.Contains(out, "has been recorded so far") {
		t.Errorf("asking for more than exists should say so: %q, %v", out, err)
	}
	out, _ = runWith(t, "", "trends", "--db", path, "--hours", "0.001")
	if !strings.Contains(out, "nothing recorded in this period") {
		t.Errorf("an empty window: %q", out)
	}

	for _, args := range [][]string{{"trends", "--hours", "0"}, {"trends", "--hours", "-3"}, {"trends", "--hours", "99999"}, {"trends", "extra"}, {"trends", "--bogus"}} {
		if _, err := runWith(t, "", args...); err == nil {
			t.Errorf("%v: expected an error", args)
		}
	}
}

func TestTrendsWithoutHistory(t *testing.T) {
	hermetic(t)
	_, err := runWith(t, "", "trends", "--db", filepath.Join(t.TempDir(), "none.db"))
	if err == nil || !strings.Contains(err.Error(), "no history yet") || !strings.Contains(err.Error(), "nocturn help agent") {
		t.Errorf("err = %v", err)
	}
}

func TestTrendsJSON(t *testing.T) {
	hermetic(t)
	path := seedHistory(t)
	out, err := runWith(t, "", "trends", "--db", path, "--json")
	if err != nil {
		t.Fatal(err)
	}
	var got jsonTrends
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("not valid JSON: %v\n%s", err, out)
	}
	if got.WindowHours != 24 || got.AgentRunning || len(got.Metrics) < 4 {
		t.Errorf("got %+v", got)
	}
	found := false
	for _, f := range got.Findings {
		if strings.HasPrefix(f.ID, "trend-disk-full:") && f.Severity == "warning" {
			found = true
		}
	}
	if !found {
		t.Errorf("the filling disk should be a finding: %+v", got.Findings)
	}
	for _, m := range got.Metrics {
		const epsilon = 1e-9
		if m.Min > m.Avg+epsilon || m.Avg > m.Max+epsilon || m.Samples == 0 {
			t.Errorf("odd statistics: %+v", m)
		}
	}
}

func TestIncidentsText(t *testing.T) {
	hermetic(t)
	path := seedHistory(t)
	out, err := runWith(t, "", "incidents", "--db", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"STARTED", "LASTED", "SEVERITY", "PROBLEM",
		"Service nginx.service has failed", "1h 0m", "critical", "Disk is 88% full", "ongoing", "warning"} {
		if !strings.Contains(out, want) {
			t.Errorf("incidents is missing %q:\n%s", want, out)
		}
	}
	if strings.Index(out, "Disk is 88% full") > strings.Index(out, "Service nginx.service has failed") {
		t.Errorf("the newest problem should come first:\n%s", out)
	}
}

func TestIncidentsJSONAndWindow(t *testing.T) {
	hermetic(t)
	path := seedHistory(t)
	out, err := runWith(t, "", "incidents", "--db", path, "--json")
	if err != nil {
		t.Fatal(err)
	}
	var got []jsonIncident
	if err := json.Unmarshal([]byte(out), &got); err != nil || len(got) != 2 {
		t.Fatalf("got %d incidents, %v\n%s", len(got), err, out)
	}
	if !got[0].Ongoing || got[0].Ended != nil || got[1].Ongoing || got[1].Ended == nil {
		t.Errorf("ongoing flags are wrong: %+v", got)
	}

	// Two hours back: only the ongoing disk problem began within it.
	out, _ = runWith(t, "", "incidents", "--db", path, "--days", "0.04", "--json")
	json.Unmarshal([]byte(out), &got)
	if len(got) != 1 || got[0].ID != "disk" {
		t.Errorf("a short window: %+v", got)
	}

	empty := filepath.Join(t.TempDir(), "empty.db")
	db, _ := store.Open(empty)
	db.Close()
	out, _ = runWith(t, "", "incidents", "--db", empty)
	if !strings.Contains(out, "no problems were recorded") {
		t.Errorf("nothing recorded: %q", out)
	}
	if out, _ = runWith(t, "", "incidents", "--db", empty, "--json"); strings.TrimSpace(out) != "[]" {
		t.Errorf("an empty JSON list should be [], got %q", out)
	}
}

func TestIncidentsMistakes(t *testing.T) {
	hermetic(t)
	for _, args := range [][]string{{"incidents", "--days", "0"}, {"incidents", "--days", "99999"}, {"incidents", "extra"}} {
		if _, err := runWith(t, "", args...); err == nil {
			t.Errorf("%v: expected an error", args)
		}
	}
	if _, err := runWith(t, "", "incidents", "--db", filepath.Join(t.TempDir(), "none.db")); err == nil || !strings.Contains(err.Error(), "no history yet") {
		t.Errorf("err = %v", err)
	}
}

func TestSpanText(t *testing.T) {
	tests := map[time.Duration]string{
		40 * time.Second:             "40s",
		5 * time.Minute:              "5m",
		2*time.Hour + 5*time.Minute:  "2h 5m",
		3*24*time.Hour + 4*time.Hour: "3d 4h",
	}
	for d, want := range tests {
		if got := spanText(d); got != want {
			t.Errorf("spanText(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestTheHistorySourceFindsHistoryThatAppearsLater(t *testing.T) {
	path := filepath.Join(t.TempDir(), "metrics.db")
	h := newHistorySource(path)
	defer h.Close()

	if h.Has() || h.Problem() != nil {
		t.Fatal("there is no history yet, and that is not a problem")
	}
	var out strings.Builder
	printHistoryNote(&out, h)
	if !strings.Contains(out.String(), "run the nocturn agent") {
		t.Errorf("note = %q", out.String())
	}

	db, err := store.Open(path) // the agent starts
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if !h.Has() {
		t.Error("history that appears later should be picked up")
	}
	out.Reset()
	printHistoryNote(&out, h)
	if out.Len() != 0 {
		t.Errorf("with history there is nothing to say: %q", out.String())
	}
}

func TestTheHistorySourceWithoutAPath(t *testing.T) {
	h := newHistorySource("")
	if h.Has() || h.Trends(time.Now(), settings{}.detector()) != nil {
		t.Error("no path, no history")
	}
}

// hermetic keeps a test away from the developer's own settings and state.
func hermetic(t *testing.T) {
	t.Helper()
	setup(t)   // an empty state directory
	isolate(t) // no settings file, and no model settings in the environment
}
