package demo

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Varun0856/nocturn/internal/audit"
	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/detector"
	"github.com/Varun0856/nocturn/internal/engine"
	"github.com/Varun0856/nocturn/internal/safety"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newWorld(t *testing.T) (*World, *clock) {
	t.Helper()
	c := &clock{t: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)}
	w := New(c.now)
	w.SetThinkTime(0)
	return w, c
}

func problems(t *testing.T, w *World) map[string]bool {
	t.Helper()
	snap, _ := w.Sample(context.Background())
	ids := map[string]bool{}
	for _, f := range detector.Detect(snap, DetectorConfig()) {
		ids[f.ID] = true
	}
	return ids
}

func run(t *testing.T, w *World, command string) string {
	t.Helper()
	out, err := w.Run(context.Background(), command)
	if err != nil {
		t.Fatalf("%q: %v", command, err)
	}
	return out
}

func TestTheDemoStartsWithItsStory(t *testing.T) {
	w, _ := newWorld(t)
	got := problems(t, w)
	want := []string{
		"unit-failed:nginx.service", "container-restarting:api", "container-exited:postgres",
		"disk", "kernel-oom:postgres",
	}
	if len(got) != len(want) {
		t.Fatalf("findings = %v, want exactly %v", got, want)
	}
	for _, id := range want {
		if !got[id] {
			t.Errorf("missing finding %s (have %v)", id, got)
		}
	}
}

func TestTheStoryIsStableOverTime(t *testing.T) {
	w, c := newWorld(t)
	for i := 0; i < 300; i++ {
		if got := problems(t, w); len(got) != 5 {
			t.Fatalf("after %v there are %d findings: %v (the demo must not flap)", time.Duration(i)*7*time.Second, len(got), got)
		}
		c.advance(7 * time.Second)
	}
}

func TestSampleValuesAreSensible(t *testing.T) {
	w, c := newWorld(t)
	for i := 0; i < 200; i++ {
		snap, cpu := w.Sample(context.Background())
		if cpu < 0 || cpu > 100 {
			t.Fatalf("cpu = %v", cpu)
		}
		if p := snap.System.MemUsedPercent(); p < 40 || p > 80 {
			t.Fatalf("memory used = %v%%", p)
		}
		if snap.System.DiskUsedPercent() < 87 || snap.System.DiskUsedPercent() > 89 {
			t.Fatalf("disk used = %v%%", snap.System.DiskUsedPercent())
		}
		c.advance(3 * time.Second)
	}
}

func TestNginxNeedsPortEightyToBeFreed(t *testing.T) {
	w, _ := newWorld(t)

	if _, err := w.Run(context.Background(), "systemctl restart nginx.service"); err == nil || !strings.Contains(err.Error(), "failed") {
		t.Fatalf("nginx must not start while apache2 holds port 80: %v", err)
	}
	if !problems(t, w)["unit-failed:nginx.service"] {
		t.Fatal("nginx should still be failing")
	}

	if out := run(t, w, "lsof -i :80"); !strings.Contains(out, "apache2") {
		t.Errorf("lsof should show apache2:\n%s", out)
	}
	run(t, w, "systemctl stop apache2.service")
	if out := run(t, w, "lsof -i :80"); out != "" {
		t.Errorf("nothing should be listening now:\n%s", out)
	}

	run(t, w, "systemctl restart nginx.service")
	if problems(t, w)["unit-failed:nginx.service"] {
		t.Error("nginx should be running")
	}
	// And now apache cannot come back while nginx has the port.
	if _, err := w.Run(context.Background(), "systemctl start apache2.service"); err == nil {
		t.Error("apache2 must not start while nginx holds port 80")
	}
}

func TestApiNeedsPostgres(t *testing.T) {
	w, _ := newWorld(t)

	run(t, w, "docker restart api")
	if !problems(t, w)["container-restarting:api"] {
		t.Error("restarting api cannot help while postgres is down")
	}

	run(t, w, "docker start postgres")
	got := problems(t, w)
	if got["container-restarting:api"] || got["container-exited:postgres"] {
		t.Errorf("api and postgres should both be fine now: %v", got)
	}

	run(t, w, "docker stop postgres")
	if !problems(t, w)["container-restarting:api"] {
		t.Error("api should start crash-looping again when postgres stops")
	}
}

func TestFixingTheCrashLoopLowersCPU(t *testing.T) {
	w, _ := newWorld(t)
	_, before := w.Sample(context.Background())
	run(t, w, "docker start postgres")
	_, after := w.Sample(context.Background())
	if before-after < 10 {
		t.Errorf("cpu went from %.1f to %.1f; fixing the crash loop should visibly lower it", before, after)
	}
}

func TestEverythingCanBeFixed(t *testing.T) {
	w, _ := newWorld(t)
	run(t, w, "systemctl stop apache2.service")
	run(t, w, "systemctl restart nginx.service")
	run(t, w, "docker start postgres")
	// The disk is still full, and the kernel log still says what happened.
	got := problems(t, w)
	if len(got) != 2 || !got["disk"] || !got["kernel-oom:postgres"] {
		t.Errorf("only the disk and the OOM record should be left: %v", got)
	}
}

func TestMistakesGiveRealisticErrors(t *testing.T) {
	w, _ := newWorld(t)
	tests := map[string]string{
		"docker restart ghost":          "No such container",
		"systemctl restart ghost":       "not found",
		"systemctl restart ghost.timer": "not found",
		"rm -rf /":                      "not simulated",
		"curl example.com":              "not simulated",
		"":                              "empty command",
	}
	for command, want := range tests {
		if _, err := w.Run(context.Background(), command); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err = %v, want it to contain %q", command, err, want)
		}
	}
}

func TestSystemctlAcceptsNamesWithoutTheSuffix(t *testing.T) {
	w, _ := newWorld(t)
	run(t, w, "systemctl stop apache2")
	run(t, w, "systemctl restart nginx")
	if problems(t, w)["unit-failed:nginx.service"] {
		t.Error("nginx should be running")
	}
}

func TestDockerPS(t *testing.T) {
	w, _ := newWorld(t)
	running := run(t, w, "docker ps")
	all := run(t, w, "docker ps -a")
	if !strings.Contains(running, "web") || strings.Contains(running, "postgres") {
		t.Errorf("docker ps should list running containers only:\n%s", running)
	}
	if !strings.Contains(all, "postgres") || !strings.Contains(all, "worker") {
		t.Errorf("docker ps -a should list everything:\n%s", all)
	}
}

func TestLogsTellTheStory(t *testing.T) {
	w, _ := newWorld(t)
	ctx := context.Background()
	logs := func(kind, name string) string {
		t.Helper()
		text, err := w.Logs(ctx, detector.LogRef{Kind: kind, Name: name}, 50)
		if err != nil {
			t.Fatal(err)
		}
		return text
	}

	if got := logs(detector.LogSystemd, "nginx.service"); !strings.Contains(got, "Address already in use") {
		t.Errorf("nginx logs:\n%s", got)
	}
	if got := logs(detector.LogDocker, "api"); !strings.Contains(got, "connection refused") {
		t.Errorf("api logs:\n%s", got)
	}
	if got := logs(detector.LogDocker, "postgres"); !strings.Contains(got, "Killed") {
		t.Errorf("postgres logs:\n%s", got)
	}
	if got := logs(detector.LogDocker, "nobody"); !strings.Contains(got, "no logs for nobody") {
		t.Errorf("unknown name:\n%s", got)
	}

	run(t, w, "systemctl stop apache2.service")
	run(t, w, "systemctl restart nginx.service")
	run(t, w, "docker start postgres")
	if got := logs(detector.LogSystemd, "nginx.service"); !strings.Contains(got, "Started") {
		t.Errorf("nginx logs after the fix:\n%s", got)
	}
	if got := logs(detector.LogDocker, "api"); !strings.Contains(got, "connected to postgres") {
		t.Errorf("api logs after the fix:\n%s", got)
	}

	if got, _ := w.Logs(ctx, detector.LogRef{Kind: detector.LogDocker, Name: "api"}, 1); strings.Count(got, "\n") != 1 {
		t.Errorf("one line was asked for, got:\n%s", got)
	}
}

func TestDockerLogsCommandShowsTheSameStory(t *testing.T) {
	w, _ := newWorld(t)
	if out := run(t, w, "docker logs --tail 20 postgres"); !strings.Contains(out, "Killed") {
		t.Errorf("output:\n%s", out)
	}
}

func TestExplainSuggestsOnlySafeShapedCommandsWithRealLevels(t *testing.T) {
	w, _ := newWorld(t)
	snap, _ := w.Sample(context.Background())
	advice, err := w.Explain(context.Background(), detector.Detect(snap, DetectorConfig()))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(advice.Summary, "demo answer") || !strings.Contains(advice.Summary, "apache2") || !strings.Contains(advice.Summary, "postgres") {
		t.Errorf("summary = %q", advice.Summary)
	}
	if len(advice.Suggestions) < 5 || len(advice.Causes) < 2 {
		t.Fatalf("advice = %+v", advice)
	}
	for _, s := range advice.Suggestions {
		if safety.HasShellSyntax(s.Command) {
			t.Errorf("%q has shell syntax; the engine would refuse it", s.Command)
		}
		if got := safety.Classify(s.Command).Level; s.Level != got {
			t.Errorf("%q: level %s, but our classifier says %s", s.Command, s.Level, got)
		}
		if _, err := w.Run(context.Background(), s.Command); err != nil && !strings.Contains(err.Error(), "failed") {
			t.Errorf("the demo cannot run its own suggestion %q: %v", s.Command, err)
		}
	}
}

func TestExplainFollowsTheWorld(t *testing.T) {
	w, _ := newWorld(t)
	run(t, w, "systemctl stop apache2.service")
	snap, _ := w.Sample(context.Background())
	advice, _ := w.Explain(context.Background(), detector.Detect(snap, DetectorConfig()))
	for _, s := range advice.Suggestions {
		if s.Command == "systemctl stop apache2.service" {
			t.Error("it should not suggest stopping apache2 again")
		}
	}
	if !strings.Contains(advice.Summary, "port 80 is free") && !strings.Contains(advice.Summary, "Port 80 is free") {
		t.Errorf("summary = %q", advice.Summary)
	}

	run(t, w, "systemctl restart nginx.service")
	run(t, w, "docker start postgres")
	snap, _ = w.Sample(context.Background())
	advice, _ = w.Explain(context.Background(), detector.Detect(snap, DetectorConfig()))
	if !strings.Contains(advice.Summary, "disk") && !strings.Contains(advice.Summary, "Disk") {
		t.Errorf("only the disk should be left: %q", advice.Summary)
	}
}

func TestExplainWithNothingToExplain(t *testing.T) {
	w, _ := newWorld(t)
	if _, err := w.Explain(context.Background(), nil); err == nil {
		t.Fatal("expected an error")
	}
}

func TestExplainHonoursCancellation(t *testing.T) {
	w, _ := newWorld(t)
	w.SetThinkTime(time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	findings := []detector.Finding{{ID: "x", Severity: detector.Warning}}
	if _, err := w.Explain(ctx, findings); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestHistoryIsAnInMemoryCopy(t *testing.T) {
	w, _ := newWorld(t)
	before, _ := w.History()
	if len(before) == 0 {
		t.Fatal("the demo history should not start empty")
	}
	if err := w.Record(audit.Entry{Command: "uptime", Decision: audit.DecisionAuto}); err != nil {
		t.Fatal(err)
	}
	after, _ := w.History()
	if len(after) != len(before)+1 || after[len(after)-1].Time.IsZero() {
		t.Fatalf("history = %d entries, want %d, with a time on the new one", len(after), len(before)+1)
	}
	after[0].Command = "tampered"
	again, _ := w.History()
	if again[0].Command == "tampered" {
		t.Error("History must return a copy")
	}
}

// The demo uses the real engine, so the approval rules in it are the real ones.
func TestTheDemoRunsThroughTheRealEngine(t *testing.T) {
	w, _ := newWorld(t)
	var asked []engine.Proposal
	approver := engine.ApproverFunc(func(_ context.Context, p engine.Proposal) (bool, error) {
		asked = append(asked, p)
		return true, nil
	})
	eng, err := engine.New(w, approver, w)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	before, _ := w.History()

	out, err := eng.Execute(ctx, "lsof -i :80", "test")
	if err != nil || !strings.Contains(out, "apache2") {
		t.Fatalf("read command: %q, %v", out, err)
	}
	if len(asked) != 0 {
		t.Fatal("a read-only command must not ask for approval")
	}

	for _, command := range []string{"systemctl stop apache2.service", "systemctl restart nginx.service"} {
		if _, err := eng.Execute(ctx, command, "test"); err != nil {
			t.Fatalf("%s: %v", command, err)
		}
	}
	if len(asked) != 2 || asked[0].Level != safety.Write {
		t.Fatalf("asked = %+v, want two write-level questions", asked)
	}
	if problems(t, w)["unit-failed:nginx.service"] {
		t.Error("nginx should be running after the approved commands")
	}

	history, _ := w.History()
	var decisions []string
	for _, e := range history[len(before):] {
		decisions = append(decisions, e.Decision)
	}
	want := "auto executed approved executed approved executed"
	if got := strings.Join(decisions, " "); got != want {
		t.Errorf("decisions = %q, want %q", got, want)
	}
}

func TestDenyingKeepsTheWorldUnchanged(t *testing.T) {
	w, _ := newWorld(t)
	eng, err := engine.New(w, engine.DenyAll, w)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Execute(context.Background(), "systemctl stop apache2.service", "test"); !errors.Is(err, engine.ErrDenied) {
		t.Fatalf("err = %v, want ErrDenied", err)
	}
	if out := run(t, w, "lsof -i :80"); !strings.Contains(out, "apache2") {
		t.Error("apache2 should still be running after a denial")
	}
}

func TestDurationAndStatusText(t *testing.T) {
	tests := map[time.Duration]string{
		72 * time.Hour:   "3 days",
		5 * time.Hour:    "5 hours",
		14 * time.Minute: "14 minutes",
		30 * time.Second: "30 seconds",
		0:                "1 seconds",
	}
	for d, want := range tests {
		if got := durationText(d); got != want {
			t.Errorf("durationText(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestTheMachineHasEverythingTheDashboardShows(t *testing.T) {
	w, _ := newWorld(t)
	snap, _ := w.Sample(context.Background())

	if len(snap.Processes) < 10 || len(snap.Filesystems) != 3 || !snap.HavePressure || snap.Network.TCP == nil || len(snap.KernelEvents) != 1 {
		t.Fatalf("snapshot is missing data: %d processes, %d filesystems, pressure %v, network %v, %d kernel events",
			len(snap.Processes), len(snap.Filesystems), snap.HavePressure, snap.Network.TCP != nil, len(snap.KernelEvents))
	}

	// The crash-looping api is a hungry process with a password in its command line.
	var api *collector.Process
	for i, p := range snap.Processes {
		if p.Name == "api" {
			api = &snap.Processes[i]
		}
	}
	if api == nil || api.CPUPercent < 20 || !strings.Contains(api.Cmdline, "s3cr3t-demo") {
		t.Errorf("api = %+v", api)
	}
}

func TestPortEightyChangesHands(t *testing.T) {
	w, _ := newWorld(t)
	owner := func() string {
		snap, _ := w.Sample(context.Background())
		for _, l := range snap.Network.Listeners {
			if l.Port == 80 {
				return l.Process
			}
		}
		return ""
	}
	if got := owner(); got != "apache2" {
		t.Fatalf("port 80 belongs to %q, want apache2", got)
	}
	run(t, w, "systemctl stop apache2.service")
	if got := owner(); got != "" {
		t.Errorf("port 80 should be free, belongs to %q", got)
	}
	run(t, w, "systemctl restart nginx.service")
	if got := owner(); got != "nginx" {
		t.Errorf("port 80 belongs to %q, want nginx", got)
	}
}

func TestPostgresIsOpenToEveryoneOnceItIsBack(t *testing.T) {
	w, _ := newWorld(t)
	listening := func() *collector.Listener {
		snap, _ := w.Sample(context.Background())
		for i, l := range snap.Network.Listeners {
			if l.Port == 5432 {
				return &snap.Network.Listeners[i]
			}
		}
		return nil
	}
	if listening() != nil {
		t.Fatal("nothing listens on 5432 while postgres is down")
	}
	run(t, w, "docker start postgres")
	if l := listening(); l == nil || !l.Exposed() {
		t.Errorf("docker publishes postgres on every interface: %+v", l)
	}
}

func TestTheExplanationCitesTheKernelAndFollowsTheFix(t *testing.T) {
	w, _ := newWorld(t)
	snap, _ := w.Sample(context.Background())
	advice, err := w.Explain(context.Background(), detector.Detect(snap, DetectorConfig()))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(advice.Summary, "out-of-memory killer killed postgres") {
		t.Errorf("the summary should cite the kernel log: %q", advice.Summary)
	}

	run(t, w, "docker start postgres")
	snap, _ = w.Sample(context.Background())
	advice, _ = w.Explain(context.Background(), detector.Detect(snap, DetectorConfig()))
	if !strings.Contains(advice.Summary, "can happen again") {
		t.Errorf("once postgres is back the risk of a repeat remains: %q", advice.Summary)
	}
	found := false
	for _, s := range advice.Suggestions {
		if s.Command == "free -m" {
			found = true
		}
	}
	if !found {
		t.Errorf("it should suggest checking memory: %+v", advice.Suggestions)
	}
}

func TestFreeIsSimulated(t *testing.T) {
	w, _ := newWorld(t)
	if out := run(t, w, "free -m"); !strings.Contains(out, "Mem:") {
		t.Errorf("output:\n%s", out)
	}
}

func TestTheDemoHasASlowTrendToo(t *testing.T) {
	w, _ := newWorld(t)
	got := w.Trends()
	if len(got) != 1 || got[0].Severity != detector.Warning || !strings.Contains(got[0].Detail, "demo data") {
		t.Errorf("trends = %+v", got)
	}
}
