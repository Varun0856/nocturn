package investigate

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/demo"
	"github.com/Varun0856/nocturn/internal/detector"
	"github.com/Varun0856/nocturn/internal/safety"
)

func world() (*demo.World, time.Time) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	return demo.New(func() time.Time { return now }), now
}

// demoInput is the pretend server as the real code would see it: findings
// from the detector and logs for the findings that have a source.
func demoInput(w *demo.World, now time.Time) Input {
	ctx := context.Background()
	snap, _ := w.Sample(ctx)
	findings := detector.Detect(snap, demo.DetectorConfig())
	logs := map[string]string{}
	for _, f := range findings {
		if f.Logs != nil {
			logs[f.ID], _ = w.Logs(ctx, *f.Logs, 50)
		}
	}
	return Input{Snapshot: snap, Findings: findings, Logs: logs, Now: now}
}

func with(hyps []Hypothesis, causePart string) (Hypothesis, bool) {
	for _, h := range hyps {
		if strings.Contains(h.Cause, causePart) {
			return h, true
		}
	}
	return Hypothesis{}, false
}

func sources(h Hypothesis) []string {
	var s []string
	for _, e := range h.Evidence {
		if !slices.Contains(s, e.Source) {
			s = append(s, e.Source)
		}
	}
	return s
}

func TestTheOOMKillIsExplainedWithAFix(t *testing.T) {
	w, now := world()
	h, ok := with(Run(demoInput(w, now)), "the kernel killed postgres")
	if !ok {
		t.Fatal("no hypothesis about the OOM kill")
	}
	for _, id := range []string{"kernel-oom:postgres", "container-exited:postgres"} {
		if !slices.Contains(h.Explains, id) {
			t.Errorf("it should explain %s: %v", id, h.Explains)
		}
	}
	if s := sources(h); !slices.Contains(s, SrcKernel) || !slices.Contains(s, SrcService) {
		t.Errorf("sources = %v", s)
	}
	if h.Confidence != "medium" {
		t.Errorf("two independent sources is medium, got %s", h.Confidence)
	}
	if !strings.Contains(strings.Join(h.Missing, " "), "no history") {
		t.Errorf("it should say it could not check the timeline: %v", h.Missing)
	}
	if len(h.Plans) != 1 || h.Plans[0].Command != "docker start postgres" || h.Plans[0].Level != safety.Write {
		t.Fatalf("plans = %+v", h.Plans)
	}
}

func TestHistoryAddsTheTimelineAndRaisesConfidence(t *testing.T) {
	w, now := world()
	in := demoInput(w, now)
	in.HaveHistory = true
	in.Incidents = []Incident{
		{ID: "container-restarting:api", First: now.Add(-12 * time.Minute)}, // two minutes after the kill
		{ID: "unit-failed:nginx.service", First: now.Add(-3 * time.Hour)},   // long before it
	}
	h, _ := with(Run(in), "the kernel killed postgres")

	if h.Confidence != "high" {
		t.Errorf("confidence = %s", h.Confidence)
	}
	if !slices.Equal(h.Possibly, []string{"container-restarting:api"}) {
		t.Errorf("possibly = %v (only what failed soon after the kill)", h.Possibly)
	}
	found := false
	for _, e := range h.Evidence {
		if e.Source == SrcHistory && strings.Contains(e.Text, "2 minutes after the kill") {
			found = true
		}
	}
	if !found {
		t.Errorf("evidence = %+v", h.Evidence)
	}
	if strings.Contains(strings.Join(h.Missing, " "), "no history") {
		t.Error("with history there is nothing missing about timing")
	}
}

func TestAPortConflictIsFoundAndFixedInOrder(t *testing.T) {
	w, now := world()
	h, ok := with(Run(demoInput(w, now)), "apache2 (pid 912) is already listening on port 80")
	if !ok {
		t.Fatal("no port conflict hypothesis")
	}
	var cmds []string
	for _, p := range h.Plans {
		cmds = append(cmds, p.Command)
	}
	if want := []string{"systemctl stop apache2.service", "systemctl restart nginx.service"}; !slices.Equal(cmds, want) {
		t.Errorf("plans = %v, want %v (free the port first)", cmds, want)
	}
	if !slices.Contains(h.Checks, "lsof -i :80") {
		t.Errorf("checks = %v", h.Checks)
	}
	s := sources(h)
	for _, want := range []string{SrcLogs, SrcNetwork, SrcService} {
		if !slices.Contains(s, want) {
			t.Errorf("sources = %v, missing %s", s, want)
		}
	}
	if h.Confidence != "high" {
		t.Errorf("confidence = %s", h.Confidence)
	}
}

func TestACrashLoopNamesWhatItDependsOn(t *testing.T) {
	w, now := world()
	h, ok := with(Run(demoInput(w, now)), "api keeps crashing because postgres")
	if !ok {
		t.Fatal("no crash loop hypothesis")
	}
	if !slices.Contains(h.Explains, "container-restarting:api") || !slices.Contains(h.Explains, "container-exited:postgres") {
		t.Errorf("explains = %v", h.Explains)
	}
	s := sources(h)
	if !slices.Contains(s, SrcLogs) || !slices.Contains(s, SrcProcess) {
		t.Errorf("sources = %v", s)
	}
	if len(h.Plans) != 1 || h.Plans[0].Command != "docker start postgres" {
		t.Errorf("plans = %+v", h.Plans)
	}
}

func TestWhatNothingExplainsIsReported(t *testing.T) {
	w, now := world()
	in := demoInput(w, now)
	rest := Unexplained(in.Findings, Run(in))
	var ids []string
	for _, f := range rest {
		ids = append(ids, f.ID)
	}
	if !slices.Contains(ids, "disk") {
		t.Errorf("an 88%% disk is not a cause of anything yet, so it should be unexplained: %v", ids)
	}
	for _, id := range []string{"kernel-oom:postgres", "container-restarting:api", "unit-failed:nginx.service"} {
		if slices.Contains(ids, id) {
			t.Errorf("%s should be explained", id)
		}
	}
}

func TestAfterTheFixesNoFixesAreOffered(t *testing.T) {
	w, now := world()
	ctx := context.Background()
	for _, c := range []string{"systemctl stop apache2.service", "systemctl restart nginx.service", "docker start postgres"} {
		if _, err := w.Run(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	hyps := Run(demoInput(w, now))
	if _, ok := with(hyps, "port 80"); ok {
		t.Error("the port conflict is over")
	}
	h, ok := with(hyps, "the kernel killed postgres")
	if !ok || len(h.Plans) != 0 {
		t.Errorf("the kernel log still remembers the kill, but postgres is running, so there is nothing to start: %+v", h.Plans)
	}
}

func TestEvidenceIsNumberedAndPlansPointAtIt(t *testing.T) {
	w, now := world()
	hyps := Run(demoInput(w, now))
	seen := map[string]bool{}
	n := 0
	for _, h := range hyps {
		var ids []string
		for _, e := range h.Evidence {
			n++
			if e.ID == "" || seen[e.ID] {
				t.Errorf("evidence id %q is empty or repeated", e.ID)
			}
			seen[e.ID] = true
			ids = append(ids, e.ID)
		}
		for _, p := range h.Plans {
			if !slices.Equal(p.Evidence, ids) {
				t.Errorf("plan %q cites %v, want %v", p.Command, p.Evidence, ids)
			}
		}
	}
	if n == 0 || !seen["E1"] {
		t.Errorf("evidence ids should start at E1 (%d pieces)", n)
	}
}

func TestMostConvincingFirst(t *testing.T) {
	w, now := world()
	in := demoInput(w, now)
	in.HaveHistory = true
	in.Incidents = []Incident{{ID: "container-restarting:api", First: now.Add(-12 * time.Minute)}}
	last := 4
	for _, h := range Run(in) {
		if r := rank(h.Confidence); r > last {
			t.Errorf("hypotheses are not ordered by confidence: %s after a lower one", h.Confidence)
		} else {
			last = r
		}
	}
}

func TestNothingToInvestigate(t *testing.T) {
	if got := Run(Input{}); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
	f := []detector.Finding{{ID: "x"}}
	if got := Unexplained(f, nil); len(got) != 1 {
		t.Errorf("got %+v", got)
	}
}

func TestAFullDisk(t *testing.T) {
	crit := detector.Finding{ID: "disk", Severity: detector.Critical, Title: "Disk is 99% full"}
	app := detector.Finding{ID: "unit-failed:app.service", Severity: detector.Critical}

	h, ok := with(Run(Input{
		Findings: []detector.Finding{crit, app},
		Logs:     map[string]string{"unit-failed:app.service": "app: write failed: No space left on device\n"},
	}), "writes are failing")
	if !ok || !slices.Contains(h.Explains, "disk") || !slices.Contains(h.Explains, "unit-failed:app.service") || !slices.Contains(h.Checks, "df -h") {
		t.Errorf("hypothesis = %+v", h)
	}

	if h, ok = with(Run(Input{Findings: []detector.Finding{crit}}), "nearly full"); !ok || len(h.Plans) != 0 {
		t.Errorf("a critical disk alone is still worth a hypothesis, but never a fix: %+v", h)
	}
	warn := detector.Finding{ID: "disk", Severity: detector.Warning}
	if got := Run(Input{Findings: []detector.Finding{warn}}); len(got) != 0 {
		t.Errorf("a warning with no failing writes is not a cause: %+v", got)
	}
}

func TestThePolicyStopsAnUnsafeFixButKeepsTheRest(t *testing.T) {
	in := Input{
		Snapshot: collector.Snapshot{
			Units:   []collector.Unit{{Name: "app.service", Active: "failed"}, {Name: "sshd.service", Active: "active"}},
			Network: collector.Network{Listeners: []collector.Listener{{Proto: "tcp", Address: "0.0.0.0", Port: 22, PID: 7, Process: "sshd"}}},
		},
		Findings: []detector.Finding{{ID: "unit-failed:app.service", Severity: detector.Critical}},
		Logs:     map[string]string{"unit-failed:app.service": "app: bind() to 0.0.0.0:22 failed (98: Address already in use)\n"},
	}
	h, ok := with(Run(in), "sshd (pid 7) is already listening on port 22")
	if !ok {
		t.Fatal("no hypothesis")
	}
	for _, p := range h.Plans {
		if strings.Contains(p.Command, "sshd") {
			t.Errorf("a plan to stop sshd must never be offered: %+v", p)
		}
	}
	if !strings.Contains(strings.Join(h.Missing, " "), "No automatic fix is offered") || !strings.Contains(strings.Join(h.Missing, " "), "protected") {
		t.Errorf("it should say why: %v", h.Missing)
	}
}

func TestMemoryPressureNamesTheBiggestProgram(t *testing.T) {
	in := Input{
		Snapshot: collector.Snapshot{
			System: collector.SystemStats{MemTotal: 8 << 30},
			Processes: []collector.Process{
				{PID: 1, Name: "small", RSSBytes: 100 << 20},
				{PID: 2, Name: "java", RSSBytes: 5 << 30},
			},
		},
		Findings: []detector.Finding{{ID: "pressure-memory", Severity: detector.Warning, Title: "Memory pressure"}},
	}
	h, ok := with(Run(in), "the biggest user is java")
	if !ok || !slices.Contains(h.Checks, "free -m") || !slices.Contains(sources(h), SrcProcess) {
		t.Errorf("hypothesis = %+v", h)
	}
}
