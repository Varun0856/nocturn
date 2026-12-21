package agent

import (
	"context"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/detector"
	"github.com/Varun0856/nocturn/internal/store"
)

var t0 = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func snapshot() collector.Snapshot {
	return collector.Snapshot{
		System: collector.SystemStats{
			Load1: 0.5, Load5: 0.6, Load15: 0.7,
			MemTotal: 8 << 30, MemAvailable: 2 << 30,
			DiskTotal: 100 << 30, DiskFree: 40 << 30,
		},
		HavePressure: true,
		Pressure:     collector.Pressure{CPUSome: 3, MemorySome: 12, MemoryFull: 4, IOSome: 1, IOFull: 0.5},
		Filesystems: []collector.Filesystem{
			{Mount: "/", TotalBytes: 100 << 30, FreeBytes: 40 << 30, InodesTotal: 1000, InodesFree: 100},
			{Mount: "/data", TotalBytes: 500 << 30, FreeBytes: 100 << 30},
		},
		Network: collector.Network{
			Listeners: []collector.Listener{{Proto: "tcp", Port: 80}, {Proto: "tcp", Port: 22}},
			TCP:       map[string]int{"ESTABLISHED": 41, "TIME_WAIT": 3, "CLOSE_WAIT": 2},
		},
		Containers: []collector.Container{{State: "running"}, {State: "running"}, {State: "restarting"}, {State: "exited"}},
		Processes: []collector.Process{
			{PID: 1, Name: "systemd", State: "S", RSSBytes: 10 << 20},
			{PID: 10, Name: "postgres", State: "S", RSSBytes: 1 << 30, CPUPercent: 4},
			{PID: 11, Name: "postgres", State: "S", RSSBytes: 1 << 30, CPUPercent: 6},
			{PID: 20, Name: "api", State: "R", RSSBytes: 300 << 20, CPUPercent: 80},
			{PID: 99, Name: "defunct", State: "Z"},
			{PID: 98, Name: "", State: "S", RSSBytes: 1}, // no name: not tracked
		},
		Errors: map[string]error{},
	}
}

func TestMetrics(t *testing.T) {
	m := Metrics(snapshot(), 37.5, true)

	want := map[string]float64{
		"cpu.percent":           37.5,
		"mem.used_percent":      75,
		"mem.total_bytes":       8 << 30,
		"load.5":                0.6,
		"pressure.mem.some":     12,
		"pressure.mem.full":     4,
		"disk.used_percent:/":   60,
		"disk.free_bytes:/data": 100 << 30,
		"inodes.used_percent:/": 90,
		"net.tcp.established":   41,
		"net.listeners":         2,
		"containers.running":    2,
		"containers.restarting": 1,
		"proc.count":            6,
		"proc.zombies":          1,
		"proc.rss:postgres":     2 << 30, // both workers, added together
		"proc.cpu:postgres":     10,
	}
	for name, v := range want {
		if got, ok := m[name]; !ok || got != v {
			t.Errorf("%s = %v (present %v), want %v", name, got, ok, v)
		}
	}
	if _, has := m["inodes.used_percent:/data"]; has {
		t.Error("a filesystem with no inode limit has no inode reading")
	}
	for name, v := range m {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			t.Errorf("%s = %v", name, v)
		}
		if strings.ContainsAny(name, "\n\x1b") || name == "" {
			t.Errorf("odd metric name %q", name)
		}
	}
}

func TestMetricsSkipWhatIsMissing(t *testing.T) {
	m := Metrics(collector.Snapshot{Errors: map[string]error{"system": errors.New("boom")}}, 0, false)
	if len(m) != 0 {
		t.Errorf("an empty snapshot should record nothing: %v", m)
	}

	snap := snapshot()
	m = Metrics(snap, 0, false)
	if _, has := m["cpu.percent"]; has {
		t.Error("CPU that could not be measured must not be recorded as 0")
	}
}

func TestMetricsFallBackToTheSystemDiskWhenThereIsNoFilesystemList(t *testing.T) {
	snap := snapshot()
	snap.Filesystems = nil
	m := Metrics(snap, 0, true)
	if m["disk.used_percent:/"] != 60 || m["disk.free_bytes:/"] != 40<<30 {
		t.Errorf("metrics = %v", m)
	}
}

func TestMetricsLimitHowManyThingsAreTracked(t *testing.T) {
	snap := snapshot()
	snap.Processes, snap.Filesystems = nil, nil
	for i := 0; i < 30; i++ {
		snap.Processes = append(snap.Processes, collector.Process{PID: 100 + i, Name: fmt.Sprintf("p%02d", i), RSSBytes: uint64(i+1) << 20, CPUPercent: float64(i)})
		snap.Filesystems = append(snap.Filesystems, collector.Filesystem{Mount: fmt.Sprintf("/m%02d", i), TotalBytes: 100, FreeBytes: 50})
	}
	m := Metrics(snap, 0, true)

	count := func(prefix string) int {
		n := 0
		for name := range m {
			if strings.HasPrefix(name, prefix) {
				n++
			}
		}
		return n
	}
	if got := count("proc.rss:"); got != topProcesses {
		t.Errorf("%d process memory series, want %d", got, topProcesses)
	}
	if got := count("disk.used_percent:"); got != maxFilesystems {
		t.Errorf("%d filesystem series, want %d", got, maxFilesystems)
	}
	if _, ok := m["proc.rss:p29"]; !ok {
		t.Error("the biggest process must be tracked")
	}
	if _, ok := m["proc.rss:p00"]; ok {
		t.Error("the smallest process must not be tracked")
	}
}

func TestLongNamesAreCut(t *testing.T) {
	snap := snapshot()
	snap.Processes = []collector.Process{{PID: 1, Name: strings.Repeat("x", 200), RSSBytes: 1}}
	for name := range Metrics(snap, 0, true) {
		if len(name) > 200 {
			t.Errorf("metric name is %d bytes", len(name))
		}
	}
}

// ---- the loop ----------------------------------------------------------------

type harness struct {
	db       *store.Store
	clock    time.Time
	findings []detector.Finding
	logs     []string
	collects int
}

func newHarness(t *testing.T) (*harness, *Agent) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "metrics.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	h := &harness{db: db, clock: t0}
	a, err := New(Deps{
		Collect: func(context.Context) (collector.Snapshot, float64, bool) {
			h.collects++
			return snapshot(), 30, true
		},
		Store:     db,
		Findings:  func(collector.Snapshot, time.Time) []detector.Finding { return h.findings },
		Interval:  30 * time.Second,
		Retention: time.Hour,
		Now:       func() time.Time { return h.clock },
		Logf:      func(f string, args ...any) { h.logs = append(h.logs, fmt.Sprintf(f, args...)) },
		PID:       100,
		Wait:      func(ctx context.Context, _ time.Duration) bool { return ctx.Err() == nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return h, a
}

func TestNewChecksTheSettings(t *testing.T) {
	db, _ := store.Open(filepath.Join(t.TempDir(), "m.db"))
	defer db.Close()
	ok := Deps{
		Collect:  func(context.Context) (collector.Snapshot, float64, bool) { return collector.Snapshot{}, 0, false },
		Store:    db,
		Findings: func(collector.Snapshot, time.Time) []detector.Finding { return nil },
		Interval: time.Minute, Retention: 24 * time.Hour,
	}
	if _, err := New(ok); err != nil {
		t.Fatal(err)
	}

	for name, mutate := range map[string]func(*Deps){
		"no collector":   func(d *Deps) { d.Collect = nil },
		"no store":       func(d *Deps) { d.Store = nil },
		"no findings":    func(d *Deps) { d.Findings = nil },
		"too fast":       func(d *Deps) { d.Interval = time.Second },
		"too short kept": func(d *Deps) { d.Retention = time.Minute },
	} {
		d := ok
		mutate(&d)
		if _, err := New(d); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestSampleRecordsReadingsAndFindings(t *testing.T) {
	h, a := newHarness(t)
	h.findings = []detector.Finding{{ID: "disk", Severity: detector.Warning, Title: "Disk is 88% full", Detail: "x"}}

	if err := a.Sample(context.Background()); err != nil {
		t.Fatal(err)
	}
	pts, err := h.db.Series("cpu.percent", t0.Add(-time.Hour), t0.Add(time.Hour), 0)
	if err != nil || len(pts) != 1 || pts[0].V != 30 {
		t.Fatalf("cpu = %+v, %v", pts, err)
	}
	if p, ok, _ := h.db.Latest("proc.rss:postgres"); !ok || p.V != 2<<30 {
		t.Errorf("postgres = %+v, %v", p, ok)
	}

	inc, _ := h.db.Incidents(t0.Add(-time.Hour), 0)
	if len(inc) != 1 || inc[0].ID != "disk" || int(detector.Warning) != inc[0].Severity || !inc[0].Ongoing() {
		t.Errorf("incidents = %+v", inc)
	}
	if info, ok, _ := h.db.AgentInfo(); ok && !info.Heartbeat.Equal(t0) {
		t.Errorf("heartbeat = %v", info.Heartbeat)
	}

	// The problem goes away at the next sample.
	h.clock, h.findings = t0.Add(30*time.Second), nil
	if err := a.Sample(context.Background()); err != nil {
		t.Fatal(err)
	}
	inc, _ = h.db.Incidents(t0.Add(-time.Hour), 0)
	if len(inc) != 1 || inc[0].Ongoing() || !inc[0].Closed.Equal(t0.Add(30*time.Second)) {
		t.Errorf("the finding should be closed: %+v", inc)
	}
}

func TestSamplePrunesOldHistoryOncePerHour(t *testing.T) {
	h, a := newHarness(t)
	ctx := context.Background()

	a.Sample(ctx) // at t0: also sets the prune clock
	h.clock = t0.Add(30 * time.Minute)
	a.Sample(ctx)
	if pts, _ := h.db.Series("cpu.percent", t0.Add(-time.Hour), t0.Add(24*time.Hour), 0); len(pts) != 2 {
		t.Fatalf("nothing is old enough yet: %d readings", len(pts))
	}

	h.clock = t0.Add(3 * time.Hour) // retention is one hour, and an hour has passed since the last prune
	a.Sample(ctx)
	pts, _ := h.db.Series("cpu.percent", t0.Add(-time.Hour), t0.Add(24*time.Hour), 0)
	if len(pts) != 1 || !pts[0].T.Equal(t0.Add(3*time.Hour)) {
		t.Errorf("old readings should be gone: %+v", pts)
	}
	logged := strings.Join(h.logs, "\n")
	if !strings.Contains(logged, "removed ") ||
		!strings.Contains(logged, " old readings") {
		t.Errorf("expected prune log, got %q", logged)
	}

}

func TestSampleWhileStoppingRecordsNothing(t *testing.T) {
	h, a := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := a.Sample(ctx); err != nil {
		t.Fatal(err)
	}
	if st, _ := h.db.Stats(); st.Samples != 0 {
		t.Errorf("recorded %d readings while stopping", st.Samples)
	}
}

func TestSampleReportsAStoreThatFailed(t *testing.T) {
	h, a := newHarness(t)
	h.db.Close()
	if err := a.Sample(context.Background()); err == nil {
		t.Fatal("expected an error")
	}
}

func TestRunStopsCleanlyAndReleasesTheClaim(t *testing.T) {
	h, a := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	a.d.Wait = func(ctx context.Context, _ time.Duration) bool {
		if h.collects >= 3 {
			cancel() // stop after three samples
		}
		h.clock = h.clock.Add(30 * time.Second)
		return ctx.Err() == nil
	}

	if err := a.Run(ctx); err != nil {
		t.Fatalf("a normal stop must not be an error: %v", err)
	}
	if h.collects != 3 {
		t.Errorf("took %d samples, want 3", h.collects)
	}
	if st, _ := h.db.Stats(); st.Samples == 0 {
		t.Error("nothing was recorded")
	}
	if _, ok, _ := h.db.AgentInfo(); ok {
		t.Error("the agent should release its claim when it stops")
	}
	logged := strings.Join(h.logs, "\n")
	if !strings.Contains(logged, "started: recording every 30s") || !strings.Contains(logged, "stopping") {
		t.Errorf("logs: %q", logged)
	}
}

func TestRunRefusesToStartWhileAnotherAgentIsAlive(t *testing.T) {
	h, a := newHarness(t)
	if err := h.db.ClaimAgent(999, time.Minute, t0); err != nil {
		t.Fatal(err)
	}
	var running *store.AgentRunningError
	if err := a.Run(context.Background()); !errors.As(err, &running) {
		t.Fatalf("err = %v, want AgentRunningError", err)
	}
	if h.collects != 0 {
		t.Error("it must not record while another agent does")
	}
}

func TestRunGivesUpAfterRepeatedFailuresAndSaysItOnce(t *testing.T) {
	h, a := newHarness(t)
	calls := 0
	a.d.Collect = func(context.Context) (collector.Snapshot, float64, bool) {
		calls++
		if calls == 1 {
			h.db.Close() // from now on every write fails
		}
		return snapshot(), 1, true
	}
	err := a.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "giving up after 10") {
		t.Fatalf("err = %v", err)
	}
	if calls != maxFailures {
		t.Errorf("tried %d times, want %d", calls, maxFailures)
	}
	errorsLogged := 0
	for _, l := range h.logs {
		if strings.HasPrefix(l, "error:") {
			errorsLogged++
		}
	}
	if errorsLogged != 1 {
		t.Errorf("the same error was logged %d times, want once: %v", errorsLogged, h.logs)
	}
}

func TestOnSampleIsToldAboutEveryRound(t *testing.T) {
	h, a := newHarness(t)
	var got []Sample
	a.d.OnSample = func(s Sample) { got = append(got, s) }
	h.findings = []detector.Finding{{ID: "disk", Severity: detector.Warning}}

	if err := a.Sample(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Err != nil || got[0].Metrics["cpu.percent"] != 30 || len(got[0].Findings) != 1 || !got[0].Time.Equal(t0) {
		t.Fatalf("got %+v", got)
	}

	h.db.Close()
	if err := a.Sample(context.Background()); err == nil {
		t.Fatal("expected a failure")
	}
	if len(got) != 2 || got[1].Err == nil {
		t.Errorf("a failed round should be reported with its error: %+v", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a.Sample(ctx)
	if len(got) != 2 {
		t.Error("a round cut short by stopping should not be reported")
	}
}
