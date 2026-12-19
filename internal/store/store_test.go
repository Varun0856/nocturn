package store

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func newStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sub", "metrics.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, path
}

func TestAppendAndSeries(t *testing.T) {
	s, _ := newStore(t)
	for i := 0; i < 3; i++ {
		if err := s.Append(t0.Add(time.Duration(i)*time.Minute), map[string]float64{"cpu.percent": float64(10 * (i + 1))}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.Series("cpu.percent", t0, t0.Add(time.Hour), 0)
	if err != nil || len(got) != 3 {
		t.Fatalf("got %d points, %v", len(got), err)
	}
	for i, p := range got {
		if !p.T.Equal(t0.Add(time.Duration(i)*time.Minute)) || p.V != float64(10*(i+1)) {
			t.Errorf("point %d = %+v", i, p)
		}
	}
}

func TestSeriesRangeIsHalfOpen(t *testing.T) {
	s, _ := newStore(t)
	for i := 0; i < 5; i++ {
		s.Append(t0.Add(time.Duration(i)*time.Minute), map[string]float64{"x": float64(i)})
	}
	got, _ := s.Series("x", t0.Add(time.Minute), t0.Add(3*time.Minute), 0)
	if len(got) != 2 || got[0].V != 1 || got[1].V != 2 {
		t.Errorf("got %+v, want readings 1 and 2 (the end is excluded)", got)
	}
}

func TestSeriesAveragesIntoBuckets(t *testing.T) {
	s, _ := newStore(t)
	for i := 0; i < 30; i++ { // every 10 seconds for 5 minutes, values 0..29
		s.Append(t0.Add(time.Duration(i)*10*time.Second), map[string]float64{"x": float64(i)})
	}
	got, err := s.Series("x", t0, t0.Add(5*time.Minute), time.Minute)
	if err != nil || len(got) != 5 {
		t.Fatalf("got %d buckets, %v", len(got), err)
	}
	if got[0].V != 2.5 || got[4].V != 26.5 {
		t.Errorf("first bucket %v (want 2.5), last %v (want 26.5)", got[0].V, got[4].V)
	}
	if !got[1].T.Equal(t0.Add(time.Minute)) {
		t.Errorf("bucket times should be the start of each minute, got %v", got[1].T)
	}
}

func TestUnknownMetricHasNoReadings(t *testing.T) {
	s, _ := newStore(t)
	got, err := s.Series("nothing", t0, t0.Add(time.Hour), 0)
	if err != nil || len(got) != 0 {
		t.Fatalf("got %v, %v", got, err)
	}
	if _, ok, err := s.Latest("nothing"); ok || err != nil {
		t.Errorf("Latest = %v, %v", ok, err)
	}
}

func TestReadingsThatAreNotNumbersAreSkipped(t *testing.T) {
	s, _ := newStore(t)
	if err := s.Append(t0, map[string]float64{"a": math.NaN(), "b": 1, "c": math.Inf(1)}); err != nil {
		t.Fatal(err)
	}
	names, _ := s.Names("")
	if len(names) != 1 || names[0] != "b" {
		t.Errorf("names = %v", names)
	}
}

func TestTheSameSecondIsReplaced(t *testing.T) {
	s, _ := newStore(t)
	s.Append(t0, map[string]float64{"x": 1})
	s.Append(t0, map[string]float64{"x": 2})
	got, _ := s.Series("x", t0.Add(-time.Hour), t0.Add(time.Hour), 0)
	if len(got) != 1 || got[0].V != 2 {
		t.Errorf("got %+v", got)
	}
}

func TestLatest(t *testing.T) {
	s, _ := newStore(t)
	s.Append(t0, map[string]float64{"x": 1})
	s.Append(t0.Add(time.Hour), map[string]float64{"x": 7})
	p, ok, err := s.Latest("x")
	if err != nil || !ok || p.V != 7 || !p.T.Equal(t0.Add(time.Hour)) {
		t.Errorf("Latest = %+v, %v, %v", p, ok, err)
	}
}

func TestNamesMatchPrefixesLiterally(t *testing.T) {
	s, _ := newStore(t)
	s.Append(t0, map[string]float64{"proc.rss:a_b": 1, "proc.rss:axb": 1, "proc%x": 1, "cpu.percent": 1})

	got, _ := s.Names("proc.rss:a_")
	if len(got) != 1 || got[0] != "proc.rss:a_b" {
		t.Errorf("an underscore in the prefix is not a wildcard: %v", got)
	}
	got, _ = s.Names("proc%")
	if len(got) != 1 || got[0] != "proc%x" {
		t.Errorf("a percent sign in the prefix is not a wildcard: %v", got)
	}
	if got, _ = s.Names(""); len(got) != 4 {
		t.Errorf("all names: %v", got)
	}
}

func TestInvalidMetricNames(t *testing.T) {
	s, _ := newStore(t)
	if err := s.Append(t0, map[string]float64{"": 1}); err == nil {
		t.Error("an empty name should be refused")
	}
	if err := s.Append(t0, map[string]float64{strings.Repeat("x", 300): 1}); err == nil {
		t.Error("a very long name should be refused")
	}
	if names, _ := s.Names(""); len(names) != 0 {
		t.Errorf("a refused batch must leave nothing behind: %v", names)
	}
}

func TestPrune(t *testing.T) {
	s, _ := newStore(t)
	s.Append(t0.Add(-48*time.Hour), map[string]float64{"old.only": 1, "both": 1})
	s.Append(t0, map[string]float64{"both": 2})

	removed, err := s.Prune(t0.Add(-24 * time.Hour))
	if err != nil || removed != 2 {
		t.Fatalf("removed %d, %v; want 2", removed, err)
	}
	names, _ := s.Names("")
	if len(names) != 1 || names[0] != "both" {
		t.Errorf("a metric with no readings left should disappear: %v", names)
	}

	// Metric ids were forgotten, so writing again must still work.
	if err := s.Append(t0.Add(time.Minute), map[string]float64{"old.only": 5, "both": 3}); err != nil {
		t.Fatalf("Append after Prune: %v", err)
	}
	got, _ := s.Series("old.only", t0, t0.Add(time.Hour), 0)
	if len(got) != 1 || got[0].V != 5 {
		t.Errorf("got %+v", got)
	}
}

func TestStats(t *testing.T) {
	s, _ := newStore(t)
	if st, err := s.Stats(); err != nil || st.Samples != 0 || !st.Oldest.IsZero() {
		t.Fatalf("empty stats = %+v, %v", st, err)
	}
	s.Append(t0, map[string]float64{"a": 1, "b": 1})
	s.Append(t0.Add(time.Hour), map[string]float64{"a": 2})
	st, err := s.Stats()
	if err != nil || st.Samples != 3 || st.Metrics != 2 || !st.Oldest.Equal(t0) || !st.Newest.Equal(t0.Add(time.Hour)) {
		t.Errorf("stats = %+v, %v", st, err)
	}
}

func TestFindingLifecycle(t *testing.T) {
	s, _ := newStore(t)
	nginx := FindingInput{ID: "unit-failed:nginx.service", Severity: 2, Title: "Service nginx.service has failed", Detail: "web server"}
	disk := FindingInput{ID: "disk", Severity: 1, Title: "Disk is 88% full"}

	s.ObserveFindings(t0, []FindingInput{nginx, nginx}) // a repeat in one round is one finding
	s.ObserveFindings(t0.Add(time.Minute), []FindingInput{nginx, disk})
	got, err := s.Incidents(t0.Add(-time.Hour), 0)
	if err != nil || len(got) != 2 {
		t.Fatalf("got %d records, %v", len(got), err)
	}
	if got[0].ID != "disk" || !got[0].Ongoing() || !got[0].FirstSeen.Equal(t0.Add(time.Minute)) {
		t.Errorf("newest first: %+v", got[0])
	}
	if got[1].ID != nginx.ID || !got[1].FirstSeen.Equal(t0) || !got[1].LastSeen.Equal(t0.Add(time.Minute)) {
		t.Errorf("nginx = %+v", got[1])
	}

	// nginx recovers and the disk gets worse.
	disk.Severity, disk.Title = 2, "Disk is 97% full"
	s.ObserveFindings(t0.Add(2*time.Minute), []FindingInput{disk})
	got, _ = s.Incidents(t0.Add(-time.Hour), 0)
	var nginxRec, diskRec FindingRecord
	for _, r := range got {
		if r.ID == nginx.ID {
			nginxRec = r
		} else {
			diskRec = r
		}
	}
	if nginxRec.Ongoing() || !nginxRec.Closed.Equal(t0.Add(2*time.Minute)) {
		t.Errorf("nginx should be closed: %+v", nginxRec)
	}
	if !diskRec.Ongoing() || diskRec.Severity != 2 || diskRec.Title != "Disk is 97% full" {
		t.Errorf("an ongoing finding should be updated in place: %+v", diskRec)
	}

	// It comes back: that is a new incident, not a reopened one.
	s.ObserveFindings(t0.Add(time.Hour), []FindingInput{nginx, disk})
	got, _ = s.Incidents(t0.Add(-time.Hour), 0)
	count := 0
	for _, r := range got {
		if r.ID == nginx.ID {
			count++
		}
	}
	if count != 2 {
		t.Errorf("nginx has %d records, want 2 separate incidents", count)
	}
}

func TestIncidentsSinceAndLimit(t *testing.T) {
	s, _ := newStore(t)
	s.ObserveFindings(t0.Add(-72*time.Hour), []FindingInput{{ID: "old", Severity: 1, Title: "old"}})
	s.ObserveFindings(t0.Add(-71*time.Hour), nil) // closed long ago
	s.ObserveFindings(t0.Add(-70*time.Hour), []FindingInput{{ID: "stuck", Severity: 1, Title: "stuck"}})
	s.ObserveFindings(t0, []FindingInput{{ID: "stuck", Severity: 1, Title: "stuck"}, {ID: "new", Severity: 1, Title: "new"}})

	got, _ := s.Incidents(t0.Add(-24*time.Hour), 0)
	ids := map[string]bool{}
	for _, r := range got {
		ids[r.ID] = true
	}
	if ids["old"] || !ids["new"] || !ids["stuck"] {
		t.Errorf("since a day ago: want new and the still-ongoing stuck, not old: %v", ids)
	}
	if got, _ := s.Incidents(t0.Add(-100*time.Hour), 1); len(got) != 1 {
		t.Errorf("limit 1 gave %d", len(got))
	}
}

func TestPruneDropsOldClosedFindingsButKeepsOngoingOnes(t *testing.T) {
	s, _ := newStore(t)
	s.ObserveFindings(t0.Add(-72*time.Hour), []FindingInput{{ID: "gone", Severity: 1, Title: "gone"}, {ID: "stays", Severity: 1, Title: "stays"}})
	s.ObserveFindings(t0.Add(-71*time.Hour), []FindingInput{{ID: "stays", Severity: 1, Title: "stays"}})
	s.Prune(t0.Add(-24 * time.Hour))
	got, _ := s.Incidents(t0.Add(-1000*time.Hour), 0)
	if len(got) != 1 || got[0].ID != "stays" {
		t.Errorf("got %+v", got)
	}
}

func TestAgentClaim(t *testing.T) {
	s, _ := newStore(t)
	interval := 30 * time.Second

	if err := s.ClaimAgent(100, interval, t0); err != nil {
		t.Fatal(err)
	}
	if err := s.ClaimAgent(100, interval, t0.Add(time.Second)); err != nil {
		t.Errorf("the same process may claim again: %v", err)
	}

	var running *AgentRunningError
	if err := s.ClaimAgent(200, interval, t0.Add(10*time.Second)); !errors.As(err, &running) || running.Info.PID != 100 {
		t.Fatalf("a second agent must be refused while the first is alive: %v", err)
	}

	// After a long silence the first agent is considered dead.
	if err := s.ClaimAgent(200, interval, t0.Add(10*time.Minute)); err != nil {
		t.Errorf("a stale agent should be replaced: %v", err)
	}
	info, ok, err := s.AgentInfo()
	if err != nil || !ok || info.PID != 200 || info.Interval != interval {
		t.Errorf("AgentInfo = %+v, %v, %v", info, ok, err)
	}
}

func TestAgentHeartbeatKeepsItAlive(t *testing.T) {
	s, _ := newStore(t)
	s.ClaimAgent(100, 30*time.Second, t0)
	s.Heartbeat(t0.Add(5 * time.Minute))

	info, _, _ := s.AgentInfo()
	if !info.Heartbeat.Equal(t0.Add(5*time.Minute)) || !info.Alive(t0.Add(5*time.Minute+20*time.Second)) {
		t.Errorf("info = %+v", info)
	}
	if info.Alive(t0.Add(10 * time.Minute)) {
		t.Error("five silent minutes is not alive")
	}
	if err := s.ClaimAgent(200, 30*time.Second, t0.Add(5*time.Minute+10*time.Second)); err == nil {
		t.Error("a heartbeat should have kept the claim")
	}
}

func TestReleaseAgent(t *testing.T) {
	s, _ := newStore(t)
	s.ClaimAgent(100, time.Minute, t0)
	s.ReleaseAgent(999) // someone else's registration: nothing happens
	if _, ok, _ := s.AgentInfo(); !ok {
		t.Fatal("releasing another pid must not remove the claim")
	}
	s.ReleaseAgent(100)
	if _, ok, _ := s.AgentInfo(); ok {
		t.Error("the claim should be gone")
	}
	if err := s.ClaimAgent(200, time.Minute, t0.Add(time.Second)); err != nil {
		t.Errorf("after a clean release another agent may start at once: %v", err)
	}
}

func TestOpenExisting(t *testing.T) {
	dir := t.TempDir()
	if _, err := OpenExisting(filepath.Join(dir, "none.db")); !errors.Is(err, ErrNotFound) {
		t.Errorf("a missing file: %v", err)
	}

	empty := filepath.Join(dir, "empty.db")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenExisting(empty); !errors.Is(err, ErrNotFound) {
		t.Errorf("a file the agent never set up should count as no history: %v", err)
	}

	s, path := newStore(t)
	s.Append(t0, map[string]float64{"x": 1})
	r, err := OpenExisting(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if got, _ := r.Series("x", t0.Add(-time.Hour), t0.Add(time.Hour), 0); len(got) != 1 {
		t.Errorf("a reader should see what the writer wrote: %v", got)
	}
}

func TestAReaderAndAWriterWorkTogether(t *testing.T) {
	w, path := newStore(t)
	r, err := OpenExisting(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	done := make(chan error, 1)
	go func() {
		for i := 0; i < 50; i++ {
			if err := w.Append(t0.Add(time.Duration(i)*time.Second), map[string]float64{"x": float64(i)}); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for i := 0; i < 50; i++ {
		if _, err := r.Series("x", t0.Add(-time.Hour), t0.Add(time.Hour), 0); err != nil {
			t.Fatalf("read while writing: %v", err)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestANewerSchemaIsRefused(t *testing.T) {
	s, path := newStore(t)
	if _, err := s.db.Exec("PRAGMA user_version = 99"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "newer nocturn") {
		t.Fatalf("err = %v", err)
	}
}

func TestTheFileIsPrivate(t *testing.T) {
	_, path := newStore(t)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Errorf("history file mode = %v; it should not be readable by others", info.Mode().Perm())
	}
}

func TestPathsWithAwkwardCharacters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "with space & ?question", "metrics.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	if err := s.Append(t0, map[string]float64{"x": 1}); err != nil {
		t.Fatal(err)
	}
	if !Exists(path) {
		t.Errorf("the database should be at %s", path)
	}
}
