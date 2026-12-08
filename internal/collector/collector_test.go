package collector

import (
	"context"
	"errors"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Varun0856/nocturn/internal/safety"
)

func near(a, b float64) bool { return math.Abs(a-b) < 0.001 }

// ---- system ----------------------------------------------------------------

func fakeSystemProc(t *testing.T, files map[string]string) *SystemCollector {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return &SystemCollector{ProcDir: dir, DiskPath: dir}
}

var healthyProc = map[string]string{
	"loadavg": "0.52 0.58 0.59 1/467 12345\n",
	"meminfo": "MemTotal:       16000000 kB\nMemFree:          100000 kB\nMemAvailable:    4000000 kB\n",
	"uptime":  "3600.50 100.00\n",
	"stat":    "cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 50 0 50 350 50 0 0 0 0 0\n",
}

func TestSystemCollect(t *testing.T) {
	st, err := fakeSystemProc(t, healthyProc).Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if !near(st.Load1, 0.52) || !near(st.Load5, 0.58) || !near(st.Load15, 0.59) {
		t.Errorf("load = %v %v %v", st.Load1, st.Load5, st.Load15)
	}
	if st.MemTotal != 16000000*1024 || st.MemAvailable != 4000000*1024 {
		t.Errorf("mem = %d / %d", st.MemAvailable, st.MemTotal)
	}
	if !near(st.MemUsedPercent(), 75) {
		t.Errorf("MemUsedPercent = %v, want 75", st.MemUsedPercent())
	}
	if st.Uptime != 3600500*time.Millisecond {
		t.Errorf("Uptime = %v", st.Uptime)
	}
	if st.DiskTotal == 0 || st.DiskUsedPercent() < 0 || st.DiskUsedPercent() > 100 {
		t.Errorf("disk = total %d, used %v%%", st.DiskTotal, st.DiskUsedPercent())
	}
}

func TestSystemCollectErrors(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
	}{
		{"missing file", map[string]string{"loadavg": healthyProc["loadavg"]}},
		{"bad loadavg", map[string]string{"loadavg": "x y z", "meminfo": healthyProc["meminfo"], "uptime": healthyProc["uptime"]}},
		{"short loadavg", map[string]string{"loadavg": "0.1", "meminfo": healthyProc["meminfo"], "uptime": healthyProc["uptime"]}},
		{"meminfo without MemAvailable", map[string]string{"loadavg": healthyProc["loadavg"], "meminfo": "MemTotal: 1 kB\n", "uptime": healthyProc["uptime"]}},
		{"bad uptime", map[string]string{"loadavg": healthyProc["loadavg"], "meminfo": healthyProc["meminfo"], "uptime": "soon"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := fakeSystemProc(t, tt.files).Collect(context.Background()); err == nil {
				t.Error("expected an error")
			}
		})
	}
}

func TestCPUSampleAndPercent(t *testing.T) {
	s, err := fakeSystemProc(t, healthyProc).CPUSample()
	if err != nil {
		t.Fatal(err)
	}
	// user100 + nice0 + system100 + idle700 + iowait100 = 1000; idle+iowait = 800
	if s.Total != 1000 || s.Idle != 800 {
		t.Errorf("sample = %+v, want {Idle:800 Total:1000}", s)
	}
}

func TestCPUPercent(t *testing.T) {
	tests := []struct {
		name      string
		prev, cur CPUSample
		want      float64
	}{
		{"half busy", CPUSample{100, 200}, CPUSample{150, 300}, 50},
		{"fully idle", CPUSample{0, 0}, CPUSample{100, 100}, 0},
		{"fully busy", CPUSample{0, 0}, CPUSample{0, 100}, 100},
		{"no time passed", CPUSample{10, 20}, CPUSample{10, 20}, 0},
		{"counters reset", CPUSample{500, 900}, CPUSample{1, 10}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := CPUPercent(tt.prev, tt.cur); !near(got, tt.want) {
				t.Errorf("CPUPercent = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPercentHelpersHandleZero(t *testing.T) {
	var s SystemStats
	if s.MemUsedPercent() != 0 || s.DiskUsedPercent() != 0 {
		t.Error("zero totals must give 0%, not NaN or a panic")
	}
}

// ---- docker ----------------------------------------------------------------

// startDockerSocket serves handler on a unix socket, like the Docker daemon.
func startDockerSocket(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ns") // short path: unix sockets have a length limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return sock
}

const dockerJSON = `[
 {"Id":"abcdef1234567890abcdef","Names":["/api"],"Image":"nginx:1","State":"running","Status":"Up 2 hours"},
 {"Id":"short","Names":[],"Image":"redis","State":"exited","Status":"Exited (1) 3 minutes ago"}
]`

func TestDockerCollect(t *testing.T) {
	sock := startDockerSocket(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/containers/json" || r.URL.Query().Get("all") != "1" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
		}
		w.Write([]byte(dockerJSON))
	})
	got, err := NewDockerCollector(sock).Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d containers, want 2", len(got))
	}
	want := Container{ID: "abcdef123456", Name: "api", Image: "nginx:1", State: "running", Status: "Up 2 hours"}
	if got[0] != want {
		t.Errorf("first = %+v, want %+v", got[0], want)
	}
	if got[1].Name != "" || got[1].State != "exited" {
		t.Errorf("second = %+v", got[1])
	}
}

func TestDockerSocketMissingIsUnavailable(t *testing.T) {
	_, err := NewDockerCollector(filepath.Join(t.TempDir(), "nope.sock")).Collect(context.Background())
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("error = %v, want ErrUnavailable", err)
	}
}

func TestDockerBadResponses(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{"server error", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "boom", 500) }},
		{"not json", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>")) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sock := startDockerSocket(t, tt.handler)
			if _, err := NewDockerCollector(sock).Collect(context.Background()); err == nil {
				t.Error("expected an error")
			}
		})
	}
}

// ---- systemd ---------------------------------------------------------------

const systemctlOutput = `nginx.service      loaded active   running A high performance web server
cron.service       loaded active   running Regular background program processing daemon
● broken.service   loaded failed   failed  A service that is broken
* old.service      not-found inactive dead old.service

`

func TestSystemdCollect(t *testing.T) {
	r := &FakeRunner{Outputs: map[string]string{listUnitsCmd: systemctlOutput}}
	units, err := NewSystemdCollector(r).Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(units) != 4 {
		t.Fatalf("got %d units, want 4: %+v", len(units), units)
	}
	want := Unit{Name: "nginx.service", Load: "loaded", Active: "active", Sub: "running", Description: "A high performance web server"}
	if units[0] != want {
		t.Errorf("first = %+v, want %+v", units[0], want)
	}
	if units[2].Name != "broken.service" || units[2].Active != "failed" {
		t.Errorf("bullet-marked unit not parsed: %+v", units[2])
	}
	if units[3].Name != "old.service" {
		t.Errorf("star-marked unit not parsed: %+v", units[3])
	}
}

func TestSystemdErrors(t *testing.T) {
	t.Run("systemctl missing is unavailable", func(t *testing.T) {
		r := &FakeRunner{Errors: map[string]error{listUnitsCmd: exec.ErrNotFound}}
		_, err := NewSystemdCollector(r).Collect(context.Background())
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("error = %v, want ErrUnavailable", err)
		}
	})
	t.Run("systemctl present but systemd not running is unavailable", func(t *testing.T) {
		notBooted := errors.New(`run "systemctl ...": exit status 1: System has not been booted with systemd as init system (PID 1). Can't operate.`)
		r := &FakeRunner{Errors: map[string]error{listUnitsCmd: notBooted}}
		_, err := NewSystemdCollector(r).Collect(context.Background())
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("error = %v, want ErrUnavailable", err)
		}
	})
	t.Run("other errors are passed on", func(t *testing.T) {
		boom := errors.New("boom")
		r := &FakeRunner{Errors: map[string]error{listUnitsCmd: boom}}
		_, err := NewSystemdCollector(r).Collect(context.Background())
		if !errors.Is(err, boom) || errors.Is(err, ErrUnavailable) {
			t.Fatalf("error = %v", err)
		}
	})
}

// The command the collector sends must pass the safety classifier as Read,
// otherwise SafeRunner would refuse it in production.
func TestSystemdCommandIsReadOnly(t *testing.T) {
	if res := safety.Classify(listUnitsCmd); res.Level != safety.Read {
		t.Errorf("%q classifies as %s (%s), want read", listUnitsCmd, res.Level, res.Reason)
	}
}

// Compile-time checks: both runners satisfy Runner, and the real collectors
// satisfy the Snapshot's source interfaces.
var (
	_ Runner          = SafeRunner{}
	_ Runner          = (*FakeRunner)(nil)
	_ SystemSource    = (*SystemCollector)(nil)
	_ ContainerSource = (*DockerCollector)(nil)
	_ UnitSource      = (*SystemdCollector)(nil)
)

// ---- snapshot --------------------------------------------------------------

type fakeSystem struct {
	stats SystemStats
	err   error
}

func (f fakeSystem) Collect(context.Context) (SystemStats, error) { return f.stats, f.err }

type fakeContainers struct {
	list []Container
	err  error
}

func (f fakeContainers) Collect(context.Context) ([]Container, error) { return f.list, f.err }

type fakeUnits struct {
	list []Unit
	err  error
}

func (f fakeUnits) Collect(context.Context) ([]Unit, error) { return f.list, f.err }

func TestSnapshotOneSourceFailing(t *testing.T) {
	c := &Collectors{
		System:     fakeSystem{stats: SystemStats{Load1: 1.5}},
		Containers: fakeContainers{err: ErrUnavailable},
		Units:      fakeUnits{list: []Unit{{Name: "nginx.service"}}},
	}
	snap := c.Collect(context.Background())

	if snap.System.Load1 != 1.5 || len(snap.Units) != 1 {
		t.Errorf("working sources lost their data: %+v", snap)
	}
	if !errors.Is(snap.Errors["docker"], ErrUnavailable) {
		t.Errorf("Errors[docker] = %v, want ErrUnavailable", snap.Errors["docker"])
	}
	if _, bad := snap.Errors["system"]; bad {
		t.Error("system did not fail, so it must not be in Errors")
	}
	if snap.Time.IsZero() {
		t.Error("snapshot has no timestamp")
	}
}

func TestSnapshotSkipsNilSources(t *testing.T) {
	snap := (&Collectors{System: fakeSystem{}}).Collect(context.Background())
	if len(snap.Errors) != 0 || snap.Containers != nil || snap.Units != nil {
		t.Errorf("snapshot = %+v", snap)
	}
}
