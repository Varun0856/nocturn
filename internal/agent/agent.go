// Package agent is nocturn's recorder. Every interval it looks at the machine,
// writes the readings to the history, works out what is wrong (including slow
// trends, using that same history), and notes which problems appeared and
// which went away. It only reads: the only commands it can run are the
// read-only ones the collectors use.
package agent

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/detector"
	"github.com/Varun0856/nocturn/internal/store"
)

const (
	// MinInterval is the shortest time between samples.
	MinInterval = 5 * time.Second
	// MinRetention is the shortest time history is kept.
	MinRetention = time.Hour

	pruneEvery     = time.Hour
	maxFailures    = 10 // samples that may fail in a row before the agent gives up
	maxFilesystems = 16
	topProcesses   = 10
	maxLabel       = 64
)

// Deps is everything the agent needs from outside.
type Deps struct {
	// Collect looks at the machine: the snapshot, and CPU use if it could be measured.
	Collect func(ctx context.Context) (snap collector.Snapshot, cpu float64, hasCPU bool)

	Store *store.Store

	// Findings says what is wrong right now, from the snapshot and the history.
	Findings func(snap collector.Snapshot, now time.Time) []detector.Finding

	Interval  time.Duration
	Retention time.Duration

	// The rest are for tests and are optional.
	Now      func() time.Time
	Logf     func(format string, args ...any)
	PID      int
	Wait     func(ctx context.Context, d time.Duration) bool // waits d; false if ctx ended first
	OnSample func(Sample)
}

// Sample is the result of one round, for observers such as the metrics exporter.
type Sample struct {
	Time     time.Time
	Metrics  map[string]float64
	Findings []detector.Finding
	Duration time.Duration
	Err      error
}

// Agent records the machine's history.
type Agent struct {
	d         Deps
	lastPrune time.Time
}

// New checks the settings and returns an Agent.
func New(d Deps) (*Agent, error) {
	switch {
	case d.Collect == nil || d.Store == nil || d.Findings == nil:
		return nil, errors.New("agent: Collect, Store and Findings are required")
	case d.Interval < MinInterval:
		return nil, fmt.Errorf("agent: the interval must be at least %s, got %s", MinInterval, d.Interval)
	case d.Retention < MinRetention:
		return nil, fmt.Errorf("agent: history must be kept for at least %s, got %s", MinRetention, d.Retention)
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Logf == nil {
		d.Logf = func(string, ...any) {}
	}
	if d.PID == 0 {
		d.PID = os.Getpid()
	}
	if d.Wait == nil {
		d.Wait = wait
	}
	return &Agent{d: d}, nil
}

func wait(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// Run records until ctx is cancelled, which is a normal way to stop and
// returns nil. It returns an error if another agent is already recording, or
// if recording fails too many times in a row.
func (a *Agent) Run(ctx context.Context) error {
	d := a.d
	if err := d.Store.ClaimAgent(d.PID, d.Interval, d.Now()); err != nil {
		return err
	}
	defer func() { _ = d.Store.ReleaseAgent(d.PID) }()
	d.Logf("started: recording every %s, keeping %s", d.Interval, d.Retention)

	failures, lastErr := 0, ""
	for ctx.Err() == nil {
		if err := a.Sample(ctx); err != nil {
			failures++
			if msg := err.Error(); msg != lastErr { // say it once, not every round
				d.Logf("error: %v", err)
				lastErr = msg
			}
			if failures >= maxFailures {
				return fmt.Errorf("agent: giving up after %d failed samples in a row: %w", failures, err)
			}
		} else {
			failures, lastErr = 0, ""
		}
		if !d.Wait(ctx, d.Interval) {
			break
		}
	}
	d.Logf("stopping")
	return nil
}

// Sample takes one round: record the readings, note what is wrong, and now
// and then remove old history.
func (a *Agent) Sample(ctx context.Context) error {
	start := time.Now()
	s, err := a.sample(ctx)
	if a.d.OnSample != nil && (err != nil || !s.Time.IsZero()) {
		s.Duration, s.Err = time.Since(start), err
		a.d.OnSample(s)
	}
	return err
}

func (a *Agent) sample(ctx context.Context) (Sample, error) {
	d := a.d
	snap, cpu, hasCPU := d.Collect(ctx)
	if ctx.Err() != nil {
		return Sample{}, nil // being stopped; a half-finished look is not worth recording
	}
	now := d.Now()
	metrics := Metrics(snap, cpu, hasCPU)

	if err := d.Store.Append(now, metrics); err != nil {
		return Sample{}, err
	}
	if err := d.Store.Heartbeat(now); err != nil {
		return Sample{}, err
	}

	findings := d.Findings(snap, now)
	inputs := make([]store.FindingInput, len(findings))
	for i, f := range findings {
		inputs[i] = store.FindingInput{ID: f.ID, Severity: int(f.Severity), Title: f.Title, Detail: f.Detail}
	}
	if err := d.Store.ObserveFindings(now, inputs); err != nil {
		return Sample{}, err
	}

	if now.Sub(a.lastPrune) >= pruneEvery {
		removed, err := d.Store.Prune(now.Add(-d.Retention))
		if err != nil {
			return Sample{}, err
		}
		a.lastPrune = now
		if removed > 0 {
			d.Logf("removed %d old readings", removed)
		}
	}
	return Sample{Time: now, Metrics: metrics, Findings: findings}, nil
}

// Metrics turns a snapshot into the numbers that are recorded. Names say what
// they are; those with a suffix after a colon, such as "disk.used_percent:/",
// are one reading per filesystem or per process. Nothing here contains a
// command line, a log line or any file content.
func Metrics(snap collector.Snapshot, cpu float64, hasCPU bool) map[string]float64 {
	m := map[string]float64{}
	if hasCPU {
		m["cpu.percent"] = cpu
	}

	if snap.Errors["system"] == nil && snap.System.MemTotal > 0 {
		s := snap.System
		m["mem.used_percent"] = s.MemUsedPercent()
		m["mem.total_bytes"] = float64(s.MemTotal)
		m["mem.available_bytes"] = float64(s.MemAvailable)
		m["load.1"], m["load.5"], m["load.15"] = s.Load1, s.Load5, s.Load15
	}

	if snap.HavePressure {
		p := snap.Pressure
		m["pressure.cpu.some"] = p.CPUSome
		m["pressure.mem.some"], m["pressure.mem.full"] = p.MemorySome, p.MemoryFull
		m["pressure.io.some"], m["pressure.io.full"] = p.IOSome, p.IOFull
	}

	hasRoot := false
	for i, f := range snap.Filesystems {
		if i >= maxFilesystems {
			break
		}
		mount := label(f.Mount)
		m["disk.used_percent:"+mount] = f.UsedPercent()
		m["disk.free_bytes:"+mount] = float64(f.FreeBytes)
		if f.InodesTotal > 0 {
			m["inodes.used_percent:"+mount] = f.InodesUsedPercent()
		}
		hasRoot = hasRoot || f.Mount == "/"
	}
	if len(snap.Filesystems) == 0 &&
		snap.Errors["system"] == nil &&
		snap.System.DiskTotal > 0 {
		m["disk.used_percent:/"] = snap.System.DiskUsedPercent()
		m["disk.free_bytes:/"] = float64(snap.System.DiskFree)
	}

	if snap.Network.TCP != nil {
		m["net.tcp.established"] = float64(snap.Network.TCP["ESTABLISHED"])
		m["net.tcp.time_wait"] = float64(snap.Network.TCP["TIME_WAIT"])
		m["net.tcp.close_wait"] = float64(snap.Network.TCP["CLOSE_WAIT"])
		m["net.listeners"] = float64(len(snap.Network.Listeners))
	}

	if len(snap.Containers) > 0 {
		running, restarting := 0, 0
		for _, c := range snap.Containers {
			switch c.State {
			case "running":
				running++
			case "restarting":
				restarting++
			}
		}
		m["containers.running"], m["containers.restarting"] = float64(running), float64(restarting)
	}

	if len(snap.Processes) > 0 {
		addProcessMetrics(m, snap.Processes)
	}
	return m
}

// addProcessMetrics records totals, and the biggest programs by name. Many
// processes can share a name (every postgres worker), and process ids change
// when a program restarts, so a name is the thing that can be followed over time.
func addProcessMetrics(m map[string]float64, procs []collector.Process) {
	type total struct{ rss, cpu float64 }
	byName := map[string]*total{}
	zombies := 0
	for _, p := range procs {
		if p.State == "Z" {
			zombies++
		}
		if p.Name == "" {
			continue
		}
		t := byName[p.Name]
		if t == nil {
			t = &total{}
			byName[p.Name] = t
		}
		t.rss += float64(p.RSSBytes)
		t.cpu += p.CPUPercent
	}
	m["proc.count"], m["proc.zombies"] = float64(len(procs)), float64(zombies)

	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	top := func(prefix string, value func(*total) float64) {
		slices.SortFunc(names, func(a, b string) int {
			if c := cmp.Compare(value(byName[b]), value(byName[a])); c != 0 {
				return c
			}
			return cmp.Compare(a, b)
		})
		for _, name := range names[:min(topProcesses, len(names))] {
			m[prefix+label(name)] = value(byName[name])
		}
	}
	top("proc.rss:", func(t *total) float64 { return t.rss })
	top("proc.cpu:", func(t *total) float64 { return t.cpu })
}

func label(s string) string {
	if r := []rune(s); len(r) > maxLabel {
		return string(r[:maxLabel])
	}
	return s
}
