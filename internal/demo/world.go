// Package demo is a pretend server for trying nocturn safely.
//
// It produces the same kinds of data as the real collectors and understands
// the commands it suggests, so the dashboard, the approval box and the
// explanations can be explored on any machine without touching anything real.
package demo

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Varun0856/nocturn/internal/advisor"
	"github.com/Varun0856/nocturn/internal/audit"
	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/detector"
	"github.com/Varun0856/nocturn/internal/safety"
)

// HostName is shown in the dashboard header.
const HostName = "demo-server (demo)"

// DetectorConfig is the detector setting the demo uses: the usual
// thresholds on a pretend four-CPU machine.
func DetectorConfig() detector.Config {
	cfg := detector.DefaultConfig()
	cfg.CPUs = 4 // a pretend four-CPU machine
	return cfg
}

type container struct {
	id, name, image string
	state           string // running, restarting or exited
	exitCode        int
	since           time.Time
}

type unit struct {
	name, desc, active, sub string
}

// World is the pretend server. It is safe for concurrent use.
type World struct {
	mu         sync.Mutex
	now        func() time.Time
	start      time.Time
	think      time.Duration
	containers []*container
	units      []*unit
	history    []audit.Entry
}

// New creates a world. now is the clock; pass time.Now, or a fake in tests.
func New(now func() time.Time) *World {
	if now == nil {
		now = time.Now
	}
	t := now()
	w := &World{now: now, start: t, think: 700 * time.Millisecond}

	w.containers = []*container{
		{id: "3f1a9c2b7d10", name: "web", image: "nginx:1.27", state: "running", since: t.Add(-72 * time.Hour)},
		{id: "8b42e0c19a55", name: "api", image: "myorg/api:2.4.1", state: "restarting", since: t.Add(-12 * time.Second)},
		{id: "c7d93a5f2e08", name: "postgres", image: "postgres:16", state: "exited", exitCode: 137, since: t.Add(-14 * time.Minute)},
		{id: "5e0b6d84a1c3", name: "redis", image: "redis:7", state: "running", since: t.Add(-72 * time.Hour)},
		{id: "a92f17c40d6b", name: "worker", image: "myorg/worker:2.4.1", state: "exited", exitCode: 0, since: t.Add(-2 * time.Hour)},
	}
	w.units = []*unit{
		{"apache2.service", "The Apache HTTP Server", "active", "running"},
		{"chronyd.service", "NTP client/server", "active", "running"},
		{"cron.service", "Regular background program processing daemon", "active", "running"},
		{"docker.service", "Docker Application Container Engine", "active", "running"},
		{"fwupd-refresh.service", "Refresh fwupd metadata and update motd", "inactive", "dead"},
		{"nginx.service", "A high performance web server", "failed", "failed"},
		{"ssh.service", "OpenSSH server daemon", "active", "running"},
		{"systemd-journald.service", "Journal Service", "active", "running"},
	}
	w.history = []audit.Entry{
		{Time: t.Add(-26 * time.Hour), Command: "uptime", Level: "read", Decision: audit.DecisionAuto, Reason: "uptime only reads state"},
		{Time: t.Add(-25 * time.Hour), Command: "docker restart redis", Level: "write", Decision: audit.DecisionApproved, Reason: "docker restart changes state"},
		{Time: t.Add(-25 * time.Hour), Command: "docker restart redis", Level: "write", Decision: "executed", Reason: "docker restart changes state"},
	}
	return w
}

// SetThinkTime changes how long Explain pretends to think. Tests use 0.
func (w *World) SetThinkTime(d time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.think = d
}

func (w *World) container(name string) *container {
	for _, c := range w.containers {
		if c.name == name {
			return c
		}
	}
	return nil
}

func (w *World) unit(name string) *unit {
	for _, u := range w.units {
		if u.name == name {
			return u
		}
	}
	return nil
}

// settle applies the one dependency in this world: api needs postgres.
func (w *World) settle(now time.Time) {
	pg, api := w.container("postgres"), w.container("api")
	switch {
	case pg.state == "running" && api.state == "restarting":
		api.state, api.since = "running", now
	case pg.state != "running" && api.state == "running":
		api.state, api.since = "restarting", now
	}
}

// ---- data the dashboard reads ----------------------------------------------

// Sample returns what the collectors would see right now, and CPU use.
func (w *World) Sample(_ context.Context) (collector.Snapshot, float64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.now()
	t := now.Sub(w.start).Seconds()

	api, pg := w.container("api"), w.container("postgres")

	cpu := 20 + 9*math.Sin(t/6) + 4*math.Sin(t/1.9)
	if api.state == "restarting" {
		cpu += 18 // a crash loop burns CPU
	}
	cpu = math.Max(1, math.Min(99, cpu))

	memUsed := 58 + 6*math.Sin(t/40)
	if pg.state == "running" {
		memUsed += 8 // the database uses memory
	}

	const gib = 1 << 30
	load := cpu / 100 * 4 * 0.9
	snap := collector.Snapshot{
		Time: now,
		System: collector.SystemStats{
			Load1: load * 1.1, Load5: load, Load15: load * 0.9,
			MemTotal: 16 * gib, MemAvailable: uint64(16 * gib * (1 - memUsed/100)),
			DiskTotal: 200 * gib, DiskFree: 24 * gib, // 88% used
			Uptime: 26*24*time.Hour + 3*time.Hour + now.Sub(w.start),
		},
		Errors: map[string]error{},
	}
	for _, c := range w.containers {
		snap.Containers = append(snap.Containers, collector.Container{
			ID: c.id, Name: c.name, Image: c.image, State: c.state, Status: statusText(c, now),
		})
	}
	for _, u := range w.units {
		snap.Units = append(snap.Units, collector.Unit{Name: u.name, Description: u.desc, Active: u.active, Sub: u.sub})
	}
	snap.Processes = w.processes(t)
	snap.Network = w.network(t)
	snap.Filesystems = w.filesystems()
	snap.Pressure, snap.HavePressure = w.pressure(t), true
	snap.KernelEvents = w.kernelEvents()
	return snap, cpu
}

func statusText(c *container, now time.Time) string {
	d := now.Sub(c.since)
	switch c.state {
	case "running":
		return "Up " + durationText(d)
	case "restarting":
		return fmt.Sprintf("Restarting (1) %d seconds ago", 3+int(d.Seconds())%40)
	default:
		return fmt.Sprintf("Exited (%d) %s ago", c.exitCode, durationText(d))
	}
}

func durationText(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d days", int(d.Hours())/24)
	case d >= 2*time.Hour:
		return fmt.Sprintf("%d hours", int(d.Hours()))
	case d >= 2*time.Minute:
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	default:
		return fmt.Sprintf("%d seconds", max(int(d.Seconds()), 1))
	}
}

// Record implements the audit recorder the engine writes to. Entries are kept
// in memory, so the demo never touches the real audit log.
func (w *World) Record(e audit.Entry) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if e.Time.IsZero() {
		e.Time = w.now()
	}
	w.history = append(w.history, e)
	return nil
}

// History returns the pretend audit log, oldest first.
func (w *World) History() ([]audit.Entry, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.history), nil
}

// ---- commands ----------------------------------------------------------------

// Run pretends to run a command. It only knows the commands the demo
// suggests, plus a few basics; anything else says so. It is what the engine
// runs after the approval step.
func (w *World) Run(_ context.Context, command string) (string, error) {
	f := strings.Fields(command)
	if len(f) == 0 {
		return "", errors.New("demo: empty command")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.now()

	switch {
	case len(f) == 3 && f[0] == "docker" && slices.Contains([]string{"start", "stop", "restart"}, f[1]):
		return w.dockerAction(command, f[1], f[2], now)
	case len(f) == 3 && f[0] == "systemctl" && slices.Contains([]string{"start", "stop", "restart"}, f[1]):
		return w.systemctlAction(command, f[1], f[2], now)
	case len(f) >= 3 && f[0] == "docker" && f[1] == "logs":
		return w.logsFor(detector.LogRef{Kind: detector.LogDocker, Name: f[len(f)-1]}, 20, now), nil
	case f[0] == "docker" && len(f) >= 2 && f[1] == "ps":
		return w.dockerPS(slices.Contains(f, "-a"), now), nil
	case f[0] == "lsof" && strings.Contains(command, ":80"):
		return w.portUsers(), nil
	case f[0] == "uptime":
		return fmt.Sprintf(" %s up 26 days,  3:14,  1 user,  load average: 0.52, 0.58, 0.59\n", now.Format("15:04:05")), nil
	case f[0] == "df":
		return "Filesystem      Size  Used Avail Use% Mounted on\n/dev/nvme0n1p2  200G  176G   24G  88% /\n", nil
	case f[0] == "du":
		return "6.4G\t/var/log\n", nil
	case f[0] == "free":
		return "               total        used        free      shared  buff/cache   available\n" +
			"Mem:           15990       14120         310         120        1560         980\n" +
			"Swap:           2047        2040           7\n", nil
	}
	return "", fmt.Errorf("demo: %q is not simulated; the demo only knows the commands it suggests, and a few basics such as docker ps, uptime and df", command)
}

func (w *World) dockerAction(command, verb, name string, now time.Time) (string, error) {
	c := w.container(name)
	if c == nil {
		return "", fmt.Errorf("run %q: exit status 1: Error response from daemon: No such container: %s", command, name)
	}
	if verb == "stop" {
		c.state, c.exitCode, c.since = "exited", 0, now
	} else { // start, restart
		c.state, c.exitCode, c.since = "running", 0, now
	}
	w.settle(now)
	return name + "\n", nil
}

func (w *World) systemctlAction(command, verb, rawName string, now time.Time) (string, error) {
	name := rawName
	if !strings.Contains(name, ".") {
		name += ".service"
	}
	u := w.unit(name)
	if u == nil {
		return "", fmt.Errorf("run %q: exit status 5: Failed to %s %s: Unit %s not found", command, verb, name, name)
	}

	nginx, apache := w.unit("nginx.service"), w.unit("apache2.service")
	if verb == "stop" {
		u.active, u.sub = "inactive", "dead"
		return "", nil
	}
	// start or restart: nginx and apache both want port 80.
	if (u == nginx && apache.active == "active") || (u == apache && nginx.active == "active") {
		u.active, u.sub = "failed", "failed"
		return "", fmt.Errorf("run %q: exit status 1: Job for %s failed because the control process exited with error code", command, u.name)
	}
	u.active, u.sub = "active", "running"
	return "", nil
}

func (w *World) dockerPS(all bool, now time.Time) string {
	var b strings.Builder
	b.WriteString("CONTAINER ID   IMAGE                 STATUS                      NAMES\n")
	for _, c := range w.containers {
		if !all && c.state != "running" {
			continue
		}
		fmt.Fprintf(&b, "%-14s %-21s %-27s %s\n", c.id, c.image, statusText(c, now), c.name)
	}
	return b.String()
}

func (w *World) portUsers() string {
	if w.unit("apache2.service").active != "active" {
		return "" // like the real lsof: nothing is listening
	}
	return "COMMAND  PID     USER FD   TYPE DEVICE SIZE/OFF NODE NAME\n" +
		"apache2  912     root  4u  IPv6  28192      0t0  TCP *:http (LISTEN)\n" +
		"apache2  931 www-data  4u  IPv6  28192      0t0  TCP *:http (LISTEN)\n"
}

// ---- logs --------------------------------------------------------------------

// Logs returns pretend log lines for a container or service.
func (w *World) Logs(_ context.Context, ref detector.LogRef, lines int) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.logsFor(ref, lines, w.now()), nil
}

func (w *World) logsFor(ref detector.LogRef, lines int, now time.Time) string {
	ago := func(d time.Duration) time.Time { return now.Add(-d).UTC() }
	var b strings.Builder
	journal := func(d time.Duration, who, msg string) {
		fmt.Fprintf(&b, "%s %s %s: %s\n", ago(d).Format("2006-01-02T15:04:05+0000"), "demo-server", who, msg)
	}
	goLog := func(d time.Duration, msg string) {
		fmt.Fprintf(&b, "%s %s\n", ago(d).Format("2006/01/02 15:04:05"), msg)
	}
	pgLog := func(d time.Duration, level, msg string) {
		fmt.Fprintf(&b, "%s UTC [1] %s:  %s\n", ago(d).Format("2006-01-02 15:04:05.000"), level, msg)
	}

	switch {
	case ref.Kind == detector.LogSystemd && ref.Name == "nginx.service":
		if w.unit("nginx.service").active == "active" {
			journal(30*time.Second, "systemd[1]", "Starting A high performance web server...")
			journal(29*time.Second, "systemd[1]", "Started A high performance web server.")
			break
		}
		journal(90*time.Second, "systemd[1]", "Starting A high performance web server...")
		journal(90*time.Second, "nginx[2210]", "nginx: [emerg] bind() to 0.0.0.0:80 failed (98: Address already in use)")
		journal(90*time.Second, "nginx[2210]", "nginx: [emerg] bind() to [::]:80 failed (98: Address already in use)")
		journal(89*time.Second, "nginx[2210]", "nginx: [emerg] still could not bind()")
		journal(89*time.Second, "systemd[1]", "nginx.service: Control process exited, code=exited, status=1/FAILURE")
		journal(89*time.Second, "systemd[1]", "nginx.service: Failed with result 'exit-code'.")
		journal(89*time.Second, "systemd[1]", "Failed to start A high performance web server.")

	case ref.Kind == detector.LogSystemd && ref.Name == "apache2.service":
		journal(3*time.Hour, "systemd[1]", "Started The Apache HTTP Server.")
		journal(3*time.Hour, "apache2[912]", "AH00094: Command line: '/usr/sbin/apache2'")

	case ref.Kind == detector.LogDocker && ref.Name == "api":
		if w.container("api").state == "running" {
			goLog(20*time.Second, "api 2.4.1 starting")
			goLog(19*time.Second, "connected to postgres:5432")
			goLog(19*time.Second, "listening on :8080")
			break
		}
		for _, off := range []time.Duration{40 * time.Second, 12 * time.Second} {
			goLog(off, "api 2.4.1 starting")
			goLog(off, "connecting to postgres:5432")
			goLog(off-2*time.Second, "dial tcp 172.18.0.3:5432: connect: connection refused")
			goLog(off-2*time.Second, "FATAL cannot reach the database, exiting")
		}

	case ref.Kind == detector.LogDocker && ref.Name == "postgres":
		if w.container("postgres").state == "running" {
			pgLog(10*time.Second, "LOG", "database system is ready to accept connections")
			break
		}
		pgLog(16*time.Minute, "LOG", "database system is ready to accept connections")
		pgLog(15*time.Minute, "LOG", "checkpoint starting: time")
		pgLog(14*time.Minute, "LOG", "server process (PID 1187) was terminated by signal 9: Killed")
		pgLog(14*time.Minute, "DETAIL", "Failed process was running: SELECT * FROM orders o JOIN order_items i ON i.order_id = o.id")
		pgLog(14*time.Minute, "LOG", "terminating any other active server processes")
		pgLog(14*time.Minute, "LOG", "all server processes terminated; reinitializing")

	case ref.Kind == detector.LogDocker && ref.Name == "web":
		goLog(3*time.Hour, `172.18.0.5 "GET /healthz HTTP/1.1" 200`)

	default:
		return fmt.Sprintf("(demo) no logs for %s\n", ref.Name)
	}

	text := b.String()
	if lines > 0 {
		all := strings.Split(strings.TrimRight(text, "\n"), "\n")
		if len(all) > lines {
			text = strings.Join(all[len(all)-lines:], "\n") + "\n"
		}
	}
	return text
}

// ---- explanation ---------------------------------------------------------------

// Explain stands in for the language model: it returns an answer written in
// advance, but based on what is wrong in the world right now. It is labelled
// as a demo answer so nobody mistakes it for the real thing.
func (w *World) Explain(ctx context.Context, findings []detector.Finding) (advisor.Advice, error) {
	if len(findings) == 0 {
		return advisor.Advice{}, advisor.ErrNothingToExplain
	}

	w.mu.Lock()
	think := w.think
	w.mu.Unlock()
	if think > 0 {
		select {
		case <-time.After(think): // so it feels like a model is working
		case <-ctx.Done():
			return advisor.Advice{}, ctx.Err()
		}
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	has := func(id string) bool {
		for _, f := range findings {
			if f.ID == id {
				return true
			}
		}
		return false
	}

	type step struct{ command, reason string }
	var parts, causes []string
	var steps []step

	nginx, apache := w.unit("nginx.service"), w.unit("apache2.service")
	if nginx.active != "active" {
		if apache.active == "active" {
			parts = append(parts, "nginx cannot start because apache2 is already listening on port 80.")
			causes = append(causes, "apache2 is using port 80")
			steps = append(steps,
				step{"lsof -i :80", "see which process is using port 80"},
				step{"systemctl stop apache2.service", "free port 80 (this stops the Apache web server)"},
				step{"systemctl restart nginx.service", "start nginx once the port is free"})
		} else {
			parts = append(parts, "port 80 is free now, so nginx can be started again.")
			steps = append(steps, step{"systemctl restart nginx.service", "start nginx"})
		}
	}

	oom := has("kernel-oom:postgres")
	switch {
	case w.container("postgres").state != "running":
		if oom {
			ago := durationText(w.now().Sub(w.oomTime()))
			parts = append(parts, "the kernel's out-of-memory killer killed postgres "+ago+" ago (the kernel log shows it, and the container exited with code 137), so api cannot reach its database and keeps restarting.")
			causes = append(causes, "postgres was killed by the kernel for lack of memory")
		} else {
			parts = append(parts, "the postgres container was killed (exit code 137, often the out-of-memory killer), so api cannot reach its database and keeps restarting.")
			causes = append(causes, "postgres was killed, probably by the out-of-memory killer")
		}
		steps = append(steps,
			step{"docker logs --tail 20 postgres", "see why postgres stopped"},
			step{"docker start postgres", "start the database again; api recovers by itself"})
	case oom:
		parts = append(parts, "postgres is running again, but the kernel killed it for lack of memory earlier, so it can happen again.")
		causes = append(causes, "the machine is short of memory")
		steps = append(steps, step{"free -m", "see how much memory is left"})
	}

	if has("disk") {
		parts = append(parts, "the disk is 88% full.")
		causes = append(causes, "logs or data have filled the disk")
		steps = append(steps, step{"du -sh /var/log", "see how much space the logs use"})
	}

	summary := "Nothing the demo set up is broken any more. Nice work."
	if len(parts) > 0 {
		summary = strings.ToUpper(parts[0][:1]) + parts[0][1:]
		if len(parts) > 1 {
			summary += " Also: " + strings.Join(parts[1:], " ")
		}
	}

	advice := advisor.Advice{
		Summary: "(a demo answer, written in advance) " + summary,
		Causes:  causes,
	}
	for _, s := range steps {
		advice.Suggestions = append(advice.Suggestions, advisor.Suggestion{
			Command: s.command,
			Reason:  s.reason,
			Level:   safety.Classify(s.command).Level, // our own rules, never the script's say-so
		})
	}
	return advice, nil
}

// Trends returns a slow problem the demo's "agent" would have noticed, so the
// dashboard can show what history adds. It is canned, and says so.
func (w *World) Trends() []detector.Finding {
	return []detector.Finding{{
		ID: "trend-disk-full:/", Severity: detector.Warning, Subject: "/",
		Title:  "Filesystem / will be full in about 9 days at the current rate",
		Detail: "It has been filling by 1.4 GiB a day over the last 3 days (demo data)",
	}}
}
