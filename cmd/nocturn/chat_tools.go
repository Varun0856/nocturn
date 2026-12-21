package main

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Varun0856/nocturn/internal/chat"
	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/detector"
	"github.com/Varun0856/nocturn/internal/investigate"
	"github.com/Varun0856/nocturn/internal/remediate"
	"github.com/Varun0856/nocturn/internal/trend"
)

var validName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@:-]*$`)

// toolbox is what the chat's tools read. It is refreshed once per question, so
// every tool in one answer looks at the same moment.
type toolbox struct {
	snap      collector.Snapshot
	findings  []detector.Finding
	incidents []investigate.Incident
	haveHist  bool
	fetch     logFetcher
	history   *historySource
	collect   func(ctx context.Context) // refreshes the fields above; nil in tests
	check     func(ctx context.Context, command string) (string, error)
	plans     []remediate.Plan
}

func (t *toolbox) refresh(ctx context.Context) {
	if t.collect != nil {
		t.collect(ctx)
	}
}

func (t *toolbox) tools() []chat.Tool {
	return []chat.Tool{
		{Name: "findings", Help: "lists everything that looks wrong right now, with severity. No arguments.", Run: t.findingsTool},
		{Name: "investigate", Help: "works out likely causes by combining findings, processes, ports, the kernel log, logs and history. No arguments.", Run: t.investigateTool},
		{Name: "processes", Help: `lists the busiest programs. Arguments: sort ("cpu" or "memory"), limit (1 to 15).`, Run: t.processesTool},
		{Name: "network", Help: "lists listening ports with their owner and whether other machines can reach them, plus TCP connection counts. No arguments.", Run: t.networkTool},
		{Name: "disks", Help: "lists filesystems with space and inode use. No arguments.", Run: t.disksTool},
		{Name: "kernel", Help: "lists recent out-of-memory kills, crashes, hung tasks and disk errors from the kernel log. No arguments.", Run: t.kernelTool},
		{Name: "services", Help: "lists containers and systemd services that are not healthy. No arguments.", Run: t.servicesTool},
		{Name: "logs", Help: `shows recent log lines. Arguments: kind ("docker" or "systemd"), name (a container or unit name).`, Run: t.logsTool},
		{Name: "history", Help: `summarises a recorded metric over time (needs the agent). Arguments: metric (for example "cpu.percent", "mem.used_percent" or "disk.free_bytes:/"), hours (default 24).`, Run: t.historyTool},
		{Name: "check", Help: `runs ONE read-only command, such as "lsof -i :80" or "df -h". Argument: command. Anything that could change the machine is refused.`, Run: t.checkTool},
		{Name: "propose_fix", Help: `suggests a fix for a person to approve; it runs nothing. Arguments: action (restart_container, start_container, stop_container, restart_service, start_service or stop_service), target (the name), problem (why).`, Run: t.proposeTool},
	}
}

func argInt(args map[string]string, key string, def, lo, hi int) int {
	n, err := strconv.Atoi(strings.TrimSpace(args[key]))
	if err != nil {
		return def
	}
	return max(lo, min(hi, n))
}

func (t *toolbox) findingsTool(context.Context, map[string]string) (string, error) {
	if len(t.findings) == 0 {
		return "no findings: nothing looks wrong right now", nil
	}
	var b strings.Builder
	for _, f := range t.findings {
		fmt.Fprintf(&b, "%s | %s | %s", f.ID, f.Severity, f.Title)
		if f.Detail != "" {
			fmt.Fprintf(&b, " | %s", f.Detail)
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}

func (t *toolbox) investigateTool(ctx context.Context, _ map[string]string) (string, error) {
	in := investigate.Input{
		Snapshot: t.snap, Findings: t.findings, Incidents: t.incidents, HaveHistory: t.haveHist, Now: t.snap.Time,
		Logs: collectLogs(ctx, t.findings, t.fetch),
	}
	hyps := investigate.Run(in)
	if len(hyps) == 0 {
		return "no likely cause could be worked out from the evidence available", nil
	}
	var b strings.Builder
	for i, h := range hyps {
		fmt.Fprintf(&b, "H%d: %s [confidence: %s]\n", i+1, h.Cause, h.Confidence)
		for _, e := range h.Evidence {
			fmt.Fprintf(&b, "  observed (%s): %s\n", e.Source, e.Text)
		}
		for _, m := range h.Missing {
			fmt.Fprintf(&b, "  not known: %s\n", m)
		}
		for _, c := range h.Checks {
			fmt.Fprintf(&b, "  check with: %s\n", c)
		}
	}
	return b.String(), nil
}

func (t *toolbox) processesTool(_ context.Context, args map[string]string) (string, error) {
	procs := t.snap.Processes
	if len(procs) == 0 {
		return "", fmt.Errorf("no process data is available")
	}
	limit := argInt(args, "limit", 8, 1, 15)
	list := collector.TopByCPU(procs, limit)
	if strings.EqualFold(args["sort"], "memory") {
		list = collector.TopByMemory(procs, limit)
	}
	var b strings.Builder
	for _, p := range list {
		fmt.Fprintf(&b, "pid %d | %s | user %s | cpu %.1f%% | memory %s | %s\n", p.PID, p.Name, p.User, p.CPUPercent, bytesString(p.RSSBytes), shorten(p.DisplayName(), 100))
	}
	return b.String(), nil
}

func (t *toolbox) networkTool(context.Context, map[string]string) (string, error) {
	n := t.snap.Network
	if n.TCP == nil {
		return "", fmt.Errorf("no network data is available")
	}
	var b strings.Builder
	for _, l := range n.Listeners {
		owner := "unknown owner"
		if l.Process != "" {
			owner = fmt.Sprintf("%s (pid %d)", l.Process, l.PID)
		}
		reach := "this machine only"
		if l.Exposed() {
			reach = "reachable from other machines"
		}
		fmt.Fprintf(&b, "%s %s:%d | %s | %s\n", l.Proto, l.Address, l.Port, owner, reach)
	}
	states := make([]string, 0, len(n.TCP))
	for s, c := range n.TCP {
		states = append(states, fmt.Sprintf("%s=%d", s, c))
	}
	slices.Sort(states)
	fmt.Fprintf(&b, "tcp connections: %s\n", strings.Join(states, " "))
	return b.String(), nil
}

func (t *toolbox) disksTool(context.Context, map[string]string) (string, error) {
	if len(t.snap.Filesystems) == 0 {
		return "", fmt.Errorf("no filesystem data is available")
	}
	var b strings.Builder
	for _, f := range t.snap.Filesystems {
		fmt.Fprintf(&b, "%s | %.0f%% used | %s free of %s | inodes %.0f%% used\n", f.Mount, f.UsedPercent(), bytesString(f.FreeBytes), bytesString(f.TotalBytes), f.InodesUsedPercent())
	}
	return b.String(), nil
}

func (t *toolbox) kernelTool(context.Context, map[string]string) (string, error) {
	if err := t.snap.Errors["kernel"]; err != nil {
		return "", err
	}
	if len(t.snap.KernelEvents) == 0 {
		return "no out-of-memory kills, crashes, hung tasks or disk errors in the kernel log since boot", nil
	}
	var b strings.Builder
	for _, e := range t.snap.KernelEvents[max(0, len(t.snap.KernelEvents)-15):] {
		fmt.Fprintf(&b, "%s | %s | %s (pid %d) | %s\n", e.Time.Format("2006-01-02 15:04:05"), e.Kind, e.Process, e.PID, e.Detail)
	}
	return b.String(), nil
}

func (t *toolbox) servicesTool(context.Context, map[string]string) (string, error) {
	var b strings.Builder
	for _, c := range t.snap.Containers {
		fmt.Fprintf(&b, "container %s | %s | %s\n", c.Name, c.State, c.Status)
	}
	for _, u := range t.snap.Units {
		if u.Active == "failed" || u.Active == "activating" {
			fmt.Fprintf(&b, "service %s | %s/%s | %s\n", u.Name, u.Active, u.Sub, u.Description)
		}
	}
	if b.Len() == 0 {
		return "no containers, and no failed services", nil
	}
	return b.String(), nil
}

func (t *toolbox) logsTool(ctx context.Context, args map[string]string) (string, error) {
	kind, name := args["kind"], args["name"]
	if kind != detector.LogDocker && kind != detector.LogSystemd {
		return "", fmt.Errorf(`kind must be "docker" or "systemd"`)
	}
	if !validName.MatchString(name) {
		return "", fmt.Errorf("%q is not a name nocturn will use", name)
	}
	if t.fetch == nil {
		return "", fmt.Errorf("logs are not available")
	}
	text, err := t.fetch(ctx, detector.LogRef{Kind: kind, Name: name})
	if err != nil {
		return "", err
	}
	return text, nil
}

func (t *toolbox) historyTool(_ context.Context, args map[string]string) (string, error) {
	var db interface {
		Series(string, time.Time, time.Time, time.Duration) ([]trend.Point, error)
		Names(string) ([]string, error)
	}
	if t.history != nil {
		if s := t.history.Store(); s != nil {
			db = s
		}
	}
	if db == nil {
		return "", fmt.Errorf("there is no history yet: the agent has not recorded anything (see: nocturn help agent)")
	}

	metric := strings.TrimSpace(args["metric"])
	names, err := db.Names("")
	if err != nil {
		return "", err
	}
	if !slices.Contains(names, metric) {
		return "", fmt.Errorf("no metric named %q. Recorded metrics include: %s", metric, strings.Join(names[:min(40, len(names))], ", "))
	}

	hours := float64(argInt(args, "hours", 24, 1, 24*30))
	now := time.Now()
	step := time.Duration(0)
	if hours > 6 {
		step = 5 * time.Minute
	}
	pts, err := db.Series(metric, now.Add(-time.Duration(hours*float64(time.Hour))), now.Add(time.Second), step)
	if err != nil || len(pts) == 0 {
		return "", fmt.Errorf("nothing was recorded for %s in the last %g hours", metric, hours)
	}
	vals := trend.Values(pts)
	lo, hi := vals[0], vals[0]
	for _, v := range vals {
		lo, hi = min(lo, v), max(hi, v)
	}
	return fmt.Sprintf("%s over the last %g hours (%d points): now %.4g, min %.4g, average %.4g, max %.4g\nchart: %s",
		metric, hours, len(vals), vals[len(vals)-1], lo, trend.Mean(vals), hi, trend.Sparkline(vals, 40)), nil
}

func (t *toolbox) checkTool(ctx context.Context, args map[string]string) (string, error) {
	if t.check == nil {
		return "", fmt.Errorf("running checks is not available")
	}
	return t.check(ctx, args["command"])
}

func (t *toolbox) proposeTool(_ context.Context, args map[string]string) (string, error) {
	problem := strings.TrimSpace(args["problem"])
	if problem == "" {
		problem = "suggested in chat"
	}
	p, err := remediate.NewPlan(problem, nil, remediate.Action{Kind: remediate.Kind(args["action"]), Target: args["target"]})
	if err != nil {
		return "", err
	}
	if err := remediate.Validate(p, t.snap); err != nil {
		return "", err
	}
	for i, existing := range t.plans {
		if existing.Command == p.Command {
			return fmt.Sprintf("already proposed as P%d", i+1), nil
		}
	}
	t.plans = append(t.plans, p)
	id := len(t.plans)
	return fmt.Sprintf("plan P%d: %s [%s]\nimpact: %s\nundo: %s\nA person can run it with /run P%d, and it needs their approval.",
		id, p.Command, p.Level, p.Impact, p.Rollback, id), nil
}

func bytesString(n uint64) string { return humanBytes(n) }
