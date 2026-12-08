package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/redact"
)

func statusCommand(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print machine-readable JSON")
	if done, err := parseFlags(fs, args, out, usageStatus); done || err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("status takes no arguments, got %q (see: nocturn help status)", fs.Arg(0))
	}

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	collectors := collector.Default()
	sys := collector.NewSystemCollector()

	// CPU use, for the machine and for each process, is a change over time,
	// so look twice with a short gap between the looks.
	first, cpuErr := sys.CPUSample()
	_ = collectors.Collect(ctx) // the first look sets the baseline for per-process CPU
	select {
	case <-time.After(500 * time.Millisecond):
	case <-ctx.Done():
		return ctx.Err()
	}
	second, err := sys.CPUSample()
	if cpuErr == nil {
		cpuErr = err
	}
	var cpu *float64
	if cpuErr == nil {
		pct := collector.CPUPercent(first, second)
		cpu = &pct
	}

	snap := collectors.Collect(ctx)
	if *asJSON {
		return writeJSON(out, buildStatus(snap, cpu))
	}
	printStatus(out, snap, cpu)
	return nil
}

// ---- text ------------------------------------------------------------------

// printStatus writes the human-readable snapshot. One missing source never
// stops the others from showing.
func printStatus(out io.Writer, snap collector.Snapshot, cpu *float64) {
	fmt.Fprintf(out, "%s status  (%s)\n\n", appName, snap.Time.Format("15:04:05"))

	if err := snap.Errors["system"]; err != nil {
		fmt.Fprintf(out, "system    unavailable: %s\n", safe(err.Error()))
	} else {
		s := snap.System
		fmt.Fprintf(out, "load      %.2f %.2f %.2f\n", s.Load1, s.Load5, s.Load15)
		if cpu != nil {
			fmt.Fprintf(out, "cpu       %.1f%%\n", *cpu)
		}
		fmt.Fprintf(out, "memory    %s / %s (%.0f%% used)\n",
			humanBytes(s.MemTotal-min(s.MemAvailable, s.MemTotal)), humanBytes(s.MemTotal), s.MemUsedPercent())
		fmt.Fprintf(out, "disk /    %s free of %s (%.0f%% used)\n",
			humanBytes(s.DiskFree), humanBytes(s.DiskTotal), s.DiskUsedPercent())
		fmt.Fprintf(out, "uptime    %s\n", humanDuration(s.Uptime))
	}
	if snap.HavePressure {
		p := snap.Pressure
		fmt.Fprintf(out, "waiting   cpu %.0f%%  memory %.0f%%  disk %.0f%%   (share of the last 10 s that work was stalled)\n",
			p.CPUSome, p.MemorySome, p.IOSome)
	}

	printFilesystems(out, snap)

	fmt.Fprintln(out, "\ndocker")
	printSource(out, snap.Errors["docker"], func() {
		if len(snap.Containers) == 0 {
			fmt.Fprintln(out, "  no containers")
		}
		for _, c := range snap.Containers {
			fmt.Fprintf(out, "  %-24s %-10s %s\n", safe(c.Name), safe(c.State), safe(c.Status))
		}
	})

	fmt.Fprintln(out, "\nsystemd")
	printSource(out, snap.Errors["systemd"], func() {
		failed := 0
		for _, u := range snap.Units {
			if u.Active == "failed" {
				failed++
				fmt.Fprintf(out, "  FAILED  %s\n", safe(u.Name))
			}
		}
		fmt.Fprintf(out, "  %d services, %d failed\n", len(snap.Units), failed)
	})

	printProcesses(out, snap)
	printNetwork(out, snap)
	printKernel(out, snap)
}

// printSource shows a friendly line when a source is missing, and otherwise
// runs ok.
func printSource(out io.Writer, err error, ok func()) {
	switch {
	case err == nil:
		ok()
	case errors.Is(err, collector.ErrUnavailable):
		fmt.Fprintln(out, "  not available on this machine")
	default:
		fmt.Fprintf(out, "  error: %s\n", safe(err.Error()))
	}
}

func printUnavailable(out io.Writer, title string, err error) {
	fmt.Fprintf(out, "\n%s\n  unavailable: %s\n", title, safe(err.Error()))
}

func printFilesystems(out io.Writer, snap collector.Snapshot) {
	if err := snap.Errors["filesystems"]; err != nil {
		printUnavailable(out, "filesystems", err)
		return
	}
	if len(snap.Filesystems) == 0 {
		return
	}
	fmt.Fprintln(out, "\nfilesystems")
	for _, f := range snap.Filesystems {
		line := fmt.Sprintf("  %-22s %-6s %s free of %s (%.0f%% used",
			shorten(safe(f.Mount), 22), safe(f.Type), humanBytes(f.FreeBytes), humanBytes(f.TotalBytes), f.UsedPercent())
		if f.InodesTotal > 0 {
			line += fmt.Sprintf(", %.0f%% of inodes", f.InodesUsedPercent())
		}
		fmt.Fprintln(out, line+")")
	}
}

func printProcesses(out io.Writer, snap collector.Snapshot) {
	if err := snap.Errors["processes"]; err != nil {
		printUnavailable(out, "processes", err)
		return
	}
	if len(snap.Processes) == 0 {
		return
	}
	zombies := 0
	for _, p := range snap.Processes {
		if p.State == "Z" {
			zombies++
		}
	}
	fmt.Fprintf(out, "\nprocesses  %d total, %d zombie\n", len(snap.Processes), zombies)
	printTop(out, "busiest", collector.TopByCPU(snap.Processes, 5))
	printTop(out, "biggest in memory", collector.TopByMemory(snap.Processes, 5))
}

func printTop(out io.Writer, title string, list []collector.Process) {
	fmt.Fprintf(out, "  %s\n", title)
	fmt.Fprintf(out, "    %-7s %-10s %6s %10s  %s\n", "PID", "USER", "CPU%", "MEMORY", "COMMAND")
	for _, p := range list {
		fmt.Fprintf(out, "    %-7d %-10s %6.1f %10s  %s\n",
			p.PID, shorten(safe(p.User), 10), p.CPUPercent, humanBytes(p.RSSBytes), shorten(safe(p.DisplayName()), 60))
	}
}

func printNetwork(out io.Writer, snap collector.Snapshot) {
	if err := snap.Errors["network"]; err != nil {
		printUnavailable(out, "network", err)
		return
	}
	n := snap.Network
	if n.TCP == nil {
		return // not collected
	}
	fmt.Fprintln(out, "\nnetwork")
	if len(n.Listeners) == 0 {
		fmt.Fprintln(out, "  nothing is listening")
	}
	for _, l := range n.Listeners {
		owner := "-"
		if l.Process != "" {
			owner = fmt.Sprintf("%s (%d)", shorten(safe(l.Process), 16), l.PID)
		}
		exposure := "local only"
		if l.Exposed() {
			exposure = "reachable from other machines"
		}
		fmt.Fprintf(out, "  %-4s %-28s %-24s %s\n", l.Proto, net.JoinHostPort(l.Address, strconv.Itoa(l.Port)), owner, exposure)
	}

	type kv struct {
		name  string
		count int
	}
	states := make([]kv, 0, len(n.TCP))
	for name, count := range n.TCP {
		states = append(states, kv{name, count})
	}
	slices.SortFunc(states, func(a, b kv) int {
		if c := cmp.Compare(b.count, a.count); c != 0 {
			return c
		}
		return strings.Compare(a.name, b.name)
	})
	parts := make([]string, len(states))
	for i, s := range states {
		parts[i] = fmt.Sprintf("%d %s", s.count, s.name)
	}
	if len(parts) > 0 {
		fmt.Fprintf(out, "  tcp connections: %s\n", strings.Join(parts, ", "))
	}
}

func printKernel(out io.Writer, snap collector.Snapshot) {
	if err := snap.Errors["kernel"]; err != nil {
		printUnavailable(out, "kernel", err)
		return
	}
	fmt.Fprintln(out, "\nkernel")
	if len(snap.KernelEvents) == 0 {
		fmt.Fprintln(out, "  no out-of-memory kills, crashes or disk errors since boot")
		return
	}
	events := snap.KernelEvents
	if len(events) > 5 {
		events = events[len(events)-5:]
	}
	for _, ev := range events {
		who := safe(ev.Process)
		if ev.PID > 0 {
			who = fmt.Sprintf("%s (pid %d)", who, ev.PID)
		}
		fmt.Fprintf(out, "  %s  %-10s %s\n", ev.Time.Local().Format("Jan 02 15:04:05"), safe(ev.Kind), who)
	}
}

// shorten cuts s to at most n characters, ending in "…" when it cuts.
func shorten(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// ---- JSON ------------------------------------------------------------------

type jsonStatus struct {
	Time        time.Time         `json:"time"`
	System      *jsonSystem       `json:"system,omitempty"`
	Pressure    *jsonPressure     `json:"pressure,omitempty"`
	Filesystems []jsonFilesystem  `json:"filesystems,omitempty"`
	Containers  []jsonContainer   `json:"containers"`
	Units       []jsonUnit        `json:"units"`
	Processes   *jsonProcesses    `json:"processes,omitempty"`
	Network     *jsonNetwork      `json:"network,omitempty"`
	Kernel      []jsonKernelEvent `json:"kernel_events,omitempty"`
	Errors      map[string]string `json:"errors,omitempty"`
}

type jsonSystem struct {
	Load1                float64  `json:"load1"`
	Load5                float64  `json:"load5"`
	Load15               float64  `json:"load15"`
	CPUPercent           *float64 `json:"cpu_percent,omitempty"`
	MemoryTotalBytes     uint64   `json:"memory_total_bytes"`
	MemoryAvailableBytes uint64   `json:"memory_available_bytes"`
	MemoryUsedPercent    float64  `json:"memory_used_percent"`
	DiskTotalBytes       uint64   `json:"disk_total_bytes"`
	DiskFreeBytes        uint64   `json:"disk_free_bytes"`
	DiskUsedPercent      float64  `json:"disk_used_percent"`
	UptimeSeconds        float64  `json:"uptime_seconds"`
}

// jsonPressure is the share of the last 10 seconds that work was stalled.
type jsonPressure struct {
	CPUSome    float64 `json:"cpu_some_avg10"`
	MemorySome float64 `json:"memory_some_avg10"`
	MemoryFull float64 `json:"memory_full_avg10"`
	IOSome     float64 `json:"io_some_avg10"`
	IOFull     float64 `json:"io_full_avg10"`
}

type jsonFilesystem struct {
	Mount             string  `json:"mount"`
	Device            string  `json:"device"`
	Type              string  `json:"type"`
	TotalBytes        uint64  `json:"total_bytes"`
	FreeBytes         uint64  `json:"free_bytes"`
	UsedPercent       float64 `json:"used_percent"`
	InodesTotal       uint64  `json:"inodes_total"`
	InodesFree        uint64  `json:"inodes_free"`
	InodesUsedPercent float64 `json:"inodes_used_percent"`
}

type jsonContainer struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Image  string `json:"image"`
	State  string `json:"state"`
	Status string `json:"status"`
}

type jsonUnit struct {
	Name        string `json:"name"`
	Active      string `json:"active"`
	Sub         string `json:"sub"`
	Description string `json:"description"`
}

type jsonProcess struct {
	PID        int     `json:"pid"`
	PPID       int     `json:"ppid"`
	Name       string  `json:"name"`
	User       string  `json:"user"`
	State      string  `json:"state"`
	CPUPercent float64 `json:"cpu_percent"`
	RSSBytes   uint64  `json:"rss_bytes"`
	Command    string  `json:"command"` // secrets in it are masked
}

type jsonProcesses struct {
	Total     int           `json:"total"`
	Zombies   int           `json:"zombies"`
	TopCPU    []jsonProcess `json:"top_cpu"`
	TopMemory []jsonProcess `json:"top_memory"`
}

type jsonListener struct {
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	PID     int    `json:"pid,omitempty"`
	Process string `json:"process,omitempty"`
	Exposed bool   `json:"exposed"`
}

type jsonNetwork struct {
	Listeners []jsonListener `json:"listeners"`
	TCPStates map[string]int `json:"tcp_states"`
}

type jsonKernelEvent struct {
	Time        time.Time `json:"time"`
	Kind        string    `json:"kind"`
	Process     string    `json:"process"`
	PID         int       `json:"pid,omitempty"`
	CgroupLimit bool      `json:"cgroup_limit,omitempty"`
	Detail      string    `json:"detail"`
}

func jsonProcs(list []collector.Process) []jsonProcess {
	out := make([]jsonProcess, 0, len(list))
	for _, p := range list {
		// The output may end up in logs and dashboards, so command lines are
		// masked: they often carry passwords and tokens.
		cmd, _ := redact.Secrets(p.DisplayName())
		out = append(out, jsonProcess{
			PID: p.PID, PPID: p.PPID, Name: p.Name, User: p.User, State: p.State,
			CPUPercent: p.CPUPercent, RSSBytes: p.RSSBytes, Command: cmd,
		})
	}
	return out
}

func buildStatus(snap collector.Snapshot, cpu *float64) jsonStatus {
	st := jsonStatus{Time: snap.Time, Containers: []jsonContainer{}, Units: []jsonUnit{}}

	for name, err := range snap.Errors {
		if err == nil {
			continue
		}
		if st.Errors == nil {
			st.Errors = map[string]string{}
		}
		st.Errors[name] = err.Error()
	}

	if snap.Errors["system"] == nil {
		s := snap.System
		st.System = &jsonSystem{
			Load1: s.Load1, Load5: s.Load5, Load15: s.Load15, CPUPercent: cpu,
			MemoryTotalBytes: s.MemTotal, MemoryAvailableBytes: s.MemAvailable, MemoryUsedPercent: s.MemUsedPercent(),
			DiskTotalBytes: s.DiskTotal, DiskFreeBytes: s.DiskFree, DiskUsedPercent: s.DiskUsedPercent(),
			UptimeSeconds: s.Uptime.Seconds(),
		}
	}
	if snap.HavePressure {
		p := snap.Pressure
		st.Pressure = &jsonPressure{CPUSome: p.CPUSome, MemorySome: p.MemorySome, MemoryFull: p.MemoryFull, IOSome: p.IOSome, IOFull: p.IOFull}
	}
	for _, f := range snap.Filesystems {
		st.Filesystems = append(st.Filesystems, jsonFilesystem{
			Mount: f.Mount, Device: f.Device, Type: f.Type,
			TotalBytes: f.TotalBytes, FreeBytes: f.FreeBytes, UsedPercent: f.UsedPercent(),
			InodesTotal: f.InodesTotal, InodesFree: f.InodesFree, InodesUsedPercent: f.InodesUsedPercent(),
		})
	}
	for _, c := range snap.Containers {
		st.Containers = append(st.Containers, jsonContainer{ID: c.ID, Name: c.Name, Image: c.Image, State: c.State, Status: c.Status})
	}
	for _, u := range snap.Units {
		st.Units = append(st.Units, jsonUnit{Name: u.Name, Active: u.Active, Sub: u.Sub, Description: u.Description})
	}

	if len(snap.Processes) > 0 {
		zombies := 0
		for _, p := range snap.Processes {
			if p.State == "Z" {
				zombies++
			}
		}
		st.Processes = &jsonProcesses{
			Total: len(snap.Processes), Zombies: zombies,
			TopCPU:    jsonProcs(collector.TopByCPU(snap.Processes, 10)),
			TopMemory: jsonProcs(collector.TopByMemory(snap.Processes, 10)),
		}
	}
	if snap.Network.TCP != nil {
		n := &jsonNetwork{Listeners: []jsonListener{}, TCPStates: snap.Network.TCP}
		for _, l := range snap.Network.Listeners {
			n.Listeners = append(n.Listeners, jsonListener{
				Proto: l.Proto, Address: l.Address, Port: l.Port, PID: l.PID, Process: l.Process, Exposed: l.Exposed(),
			})
		}
		st.Network = n
	}
	for _, ev := range snap.KernelEvents {
		st.Kernel = append(st.Kernel, jsonKernelEvent{
			Time: ev.Time, Kind: ev.Kind, Process: ev.Process, PID: ev.PID, CgroupLimit: ev.CgroupLimit, Detail: ev.Detail,
		})
	}
	return st
}

// ---- formatting ------------------------------------------------------------

func humanBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func humanDuration(d time.Duration) string {
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	mins := int(d.Minutes()) % 60
	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, hours, mins)
	}
	return fmt.Sprintf("%dh %dm", hours, mins)
}
