package detector

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Varun0856/nocturn/internal/collector"
)

// extraFindings applies the rules for the wider collectors. A source that
// failed is skipped: errorFindings already reports it.
func extraFindings(snap collector.Snapshot, cfg Config) []Finding {
	var out []Finding
	if snap.Errors["filesystems"] == nil {
		out = append(out, filesystemFindings(snap.Filesystems, cfg)...)
	}
	if snap.Errors["pressure"] == nil && snap.HavePressure {
		out = append(out, pressureFindings(snap.Pressure, cfg)...)
	}
	if snap.Errors["processes"] == nil {
		out = append(out, processFindings(snap.Processes, snap.System.MemTotal, cfg)...)
	}
	if snap.Errors["network"] == nil {
		out = append(out, networkFindings(snap.Network, cfg)...)
	}
	if snap.Errors["kernel"] == nil {
		out = append(out, kernelFindings(snap.KernelEvents, snap.Time, cfg)...)
	}
	return out
}

func filesystemFindings(list []collector.Filesystem, cfg Config) []Finding {
	var out []Finding
	for _, fs := range list {
		// The root filesystem is already reported as "disk".
		if fs.Mount != "/" {
			if sev, ok := levelFor(fs.UsedPercent(), cfg.DiskWarn, cfg.DiskCrit); ok {
				out = append(out, Finding{
					ID: "disk:" + fs.Mount, Severity: sev, Subject: fs.Mount,
					Title:  fmt.Sprintf("Filesystem %s is %.0f%% full", fs.Mount, fs.UsedPercent()),
					Detail: fmt.Sprintf("%.1f GiB free of %.1f GiB (%s on %s)", gib(fs.FreeBytes), gib(fs.TotalBytes), fs.Type, fs.Device),
				})
			}
		}
		if sev, ok := levelFor(fs.InodesUsedPercent(), cfg.InodeWarn, cfg.InodeCrit); ok {
			out = append(out, Finding{
				ID: "inodes:" + fs.Mount, Severity: sev, Subject: fs.Mount,
				Title:  fmt.Sprintf("Filesystem %s has used %.0f%% of its inodes", fs.Mount, fs.InodesUsedPercent()),
				Detail: "When the inodes run out no new files can be created, even if there is free space",
			})
		}
	}
	return out
}

func pressureFindings(p collector.Pressure, cfg Config) []Finding {
	var out []Finding
	add := func(id, label, what string, some, full, warn, crit float64) {
		sev, ok := levelFor(some, warn, crit)
		if !ok {
			return
		}
		detail := fmt.Sprintf("Some tasks waited for %s %.0f%% of the last 10 seconds", what, some)
		if full > 0 {
			detail += fmt.Sprintf("; every task was stalled %.0f%% of the time", full)
		}
		out = append(out, Finding{
			ID: id, Severity: sev, Subject: label,
			Title:  fmt.Sprintf("%s pressure: work is waiting %.0f%% of the time", label, some),
			Detail: detail,
		})
	}
	add("pressure-memory", "Memory", "memory", p.MemorySome, p.MemoryFull, cfg.PSIMemWarn, cfg.PSIMemCrit)
	add("pressure-io", "Disk", "the disk", p.IOSome, p.IOFull, cfg.PSIIOWarn, cfg.PSIIOCrit)
	add("pressure-cpu", "CPU", "a CPU", p.CPUSome, 0, cfg.PSICPUWarn, cfg.PSICPUCrit)
	return out
}

func processFindings(procs []collector.Process, memTotal uint64, cfg Config) []Finding {
	var out []Finding

	byPID := make(map[int]collector.Process, len(procs))
	for _, p := range procs {
		byPID[p.PID] = p
	}
	zombies, parents := 0, map[string]int{}
	for _, p := range procs {
		if p.State != "Z" {
			continue
		}
		zombies++
		parent := "unknown"
		if pp, ok := byPID[p.PPID]; ok {
			parent = pp.Name
		}
		parents[parent]++
	}
	if cfg.ZombieWarn > 0 && zombies >= cfg.ZombieWarn {
		out = append(out, Finding{
			ID: "zombies", Severity: Warning, Subject: "processes",
			Title:  fmt.Sprintf("%d zombie processes", zombies),
			Detail: "Finished processes that their parents have not collected. Parents: " + topCounts(parents, 3),
		})
	}

	if memTotal > 0 {
		for _, p := range procs {
			pct := 100 * float64(p.RSSBytes) / float64(memTotal)
			if sev, ok := levelFor(pct, cfg.ProcMemWarn, cfg.ProcMemCrit); ok {
				user := p.User
				if user == "" {
					user = "unknown user"
				}
				out = append(out, Finding{
					ID: fmt.Sprintf("process-memory:%s:%d", p.Name, p.PID), Severity: sev, Subject: p.Name,
					Title:  fmt.Sprintf("Process %s (pid %d) holds %.0f%% of memory", p.Name, p.PID, pct),
					Detail: fmt.Sprintf("%.1f GiB resident, run by %s", gib(p.RSSBytes), user),
				})
			}
		}
	}
	return out
}

// topCounts lists the n largest counts as "name (count), ...".
func topCounts(counts map[string]int, n int) string {
	type kv struct {
		name string
		n    int
	}
	list := make([]kv, 0, len(counts))
	for name, c := range counts {
		list = append(list, kv{name, c})
	}
	slices.SortFunc(list, func(a, b kv) int {
		if c := cmp.Compare(b.n, a.n); c != 0 {
			return c
		}
		return strings.Compare(a.name, b.name)
	})
	if len(list) > n {
		list = list[:n]
	}
	parts := make([]string, len(list))
	for i, e := range list {
		parts[i] = fmt.Sprintf("%s (%d)", e.name, e.n)
	}
	return strings.Join(parts, ", ")
}

func networkFindings(n collector.Network, cfg Config) []Finding {
	var out []Finding
	if cfg.CloseWaitWarn > 0 && n.TCP["CLOSE_WAIT"] >= cfg.CloseWaitWarn {
		out = append(out, Finding{
			ID: "tcp-close-wait", Severity: Warning, Subject: "network",
			Title:  fmt.Sprintf("%d connections are stuck in CLOSE_WAIT", n.TCP["CLOSE_WAIT"]),
			Detail: "The other side closed them but the local program never did. This usually means an application is leaking connections.",
		})
	}
	if cfg.SynRecvWarn > 0 && n.TCP["SYN_RECV"] >= cfg.SynRecvWarn {
		out = append(out, Finding{
			ID: "tcp-syn-recv", Severity: Warning, Subject: "network",
			Title:  fmt.Sprintf("%d half-open connections (SYN_RECV)", n.TCP["SYN_RECV"]),
			Detail: "Many of these can mean a SYN flood, or a server that is too slow to accept new connections.",
		})
	}
	return out
}

func kernelFindings(events []collector.KernelEvent, now time.Time, cfg Config) []Finding {
	if cfg.KernelWindow <= 0 || len(events) == 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}

	type group struct {
		kind, subject string
		count         int
		last          collector.KernelEvent
	}
	groups := map[string]*group{}
	var order []string
	for _, ev := range events {
		if now.Sub(ev.Time) > cfg.KernelWindow {
			continue
		}
		subject := ev.Process
		if subject == "" {
			subject = "unknown"
		}
		key := ev.Kind + ":" + subject
		g, ok := groups[key]
		if !ok {
			g = &group{kind: ev.Kind, subject: subject}
			groups[key] = g
			order = append(order, key)
		}
		g.count++
		if ev.Time.After(g.last.Time) {
			g.last = ev
		}
	}

	var out []Finding
	for _, key := range order {
		g := groups[key]
		if f, ok := kernelFinding(g.kind, g.subject, g.count, g.last, now); ok {
			out = append(out, f)
		}
	}
	return out
}

func kernelFinding(kind, subject string, count int, last collector.KernelEvent, now time.Time) (Finding, bool) {
	times := ""
	if count > 1 {
		times = fmt.Sprintf(" (%d times)", count)
	}
	ago := agoText(now.Sub(last.Time))

	switch kind {
	case collector.KernelOOM:
		why := "The machine ran out of memory."
		if last.CgroupLimit {
			why = "It reached the memory limit of its container or service, not the machine's."
		}
		return Finding{
			ID: "kernel-oom:" + subject, Severity: Critical, Subject: subject,
			Title:  fmt.Sprintf("Process %s was killed by the kernel for lack of memory%s", subject, times),
			Detail: ago + ". " + why,
		}, true
	case collector.KernelSegfault:
		return Finding{
			ID: "kernel-segfault:" + subject, Severity: Warning, Subject: subject,
			Title:  fmt.Sprintf("Process %s crashed with a segmentation fault%s", subject, times),
			Detail: ago,
		}, true
	case collector.KernelHungTask:
		return Finding{
			ID: "kernel-hung-task:" + subject, Severity: Warning, Subject: subject,
			Title:  fmt.Sprintf("Process %s was stuck waiting for a long time%s", subject, times),
			Detail: ago + ". A task blocked this long usually means a disk or network filesystem has stalled.",
		}, true
	case collector.KernelIOError:
		return Finding{
			ID: "kernel-io-error:" + subject, Severity: Critical, Subject: subject,
			Title:  fmt.Sprintf("The kernel reported disk I/O errors on %s%s", subject, times),
			Detail: ago + ". The disk, its cable or the filesystem may be failing.",
		}, true
	}
	return Finding{}, false
}

func agoText(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "just now"
	case d < 2*time.Hour:
		return fmt.Sprintf("%d minutes ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d hours ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%d days ago", int(d.Hours())/24)
	}
}
