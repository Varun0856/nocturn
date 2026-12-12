package tui

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/detector"
)

func (m Model) overviewLines(w, avail int) []string {
	if !m.haveReading {
		return panel("Overview", []string{dim("collecting…")}, w)
	}
	summary := panel("Summary", m.summaryLines(w-4), w)

	// Wide terminals get the machine on the left and the findings on the right.
	if w >= 100 {
		lw := (w - 2) / 2
		rw := w - 2 - lw
		left := panel("System", m.systemLines(lw-4), lw)
		diskRows := min(5, avail-len(summary)-len(left)-2)
		if disks := m.diskLines(lw-4, diskRows); len(disks) > 0 {
			left = append(left, panel("Disks", disks, lw)...)
		}
		find := panel(m.findingsTitle(), m.findingLines(rw-4, avail-len(summary)-2), rw)
		return slices.Concat(sideBySide(left, find, lw, 2), summary)
	}

	sys := panel("System", m.systemLines(w-4), w)
	// Findings matter more than disks, so disks get what is left after a
	// findings panel of a few lines.
	diskRows := min(5, avail-len(summary)-len(sys)-7)
	var disks []string
	if d := m.diskLines(w-4, diskRows); len(d) > 0 {
		disks = panel("Disks", d, w)
	}
	find := panel(m.findingsTitle(), m.findingLines(w-4, avail-len(sys)-len(disks)-len(summary)-2), w)
	return slices.Concat(sys, disks, find, summary)
}

func (m Model) findingsTitle() string { return fmt.Sprintf("Findings · %d", len(m.findings)) }

// ---- gauges ----------------------------------------------------------------

// A gauge line is: label (7) space bar space "100%" two spaces, then free text.
const gaugeFixed = 15

func barWidth(w int) int  { return min(max(w-gaugeFixed-16, 0), 30) }
func tailWidth(w int) int { return max(w-gaugeFixed-barWidth(w), 0) }

// gauge draws "Memory  ████░░░░  42%  3.1/7.5 GiB" in at most w columns. The
// bar shrinks first when space is short.
func gauge(label string, pct, warn, crit float64, extra string, w int) string {
	color := green
	switch {
	case crit > 0 && pct >= crit:
		color = red
	case warn > 0 && pct >= warn:
		color = yellow
	}
	return fmt.Sprintf("%-7s ", label) + color(bar(pct, barWidth(w))) +
		fmt.Sprintf(" %3.0f%%  ", pct) + dim(clip(extra, tailWidth(w)))
}

func (m Model) systemLines(inner int) []string {
	snap := m.reading.Snapshot
	if err := snap.Errors["system"]; err != nil {
		note := "could not read system data"
		if isUnavailable(err) {
			note = "system data needs Linux"
		}
		return []string{dim(clip(note, inner))}
	}

	s, cfg := snap.System, m.deps.Detect
	var lines []string
	if m.reading.HasCPU {
		lines = append(lines, gauge("CPU", m.reading.CPUPercent, 80, 95, spark(m.cpuHist, tailWidth(inner)), inner))
	} else {
		lines = append(lines, fmt.Sprintf("%-7s ", "CPU")+dim("measuring…"))
	}
	used := s.MemTotal - min(s.MemAvailable, s.MemTotal)
	lines = append(lines,
		gauge("Memory", s.MemUsedPercent(), cfg.MemWarn, cfg.MemCrit,
			fmt.Sprintf("%.1f/%.1f GiB", gib(used), gib(s.MemTotal)), inner),
		gauge("Disk", s.DiskUsedPercent(), cfg.DiskWarn, cfg.DiskCrit,
			fmt.Sprintf("%.1f GiB free", gib(s.DiskFree)), inner),
		fmt.Sprintf("%-7s %.2f %.2f %.2f", "Load", s.Load1, s.Load5, s.Load15),
	)
	up := fmt.Sprintf("%-7s %s", "Uptime", uptimeText(s.Uptime))
	if cfg.CPUs > 0 {
		up += fmt.Sprintf(" · %d CPUs", cfg.CPUs)
	}
	lines = append(lines, up)
	if snap.HavePressure {
		lines = append(lines, m.waitingLine(snap.Pressure, inner))
	}
	return lines
}

// waitingLine shows how long work stalled waiting for each resource in the
// last 10 seconds. It answers "is it slow?" better than "is it busy?".
func (m Model) waitingLine(p collector.Pressure, w int) string {
	cfg := m.deps.Detect
	segment := func(name string, v, warn, crit float64) string {
		color := green
		switch {
		case crit > 0 && v >= crit:
			color = red
		case warn > 0 && v >= warn:
			color = yellow
		}
		return name + " " + color(fmt.Sprintf("%.0f%%", v))
	}
	line := fmt.Sprintf("%-7s ", "Waiting") + strings.Join([]string{
		segment("cpu", p.CPUSome, cfg.PSICPUWarn, cfg.PSICPUCrit),
		segment("memory", p.MemorySome, cfg.PSIMemWarn, cfg.PSIMemCrit),
		segment("disk", p.IOSome, cfg.PSIIOWarn, cfg.PSIIOCrit),
	}, "  ")
	return fitLine(line, w)
}

// ---- disks -----------------------------------------------------------------

// diskLines shows the fullest filesystems first, at most maxRows lines.
func (m Model) diskLines(inner, maxRows int) []string {
	list := slices.Clone(m.reading.Snapshot.Filesystems)
	if len(list) == 0 || maxRows < 1 {
		return nil
	}
	slices.SortStableFunc(list, func(a, b collector.Filesystem) int {
		return cmp.Compare(b.UsedPercent(), a.UsedPercent())
	})

	shown, hidden := list, 0
	if len(list) > maxRows {
		shown, hidden = list[:maxRows-1], len(list)-(maxRows-1)
	}
	lines := make([]string, 0, len(shown)+1)
	for _, f := range shown {
		lines = append(lines, diskGauge(f, m.deps.Detect, inner))
	}
	if hidden > 0 {
		lines = append(lines, dim(fmt.Sprintf("… %d more", hidden)))
	}
	return lines
}

// diskGauge draws "/data  ████░░░░  71%  inodes 93% · 290.0 GiB free".
func diskGauge(f collector.Filesystem, cfg detector.Config, w int) string {
	const labelW = 12
	pct := f.UsedPercent()
	color := green
	switch {
	case cfg.DiskCrit > 0 && pct >= cfg.DiskCrit:
		color = red
	case cfg.DiskWarn > 0 && pct >= cfg.DiskWarn:
		color = yellow
	}

	fixed := labelW + 1 + 1 + 4 + 2 // label, spaces, percentage
	barW := min(max(w-fixed-16, 0), 20)
	return fmt.Sprintf("%-*s ", labelW, clip(f.Mount, labelW)) + color(bar(pct, barW)) +
		fmt.Sprintf(" %3.0f%%  ", pct) + diskTail(f, cfg, max(w-fixed-barW, 0))
}

// diskTail is the text after the gauge. When the inodes are running low the
// warning comes first, so it is the last thing to be cut when space is short.
func diskTail(f collector.Filesystem, cfg detector.Config, width int) string {
	free := bytesText(f.FreeBytes) + " free"
	ip := f.InodesUsedPercent()
	if cfg.InodeWarn <= 0 || ip < cfg.InodeWarn {
		return dim(clip(free, width))
	}

	warn := fmt.Sprintf("inodes %.0f%%", ip)
	color := yellow
	if cfg.InodeCrit > 0 && ip >= cfg.InodeCrit {
		color = red
	}
	text := []rune(clip(warn+" · "+free, width))
	n := runeLen(warn)
	if len(text) <= n {
		return color(string(text))
	}
	return color(string(text[:n])) + dim(string(text[n:]))
}

// ---- findings --------------------------------------------------------------

func (m Model) findingLines(inner, budget int) []string {
	if len(m.findings) == 0 {
		return []string{green("no problems found")}
	}
	var items [][]string
	for _, f := range m.findings {
		item := []string{severityStyle(f.Severity)(severityTag(f.Severity)) + " " + clip(f.Title, inner-5)}
		if f.Detail != "" {
			item = append(item, "     "+dim(clip(f.Detail, inner-5)))
		}
		items = append(items, item)
	}
	lines, hidden := takeItems(items, max(budget, 1))
	if hidden > 0 {
		lines = append(lines, dim(fmt.Sprintf("… %d more", hidden)))
	}
	return lines
}

// ---- summary ---------------------------------------------------------------

func (m Model) summaryLines(inner int) []string {
	const labelW = 12
	row := func(label, text string) string { return fmt.Sprintf("%-*s", labelW, label) + text }
	return []string{
		row("Containers", m.containerSummary(inner-labelW)),
		row("Services", m.serviceSummary(inner-labelW)),
		row("Processes", m.processSummary(inner-labelW)),
		row("Network", m.networkSummary(inner-labelW)),
		row("Kernel", m.kernelSummary(inner-labelW)),
	}
}

func (m Model) containerSummary(width int) string {
	snap := m.reading.Snapshot
	if snap.Errors["docker"] != nil {
		return dim(clip(m.containerNote(), width))
	}
	if len(snap.Containers) == 0 {
		return dim("none")
	}
	var running, bad, stopped int
	for _, c := range snap.Containers {
		switch c.State {
		case "running":
			running++
		case "restarting", "dead":
			bad++
		default:
			stopped++
		}
	}
	text := fmt.Sprintf("%d running", running)
	if bad > 0 {
		text += fmt.Sprintf(" · %d restarting or dead", bad)
	}
	if stopped > 0 {
		text += fmt.Sprintf(" · %d stopped", stopped)
	}
	color := green
	switch {
	case bad > 0:
		color = red
	case stopped > 0:
		color = yellow
	}
	return color(clip(text, width))
}

func (m Model) serviceSummary(width int) string {
	snap := m.reading.Snapshot
	if snap.Errors["systemd"] != nil {
		return dim(clip(m.unitNote(), width))
	}
	failed := 0
	for _, u := range snap.Units {
		if u.Active == "failed" {
			failed++
		}
	}
	text := fmt.Sprintf("%d units · %d failed", len(snap.Units), failed)
	if failed > 0 {
		return red(clip(text, width))
	}
	return green(clip(text, width))
}

func isUnavailable(err error) bool { return err != nil && errorsIsUnavailable(err) }

func (m Model) processSummary(width int) string {
	snap := m.reading.Snapshot
	if snap.Errors["processes"] != nil {
		return dim(clip(m.processNote(), width))
	}
	if len(snap.Processes) == 0 {
		return dim("not collected")
	}
	zombies := 0
	for _, p := range snap.Processes {
		if p.State == "Z" {
			zombies++
		}
	}
	text := fmt.Sprintf("%d processes", len(snap.Processes))
	if zombies > 0 {
		return yellow(clip(text+fmt.Sprintf(" · %d zombie", zombies), width))
	}
	return clip(text, width)
}

func (m Model) networkSummary(width int) string {
	snap := m.reading.Snapshot
	if snap.Errors["network"] != nil {
		return dim(clip(m.networkNote(), width))
	}
	n := snap.Network
	if n.TCP == nil {
		return dim("not collected")
	}
	exposed := 0
	var risky string
	for _, l := range n.Listeners {
		if l.Exposed() {
			exposed++
		}
		if what, ok := riskyExposed(l); ok && risky == "" {
			risky = what
		}
	}
	text := fmt.Sprintf("%d listening · %d reachable from other machines", len(n.Listeners), exposed)
	switch {
	case risky != "":
		return boldRed(clip(text+" · "+risky+" is open to everyone!", width))
	case exposed > 0:
		return yellow(clip(text, width))
	}
	return clip(text, width)
}

func (m Model) kernelSummary(width int) string {
	snap := m.reading.Snapshot
	if err := snap.Errors["kernel"]; err != nil {
		note := "could not read kernel messages"
		if isUnavailable(err) {
			note = "unavailable: reading them needs access to the journal"
		}
		return dim(clip(note, width))
	}
	if len(snap.KernelEvents) == 0 {
		return green(clip("no out-of-memory kills, crashes or disk errors since boot", width))
	}

	counts := map[string]int{}
	serious := false
	for _, ev := range snap.KernelEvents {
		counts[ev.Kind]++
		if ev.Kind == collector.KernelOOM || ev.Kind == collector.KernelIOError {
			serious = true
		}
	}
	kinds := make([]string, 0, len(counts))
	for kind := range counts {
		kinds = append(kinds, kind)
	}
	slices.SortFunc(kinds, func(a, b string) int {
		if c := cmp.Compare(counts[b], counts[a]); c != 0 {
			return c
		}
		return strings.Compare(a, b)
	})
	parts := make([]string, len(kinds))
	for i, kind := range kinds {
		parts[i] = fmt.Sprintf("%d %s", counts[kind], kind)
	}
	text := clip(strings.Join(parts, " · "), width)
	if serious {
		return red(text)
	}
	return yellow(text)
}
