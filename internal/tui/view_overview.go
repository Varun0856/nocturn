package tui

import (
	"fmt"
	"slices"
)

func (m Model) overviewLines(w, avail int) []string {
	if !m.haveReading {
		return panel("Overview", []string{dim("collecting…")}, w)
	}
	summary := panel("Summary", m.summaryLines(w-4), w)

	// Wide terminals get the system panel and the findings side by side.
	if w >= 100 {
		lw := (w - 2) / 2
		rw := w - 2 - lw
		sys := panel("System", m.systemLines(lw-4), lw)
		find := panel(m.findingsTitle(), m.findingLines(rw-4, avail-len(summary)-2), rw)
		return slices.Concat(sideBySide(sys, find, lw, 2), summary)
	}
	sys := panel("System", m.systemLines(w-4), w)
	find := panel(m.findingsTitle(), m.findingLines(w-4, avail-len(sys)-len(summary)-2), w)
	return slices.Concat(sys, find, summary)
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
	return append(lines, up)
}

func isUnavailable(err error) bool { return err != nil && errorsIsUnavailable(err) }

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
	return []string{
		fmt.Sprintf("%-*s", labelW, "Containers") + m.containerSummary(inner-labelW),
		fmt.Sprintf("%-*s", labelW, "Services") + m.serviceSummary(inner-labelW),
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
