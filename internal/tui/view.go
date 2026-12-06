package tui

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/detector"
	"github.com/Varun0856/nocturn/internal/safety"
)

// View implements tea.Model.
func (m Model) View() tea.View {
	v := tea.NewView(m.render())
	v.AltScreen = true
	v.WindowTitle = "nocturn"
	return v
}

func (m Model) render() string {
	w := m.width
	if w <= 0 {
		w = 80
	}
	head := m.headerLines(w)
	foot := m.footerLines(w)

	avail := 1 << 20 // unknown height: no limit
	if m.height > 0 {
		avail = max(m.height-len(head)-len(foot)-1, 0)
	}

	var body []string
	if m.mode == modeAdvice {
		body = m.adviceLines(w, avail)
	} else {
		body = m.dashboardLines(w, avail)
	}
	return strings.Join(slices.Concat(head, body, []string{""}, foot), "\n")
}

func (m Model) headerLines(w int) []string {
	text := "nocturn"
	if m.deps.Host != "" {
		text += "  " + m.deps.Host
	}
	switch {
	case !m.haveReading:
		text += "  collecting…"
	default:
		text += "  updated " + m.reading.Snapshot.Time.Format("15:04:05")
		if m.refreshing {
			text += "  refreshing…"
		}
	}
	return []string{bold(clip(text, w)), dim(strings.Repeat("─", w))}
}

func (m Model) footerLines(w int) []string {
	if m.approval != nil {
		return m.modalLines(w)
	}
	var lines []string
	switch {
	case m.asking:
		lines = append(lines, cyan(clip("asking the model… this can take a while", w)))
	case m.running:
		lines = append(lines, cyan("running…"))
	case m.status != "" && m.statusErr:
		lines = append(lines, red(clip(m.status, w)))
	case m.status != "":
		lines = append(lines, green(clip(m.status, w)))
	}
	keys := "e explain   r refresh   q quit"
	if m.mode == modeAdvice {
		keys = "esc back   1-9 run a suggestion   ctrl+c quit"
	}
	return append(lines, dim(clip(keys, w)))
}

// modalLines is the approval box. The command is wrapped, never cut off, so
// the person approves exactly what they can see.
func (m Model) modalLines(w int) []string {
	p := m.approval.proposal
	lines := []string{bold(yellow(clip("Approval needed: nothing runs until you decide", w)))}

	for i, l := range wrap(p.Command, w-11) {
		prefix := "  command  "
		if i > 0 {
			prefix = "           "
		}
		lines = append(lines, prefix+l)
	}
	level := p.Level.String()
	lines = append(lines, "  risk     "+riskStyle(p.Level)(level)+
		dim(clip(" ("+p.Reason+")", w-11-runeLen(level))))
	if p.Why != "" {
		lines = append(lines, "  why      "+dim(clip(p.Why, w-11)))
	}

	if p.Level >= safety.Destructive {
		lines = append(lines, "  "+clip(`type "yes" then Enter to run, Esc to cancel: `+m.approval.typed+"_", w-2))
	} else {
		lines = append(lines, "  "+clip("press y to run, n to cancel", w-2))
	}
	return lines
}

// ---- dashboard -------------------------------------------------------------

func (m Model) dashboardLines(w, avail int) []string {
	sys := m.systemLines(w)
	svc := m.serviceLines(w)
	findItems := m.findingItems(w)
	contItems := m.containerItems(w)

	var emptyFind, emptyCont []string
	switch {
	case !m.haveReading:
		emptyFind = []string{dim("  collecting…")}
	case len(findItems) == 0:
		emptyFind = []string{"  " + green("no problems found")}
	}
	if m.haveReading && len(contItems) == 0 {
		emptyCont = []string{dim("  " + m.containerNote())}
	}

	// Two headings and three blank lines sit between the sections.
	fixed := len(sys) + len(svc) + 2 + 3 + len(emptyFind) + len(emptyCont)
	room := 1 << 20
	if m.height > 0 {
		room = max(avail-fixed, 0)
	}

	// Findings matter most, so they get the larger share.
	findBudget := room
	if len(findItems) > 0 && len(contItems) > 0 {
		findBudget = max(room*6/10, min(room, 3))
	}
	findLines, findHidden := takeItems(findItems, findBudget)
	if findHidden > 0 && findBudget > 0 {
		findLines = append(findLines, dim(fmt.Sprintf("  … %d more", findHidden)))
	}

	contBudget := max(room-len(findLines), 0)
	contLines, contHidden := takeItems(contItems, contBudget)
	if contHidden > 0 && contBudget > 0 {
		contLines = append(contLines, dim(fmt.Sprintf("  … %d more", contHidden)))
	}

	findHead := heading(fmt.Sprintf("FINDINGS (%d)", len(m.findings)))
	contHead := heading(fmt.Sprintf("CONTAINERS (%d)", len(m.reading.Snapshot.Containers)))

	return slices.Concat(
		sys, []string{""},
		[]string{findHead}, emptyFind, findLines, []string{""},
		[]string{contHead}, emptyCont, contLines, []string{""},
		svc,
	)
}

func (m Model) systemLines(w int) []string {
	lines := []string{heading("SYSTEM")}
	if !m.haveReading {
		return append(lines, dim("  collecting…"))
	}
	snap := m.reading.Snapshot
	if err := snap.Errors["system"]; err != nil {
		note := "could not read system data"
		if errors.Is(err, collector.ErrUnavailable) {
			note = "system data needs Linux"
		}
		return append(lines, dim("  "+clip(note, w-2)))
	}

	s, cfg := snap.System, m.deps.Detect
	if m.reading.HasCPU {
		lines = append(lines, gauge("CPU", m.reading.CPUPercent, 80, 95, "", w))
	} else {
		lines = append(lines, fmt.Sprintf("  %-7s ", "CPU")+dim("measuring…"))
	}
	lines = append(lines,
		gauge("Memory", s.MemUsedPercent(), cfg.MemWarn, cfg.MemCrit,
			fmt.Sprintf("%.1f GiB free of %.1f GiB", gib(s.MemAvailable), gib(s.MemTotal)), w),
		gauge("Disk", s.DiskUsedPercent(), cfg.DiskWarn, cfg.DiskCrit,
			fmt.Sprintf("%.1f GiB free of %.1f GiB", gib(s.DiskFree), gib(s.DiskTotal)), w),
	)

	load := fmt.Sprintf("  %-7s %.2f %.2f %.2f   up %s", "Load", s.Load1, s.Load5, s.Load15, uptimeText(s.Uptime))
	if cfg.CPUs > 0 {
		load += fmt.Sprintf("   %d CPUs", cfg.CPUs)
	}
	return append(lines, clip(load, w))
}

// gauge draws "  Memory  ████░░░░  42%  3.1 GiB free of 7.5 GiB" in at most w
// characters. The bar shrinks first when the window is narrow.
func gauge(label string, pct, warn, crit float64, extra string, w int) string {
	avail := w - 17 // everything except the bar and the extra text
	barW := min(max(avail-16, 0), 30)

	color := green
	switch {
	case crit > 0 && pct >= crit:
		color = red
	case warn > 0 && pct >= warn:
		color = yellow
	}
	tail := clip(extra, max(avail-barW, 0))
	return fmt.Sprintf("  %-7s ", label) + color(bar(pct, barW)) + fmt.Sprintf(" %3.0f%%  ", pct) + dim(tail)
}

func (m Model) findingItems(w int) [][]string {
	var items [][]string
	for _, f := range m.findings {
		item := []string{"  " + severityStyle(f.Severity)(severityTag(f.Severity)) + " " + clip(f.Title, w-7)}
		if f.Detail != "" {
			item = append(item, "       "+dim(clip(f.Detail, w-7)))
		}
		items = append(items, item)
	}
	return items
}

func (m Model) containerItems(w int) [][]string {
	list := slices.Clone(m.reading.Snapshot.Containers)
	// Containers that are not running come first: they are the interesting ones.
	slices.SortStableFunc(list, func(a, b collector.Container) int {
		return stateRank(a.State) - stateRank(b.State)
	})

	var items [][]string
	for _, c := range list {
		name := c.Name
		if name == "" {
			name = c.ID
		}
		line := fmt.Sprintf("  %-18s ", clip(name, 18)) +
			stateStyle(c.State)(fmt.Sprintf("%-10s", clip(c.State, 10))) + " " +
			dim(clip(c.Status, max(w-32, 0)))
		items = append(items, []string{line})
	}
	return items
}

func stateRank(state string) int {
	if state == "running" {
		return 1
	}
	return 0
}

func (m Model) containerNote() string {
	if errors.Is(m.reading.Snapshot.Errors["docker"], collector.ErrUnavailable) {
		return "docker not available"
	}
	if m.reading.Snapshot.Errors["docker"] != nil {
		return "could not read docker"
	}
	return "no containers"
}

func (m Model) serviceLines(w int) []string {
	lines := []string{heading("SERVICES")}
	if !m.haveReading {
		return append(lines, dim("  collecting…"))
	}
	snap := m.reading.Snapshot
	if err := snap.Errors["systemd"]; err != nil {
		note := "could not read systemd units"
		if errors.Is(err, collector.ErrUnavailable) {
			note = "systemd not available"
		}
		return append(lines, dim("  "+clip(note, w-2)))
	}

	var failed []string
	for _, u := range snap.Units {
		if u.Active == "failed" {
			failed = append(failed, u.Name)
		}
	}
	summary := fmt.Sprintf("%d units, %d failed", len(snap.Units), len(failed))
	if len(failed) == 0 {
		return append(lines, "  "+green(clip(summary, w-2)))
	}

	names := failed
	more := ""
	if len(names) > 3 {
		names, more = failed[:3], ", …"
	}
	return append(lines,
		"  "+red(clip(summary, w-2)),
		"  "+dim(clip("failed: "+strings.Join(names, ", ")+more, w-2)),
	)
}

// ---- explain ---------------------------------------------------------------

func (m Model) adviceLines(w, avail int) []string {
	title := "EXPLAIN"
	if m.deps.Model != "" {
		title += " · " + m.deps.Model
	}
	lines := []string{heading(clip(title, w))}

	switch {
	case m.asking:
		return append(lines, dim("  waiting for the model…"))
	case m.adviceErr != "":
		for _, l := range wrap(m.adviceErr, w-2) {
			lines = append(lines, "  "+red(l))
		}
		return lines
	case m.advice == nil:
		return append(lines, dim("  nothing yet"))
	}

	a := m.advice
	textMax := 1 << 20
	if m.height > 0 {
		textMax = max(avail/3, 4) // keep room for the suggestions
	}

	if a.Unstructured {
		lines = append(lines, dim(clip("  (the model did not use the expected format; this is its raw answer)", w)))
	}
	if a.Summary != "" {
		lines = append(lines, bold("Summary"))
		lines = append(lines, limitLines(indentAll(wrap(a.Summary, w-2), "  "), textMax)...)
	}
	if len(a.Causes) > 0 {
		lines = append(lines, bold("Likely causes"))
		var causes []string
		for _, c := range a.Causes {
			for i, l := range wrap(c, w-4) {
				prefix := "    "
				if i == 0 {
					prefix = "  - "
				}
				causes = append(causes, prefix+l)
			}
		}
		lines = append(lines, limitLines(causes, textMax)...)
	}

	if len(a.Suggestions) > 0 {
		const head = "Suggested commands"
		lines = append(lines, bold(head)+dim(clip(" (each one still needs your approval)", w-len(head))))
		for i, s := range a.Suggestions {
			tag := "[" + s.Level.String() + "]"
			prefix := fmt.Sprintf("  %d. ", i+1)
			room := w - runeLen(prefix) - runeLen(tag) - 1
			lines = append(lines, prefix+riskStyle(s.Level)(tag)+" "+clip(s.Command, room))
			if s.Reason != "" {
				lines = append(lines, "     "+dim(clip(s.Reason, w-5)))
			}
		}
	}
	if a.Dropped > 0 {
		lines = append(lines, dim(clip(fmt.Sprintf("  %d suggestion(s) dropped: not a single plain command", a.Dropped), w)))
	}
	if a.Redacted > 0 {
		lines = append(lines, dim(clip(fmt.Sprintf("  %d possible secret(s) were masked before sending", a.Redacted), w)))
	}

	if m.lastCmd != "" {
		lines = append(lines, bold("Last command")+dim(clip(": "+m.lastCmd, w-12)))
		if strings.TrimSpace(m.output) != "" {
			out := strings.Split(strings.TrimRight(m.output, "\n"), "\n")
			if len(out) > 8 {
				out = out[len(out)-8:]
			}
			for _, l := range out {
				lines = append(lines, "  "+clip(l, w-2))
			}
		}
	}

	if m.height > 0 && avail > 0 {
		lines = limitLines(lines, avail)
	}
	return lines
}

func limitLines(lines []string, n int) []string {
	if n <= 0 || len(lines) <= n {
		return lines
	}
	return append(slices.Clone(lines[:n-1]), dim("  …"))
}

func indentAll(lines []string, prefix string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = prefix + l
	}
	return out
}

// ---- styles ----------------------------------------------------------------

func severityTag(s detector.Severity) string {
	switch s {
	case detector.Critical:
		return "CRIT"
	case detector.Warning:
		return "WARN"
	default:
		return "INFO"
	}
}

func severityStyle(s detector.Severity) func(string) string {
	switch s {
	case detector.Critical:
		return func(t string) string { return bold(red(t)) }
	case detector.Warning:
		return yellow
	default:
		return cyan
	}
}

func riskStyle(l safety.Level) func(string) string {
	switch l {
	case safety.Read:
		return green
	case safety.Write:
		return yellow
	default:
		return func(t string) string { return bold(red(t)) }
	}
}

func stateStyle(state string) func(string) string {
	switch state {
	case "running":
		return green
	case "restarting", "dead":
		return red
	case "exited":
		return yellow
	default:
		return dim
	}
}
