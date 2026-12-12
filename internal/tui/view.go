package tui

import (
	"fmt"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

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
	w := m.cols()
	head := m.headerLines(w)
	foot := m.footerLines(w)

	avail := 1 << 20 // unknown height: no limit
	if m.height > 0 {
		avail = max(m.height-len(head)-len(foot), 0)
	}

	body := m.bodyLines(w, avail)
	if m.height > 0 {
		if len(body) > avail {
			body = body[:avail] // the footer must never be pushed off screen
		}
		for len(body) < avail {
			body = append(body, "") // and it stays at the bottom
		}
	}
	return strings.Join(slices.Concat(head, body, foot), "\n")
}

func (m Model) bodyLines(w, avail int) []string {
	switch {
	case m.help:
		return m.helpLines(w, avail)
	case m.screen == screenAdvice:
		return m.adviceLines(w, avail)
	case m.screen == screenLogs:
		return m.logLines(w, avail)
	}
	switch m.tab {
	case tabContainers:
		return m.containersLines(w, avail)
	case tabServices:
		return m.servicesLines(w, avail)
	case tabProcesses:
		return m.processesLines(w, avail)
	case tabNetwork:
		return m.networkLines(w, avail)
	case tabHistory:
		return m.historyLines(w, avail)
	}
	return m.overviewLines(w, avail)
}

// ---- header and footer -----------------------------------------------------

func (m Model) headerLines(w int) []string {
	left := bold("nocturn")
	if m.deps.Host != "" {
		left += "  " + dim(clip(m.deps.Host, 24))
	}
	left += "  " + m.healthBadge()

	var right string
	switch {
	case !m.haveReading:
		right = dim("collecting…")
	case m.refreshing:
		right = dim("updated " + m.reading.Snapshot.Time.Format("15:04:05") + " · refreshing…")
	default:
		right = dim("updated " + m.reading.Snapshot.Time.Format("15:04:05"))
	}

	second := dim(strings.Repeat("─", w))
	if m.screen == screenTabs && !m.help {
		second = m.tabBar(w)
	}
	return []string{fitLine(joinLR(left, right, w), w), fitLine(second, w)}
}

// healthBadge is the one-glance answer to "is everything fine?".
func (m Model) healthBadge() string {
	if !m.haveReading {
		return dim("● …")
	}
	var crit, warn int
	for _, f := range m.findings {
		switch f.Severity {
		case detector.Critical:
			crit++
		case detector.Warning:
			warn++
		}
	}
	switch {
	case crit > 0:
		s := boldRed(fmt.Sprintf("● %d critical", crit))
		if warn > 0 {
			s += dim(" · ") + yellow(fmt.Sprintf("%d warning", warn))
		}
		return s
	case warn > 0:
		return yellow(fmt.Sprintf("● %d warning", warn))
	}
	return green("● healthy")
}

func (m Model) tabLabel(i int, counts bool) string {
	label := fmt.Sprintf(" %d %s", i+1, tabNames[i])
	if counts {
		snap := m.reading.Snapshot
		switch tabID(i) {
		case tabContainers:
			label += fmt.Sprintf(" (%d)", len(snap.Containers))
		case tabServices:
			label += fmt.Sprintf(" (%d)", len(snap.Units))
		case tabProcesses:
			label += fmt.Sprintf(" (%d)", len(snap.Processes))
		case tabNetwork:
			label += fmt.Sprintf(" (%d)", len(snap.Network.Listeners))
		case tabHistory:
			if m.historyLoaded {
				label += fmt.Sprintf(" (%d)", len(m.history))
			}
		}
	}
	return label + " "
}

// tabBar shows every tab if they fit, then without counts, and finally only
// the current one.
func (m Model) tabBar(w int) string {
	render := func(counts bool) (string, int) {
		var parts []string
		width := 0
		for i := 0; i < int(numTabs); i++ {
			label := m.tabLabel(i, counts)
			width += runeLen(label)
			if tabID(i) == m.tab {
				parts = append(parts, inverse(label))
			} else {
				parts = append(parts, dim(label))
			}
		}
		return strings.Join(parts, " "), width + len(parts) - 1
	}
	if s, width := render(true); width <= w {
		return s
	}
	if s, width := render(false); width <= w {
		return s
	}
	return inverse(m.tabLabel(int(m.tab), false))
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
	return append(lines, dim(clip(m.keyHints(), w)))
}

func (m Model) keyHints() string {
	switch {
	case m.help:
		return "esc close help"
	case m.screen == screenAdvice:
		return "esc back   1-9 run a suggestion   ? help   ctrl+c quit"
	case m.screen == screenLogs:
		return "↑↓ scroll   pgup/pgdn page   g/G top/bottom   w wrap   r reload   esc back"
	}
	switch m.tab {
	case tabContainers, tabServices:
		return "↑↓ select   l logs   R restart   S stop   s start   f problems   e explain   ? help   q quit"
	case tabProcesses:
		return "↑↓ select   c cpu   m memory   p pid   t tree   f kernel threads   e explain   ? help   q quit"
	case tabNetwork:
		return "↑↓ select   f reachable only   tab switch   e explain   ? help   q quit"
	case tabHistory:
		return "↑↓ scroll   tab switch   e explain   ? help   q quit"
	}
	return "tab switch   e explain   r refresh   ? help   q quit"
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
		return boldRed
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
		return boldRed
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

func unitActiveStyle(active string) func(string) string {
	switch active {
	case "failed":
		return red
	case "active":
		return green
	case "activating":
		return yellow
	default:
		return dim
	}
}

func decisionStyle(decision string) func(string) string {
	switch decision {
	case "approved", "auto", "executed":
		return green
	case "denied":
		return yellow
	case "failed":
		return red
	default:
		return dim
	}
}

func levelStyle(level string) func(string) string {
	switch level {
	case "read":
		return green
	case "write":
		return yellow
	default:
		return boldRed
	}
}
