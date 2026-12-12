package tui

import (
	"fmt"
	"strings"
)

// ---- explain ---------------------------------------------------------------

func (m Model) adviceLines(w, avail int) []string {
	inner := w - 4
	title := "Explain"
	if m.deps.Model != "" {
		title += " · " + m.deps.Model
	}

	var lines []string
	switch {
	case m.asking:
		lines = []string{dim("waiting for the model…")}
	case m.adviceErr != "":
		for _, l := range wrap(m.adviceErr, inner) {
			lines = append(lines, red(l))
		}
	case m.advice == nil:
		lines = []string{dim("nothing yet")}
	default:
		lines = m.adviceBody(inner, avail)
	}
	if m.height > 0 {
		lines = limitLines(lines, max(avail-2, 1))
	}
	return panel(title, lines, w)
}

func (m Model) adviceBody(inner, avail int) []string {
	a := m.advice
	textMax := 1 << 20
	if m.height > 0 {
		textMax = max((avail-2)/3, 4) // keep room for the suggestions
	}

	var lines []string
	if a.Unstructured {
		lines = append(lines, dim(clip("(the model did not use the expected format; this is its raw answer)", inner)))
	}
	if a.Summary != "" {
		lines = append(lines, bold("Summary"))
		lines = append(lines, limitLines(indentAll(wrap(a.Summary, inner-2), "  "), textMax)...)
	}
	if len(a.Causes) > 0 {
		lines = append(lines, bold("Likely causes"))
		var causes []string
		for _, c := range a.Causes {
			for i, l := range wrap(c, inner-4) {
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
		lines = append(lines, bold(head)+dim(clip(" (each one still needs your approval)", inner-len(head))))
		for i, s := range a.Suggestions {
			tag := "[" + s.Level.String() + "]"
			prefix := fmt.Sprintf("  %d. ", i+1)
			room := inner - runeLen(prefix) - runeLen(tag) - 1
			lines = append(lines, prefix+riskStyle(s.Level)(tag)+" "+clip(s.Command, room))
			if s.Reason != "" {
				lines = append(lines, "     "+dim(clip(s.Reason, inner-5)))
			}
		}
	}
	if a.Dropped > 0 {
		lines = append(lines, dim(clip(fmt.Sprintf("%d suggestion(s) dropped: not a single plain command", a.Dropped), inner)))
	}
	if a.Redacted > 0 {
		lines = append(lines, dim(clip(fmt.Sprintf("%d possible secret(s) were masked before sending", a.Redacted), inner)))
	}

	if m.lastCmd != "" {
		lines = append(lines, bold("Last command")+dim(clip(": "+m.lastCmd, inner-12)))
		if strings.TrimSpace(m.output) != "" {
			out := strings.Split(strings.TrimRight(m.output, "\n"), "\n")
			if len(out) > 8 {
				out = out[len(out)-8:]
			}
			for _, l := range out {
				lines = append(lines, "  "+clip(l, inner-2))
			}
		}
	}
	return lines
}

// ---- logs ------------------------------------------------------------------

// logDisplay is the log as it will be drawn: each line cut to fit, or
// wrapped onto several lines when wrapping is on.
func (m Model) logDisplay(inner int) []string {
	var out []string
	for _, l := range m.logs.lines {
		if m.logs.wrap {
			out = append(out, wrap(l, inner)...)
		} else {
			out = append(out, clip(l, inner))
		}
	}
	return out
}

// colorizeLog highlights lines that look like errors or warnings.
func colorizeLog(line string) string {
	lower := strings.ToLower(line)
	for _, word := range []string{"error", "fatal", "panic", "critical", "exception", "fail"} {
		if strings.Contains(lower, word) {
			return red(line)
		}
	}
	if strings.Contains(lower, "warn") {
		return yellow(line)
	}
	return line
}

func (m Model) logLines(w, avail int) []string {
	inner := w - 4
	title := "Logs · " + m.logs.title

	switch {
	case m.logs.loading:
		return panel(title, []string{dim("loading…")}, w)
	case m.logs.err != "":
		var lines []string
		for _, l := range wrap(m.logs.err, inner) {
			lines = append(lines, red(l))
		}
		return panel(title, lines, w)
	case len(m.logs.lines) == 0:
		return panel(title, []string{dim("no log lines")}, w)
	}

	display := m.logDisplay(inner)
	rows := max(avail-2, 1)
	maxTop := max(len(display)-rows, 0)
	top := max(min(m.logs.top, maxTop), 0) // a top of "bottom" resolves to maxTop
	end := min(top+rows, len(display))

	lines := make([]string, 0, end-top)
	for _, l := range display[top:end] {
		lines = append(lines, colorizeLog(l))
	}
	return panel(fmt.Sprintf("%s · %d-%d of %d", title, top+1, end, len(display)), lines, w)
}

// ---- help ------------------------------------------------------------------

func (m Model) helpLines(w, avail int) []string {
	key := func(keys, what string) string { return fmt.Sprintf("  %-16s %s", keys, what) }
	lines := []string{
		bold("Move around"),
		key("tab  shift+tab", "next / previous tab (or press 1-6)"),
		key("↑ ↓   j k", "move the selection"),
		key("pgup  pgdn", "move a page"),
		key("g  G", "first / last"),
		"",
		bold("Containers and services"),
		key("l  enter", "show logs (then w wraps lines, r reloads)"),
		key("R  S  s", "restart, stop, start the selected one (asks first)"),
		key("f", "show only problems"),
		"",
		bold("Processes"),
		key("c  m  p", "sort by CPU, memory or pid"),
		key("t", "show the process tree"),
		key("f", "show or hide kernel threads"),
		"",
		bold("Network"),
		key("f", "show only what other machines can reach"),
		"",
		bold("Anywhere"),
		key("e", "explain the findings with your local model"),
		key("r", "refresh now"),
		key("?", "this help"),
		key("q  ctrl+c", "quit"),
		"",
		dim("Anything that changes the machine asks for your approval first,"),
		dim("and every decision is written to the audit log (tab 6)."),
	}
	if m.height > 0 {
		lines = limitLines(lines, max(avail-2, 1))
	}
	return panel("Help", lines, w)
}
