package tui

import (
	"fmt"
	"strings"

	"github.com/Varun0856/nocturn/internal/collector"
)

const colSep = "  "

func headerRow(labels []string, widths []int) string {
	parts := make([]string, len(labels))
	for i, l := range labels {
		parts[i] = fmt.Sprintf("%-*s", widths[i], clip(l, widths[i]))
	}
	return dim(strings.TrimRight(strings.Join(parts, colSep), " "))
}

func posTitle(base string, cursor, n int) string {
	return fmt.Sprintf("%s · %d/%d", base, clampCursor(cursor, n)+1, n)
}

// tableLines shows a header and as many rows as fit around the cursor, and
// highlights the selected row. avail is the height of the whole panel.
func tableLines(header string, rows []string, cursor, avail, inner int) []string {
	visible := max(avail-3, 1) // the panel's two borders and the column header
	cursor = clampCursor(cursor, len(rows))
	start := scrollStart(cursor, len(rows), visible)

	lines := []string{header}
	for i := start; i < min(start+visible, len(rows)); i++ {
		row := rows[i]
		if i == cursor {
			row = inverse(padRight(stripStyles(row), inner))
		}
		lines = append(lines, row)
	}
	return lines
}

// ---- containers ------------------------------------------------------------

type containerCols struct{ name, state, image, status int }

func containerColsFor(inner int) containerCols {
	const sep = 2
	c := containerCols{name: 22, state: 11}
	if inner >= 80 {
		c.image = 24
	}
	used := c.name + sep + c.state
	if c.image > 0 {
		used += sep + c.image
	}
	switch rest := inner - used - sep; {
	case rest >= 8:
		c.status = rest
	case rest < 0:
		c.name = max(c.name+rest, 8) // too narrow: shorten the name instead
	}
	return c
}

func containerRow(c collector.Container, k containerCols) string {
	name := c.Name
	if name == "" {
		name = c.ID
	}
	parts := []string{
		fmt.Sprintf("%-*s", k.name, clip(name, k.name)),
		stateStyle(c.State)(fmt.Sprintf("%-*s", k.state, clip(c.State, k.state))),
	}
	if k.image > 0 {
		parts = append(parts, dim(fmt.Sprintf("%-*s", k.image, clip(c.Image, k.image))))
	}
	if k.status > 0 {
		parts = append(parts, dim(clip(c.Status, k.status)))
	}
	return strings.Join(parts, colSep)
}

func (m Model) containersLines(w, avail int) []string {
	inner := w - 4
	base := "Containers"
	if m.onlyProblems {
		base += " · problems only"
	}
	if !m.haveReading {
		return panel(base, []string{dim("collecting…")}, w)
	}
	list := m.containerList()
	if len(list) == 0 {
		note := m.containerNote()
		if m.onlyProblems && len(m.reading.Snapshot.Containers) > 0 {
			note = "no containers with problems"
		}
		return panel(base, []string{dim(clip(note, inner))}, w)
	}

	k := containerColsFor(inner)
	labels, widths := []string{"NAME", "STATE"}, []int{k.name, k.state}
	if k.image > 0 {
		labels, widths = append(labels, "IMAGE"), append(widths, k.image)
	}
	if k.status > 0 {
		labels, widths = append(labels, "STATUS"), append(widths, k.status)
	}
	rows := make([]string, len(list))
	for i, c := range list {
		rows[i] = containerRow(c, k)
	}
	cursor := m.cursor[tabContainers]
	return panel(posTitle(base, cursor, len(rows)), tableLines(headerRow(labels, widths), rows, cursor, avail, inner), w)
}

// ---- services --------------------------------------------------------------

type unitCols struct{ unit, active, sub, desc int }

func unitColsFor(inner int) unitCols {
	const sep = 2
	k := unitCols{unit: 30, active: 10, sub: 10}
	switch rest := inner - (k.unit + sep + k.active + sep + k.sub) - sep; {
	case rest >= 8:
		k.desc = rest
	case rest < 0:
		k.unit = max(k.unit+rest, 8)
	}
	return k
}

func unitRow(u collector.Unit, k unitCols) string {
	parts := []string{
		fmt.Sprintf("%-*s", k.unit, clip(u.Name, k.unit)),
		unitActiveStyle(u.Active)(fmt.Sprintf("%-*s", k.active, clip(u.Active, k.active))),
		dim(fmt.Sprintf("%-*s", k.sub, clip(u.Sub, k.sub))),
	}
	if k.desc > 0 {
		parts = append(parts, dim(clip(u.Description, k.desc)))
	}
	return strings.Join(parts, colSep)
}

func (m Model) servicesLines(w, avail int) []string {
	inner := w - 4
	base := "Services"
	if m.onlyProblems {
		base += " · problems only"
	}
	if !m.haveReading {
		return panel(base, []string{dim("collecting…")}, w)
	}
	list := m.unitList()
	if len(list) == 0 {
		note := m.unitNote()
		if m.onlyProblems && len(m.reading.Snapshot.Units) > 0 {
			note = "no services with problems"
		}
		return panel(base, []string{dim(clip(note, inner))}, w)
	}

	k := unitColsFor(inner)
	labels, widths := []string{"UNIT", "ACTIVE", "SUB"}, []int{k.unit, k.active, k.sub}
	if k.desc > 0 {
		labels, widths = append(labels, "DESCRIPTION"), append(widths, k.desc)
	}
	rows := make([]string, len(list))
	for i, u := range list {
		rows[i] = unitRow(u, k)
	}
	cursor := m.cursor[tabServices]
	return panel(posTitle(base, cursor, len(rows)), tableLines(headerRow(labels, widths), rows, cursor, avail, inner), w)
}

// ---- history ---------------------------------------------------------------

type histCols struct{ when, decision, level, cmd int }

func histColsFor(inner int) histCols {
	const sep = 2
	k := histCols{when: 15, decision: 9, level: 11}
	if inner < 60 {
		k.level = 0
	}
	used := k.when + sep + k.decision
	if k.level > 0 {
		used += sep + k.level
	}
	k.cmd = max(inner-used-sep, 0)
	return k
}

func (m Model) historyLines(w, avail int) []string {
	inner := w - 4
	switch {
	case m.deps.History == nil:
		return panel("History", []string{dim("history needs the audit log")}, w)
	case m.historyErr != "":
		return panel("History", []string{red(clip(m.historyErr, inner))}, w)
	case !m.historyLoaded:
		return panel("History", []string{dim("loading…")}, w)
	case len(m.history) == 0:
		return panel("History", []string{dim("no commands have been run yet")}, w)
	}

	k := histColsFor(inner)
	labels, widths := []string{"WHEN", "DECISION"}, []int{k.when, k.decision}
	if k.level > 0 {
		labels, widths = append(labels, "LEVEL"), append(widths, k.level)
	}
	labels, widths = append(labels, "COMMAND"), append(widths, k.cmd)

	rows := make([]string, 0, len(m.history))
	for i := len(m.history) - 1; i >= 0; i-- { // newest first
		e := m.history[i]
		parts := []string{
			fmt.Sprintf("%-*s", k.when, e.Time.Local().Format("Jan 02 15:04:05")),
			decisionStyle(e.Decision)(fmt.Sprintf("%-*s", k.decision, clip(e.Decision, k.decision))),
		}
		if k.level > 0 {
			parts = append(parts, levelStyle(e.Level)(fmt.Sprintf("%-*s", k.level, clip(e.Level, k.level))))
		}
		parts = append(parts, clip(e.Command, k.cmd))
		rows = append(rows, strings.Join(parts, colSep))
	}
	cursor := m.cursor[tabHistory]
	return panel(posTitle("History", cursor, len(rows)), tableLines(headerRow(labels, widths), rows, cursor, avail, inner), w)
}
