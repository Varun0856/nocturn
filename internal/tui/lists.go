package tui

import (
	"errors"
	"slices"
	"strings"

	"github.com/Varun0856/nocturn/internal/collector"
)

func clampCursor(c, n int) int {
	if n <= 0 {
		return 0
	}
	return max(min(c, n-1), 0)
}

func stateRank(state string) int {
	if state == "running" {
		return 1
	}
	return 0
}

func unitRank(active string) int {
	switch active {
	case "failed":
		return 0
	case "activating":
		return 1
	case "active":
		return 2
	default:
		return 3
	}
}

// containerList is what the Containers tab shows, in display order:
// problems first, then by name.
func (m Model) containerList() []collector.Container {
	list := slices.Clone(m.reading.Snapshot.Containers)
	if m.onlyProblems {
		list = slices.DeleteFunc(list, func(c collector.Container) bool {
			return c.State == "running" && !strings.Contains(c.Status, "(unhealthy)")
		})
	}
	slices.SortStableFunc(list, func(a, b collector.Container) int {
		if c := stateRank(a.State) - stateRank(b.State); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	return list
}

// unitList is what the Services tab shows: failed first, then by name.
func (m Model) unitList() []collector.Unit {
	list := slices.Clone(m.reading.Snapshot.Units)
	if m.onlyProblems {
		list = slices.DeleteFunc(list, func(u collector.Unit) bool {
			return u.Active != "failed" && u.Active != "activating"
		})
	}
	slices.SortStableFunc(list, func(a, b collector.Unit) int {
		if c := unitRank(a.Active) - unitRank(b.Active); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	return list
}

func (m Model) listLen() int {
	switch m.tab {
	case tabContainers:
		return len(m.containerList())
	case tabServices:
		return len(m.unitList())
	case tabHistory:
		return len(m.history)
	}
	return 0
}

// The selected row, if any. The cursor is clamped here because the list can
// shrink between refreshes.
func (m Model) selectedContainer() (collector.Container, bool) {
	list := m.containerList()
	if len(list) == 0 {
		return collector.Container{}, false
	}
	return list[clampCursor(m.cursor[tabContainers], len(list))], true
}

func (m Model) selectedUnit() (collector.Unit, bool) {
	list := m.unitList()
	if len(list) == 0 {
		return collector.Unit{}, false
	}
	return list[clampCursor(m.cursor[tabServices], len(list))], true
}

func (m Model) containerNote() string {
	err := m.reading.Snapshot.Errors["docker"]
	switch {
	case errors.Is(err, collector.ErrUnavailable):
		return "docker not available"
	case err != nil:
		return "could not read docker"
	}
	return "no containers"
}

func (m Model) unitNote() string {
	err := m.reading.Snapshot.Errors["systemd"]
	switch {
	case errors.Is(err, collector.ErrUnavailable):
		return "systemd not available"
	case err != nil:
		return "could not read systemd units"
	}
	return "no services"
}

func errorsIsUnavailable(err error) bool { return errors.Is(err, collector.ErrUnavailable) }
