package tui

import (
	"cmp"
	"errors"
	"slices"
	"strings"

	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/redact"
)

func clampCursor(c, n int) int {
	if n <= 0 {
		return 0
	}
	return max(min(c, n-1), 0)
}

func errorsIsUnavailable(err error) bool { return errors.Is(err, collector.ErrUnavailable) }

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

// ---- processes -------------------------------------------------------------

// maskProcesses returns the processes with secrets in their command lines
// masked. The input is not changed.
func maskProcesses(ps []collector.Process) []collector.Process {
	if len(ps) == 0 {
		return ps
	}
	out := make([]collector.Process, len(ps))
	for i, p := range ps {
		if p.Cmdline != "" {
			p.Cmdline, _ = redact.Secrets(p.Cmdline)
		}
		out[i] = p
	}
	return out
}

func procOrder(s procSort) func(a, b collector.Process) int {
	switch s {
	case sortMemory:
		return func(a, b collector.Process) int {
			if c := cmp.Compare(b.RSSBytes, a.RSSBytes); c != 0 {
				return c
			}
			return cmp.Compare(a.PID, b.PID)
		}
	case sortPID:
		return func(a, b collector.Process) int { return cmp.Compare(a.PID, b.PID) }
	}
	return func(a, b collector.Process) int {
		if c := cmp.Compare(b.CPUPercent, a.CPUPercent); c != 0 {
			return c
		}
		if c := cmp.Compare(b.RSSBytes, a.RSSBytes); c != 0 {
			return c
		}
		return cmp.Compare(a.PID, b.PID)
	}
}

// processList is what the Processes tab shows, in display order. Kernel
// threads are hidden unless asked for, but zombies always show: they are
// the interesting ones.
func (m Model) processList() []collector.TreeRow {
	procs := m.reading.Snapshot.Processes
	if !m.showKernelThreads {
		procs = slices.DeleteFunc(slices.Clone(procs), func(p collector.Process) bool {
			return p.Cmdline == "" && p.State != "Z"
		})
	}
	if m.procTree {
		return collector.ProcessTree(procs)
	}
	sorted := slices.Clone(procs)
	slices.SortFunc(sorted, procOrder(m.procSort))
	rows := make([]collector.TreeRow, len(sorted))
	for i, p := range sorted {
		rows[i] = collector.TreeRow{Process: p}
	}
	return rows
}

// syncProcessCursor keeps the selection on the same process when the list is
// reordered by a refresh, a sort change or a filter change.
func (m Model) syncProcessCursor() Model {
	rows := m.processList()
	if len(rows) == 0 {
		m.cursor[tabProcesses] = 0
		return m
	}
	if m.procPID != 0 {
		for i, r := range rows {
			if r.PID == m.procPID {
				m.cursor[tabProcesses] = i
				return m
			}
		}
	}
	m.cursor[tabProcesses] = clampCursor(m.cursor[tabProcesses], len(rows))
	if m.procPID != 0 { // the process we were on is gone
		m.procPID = rows[m.cursor[tabProcesses]].PID
	}
	return m
}

func (m Model) processNote() string {
	err := m.reading.Snapshot.Errors["processes"]
	switch {
	case errorsIsUnavailable(err):
		return "processes are only available on Linux"
	case err != nil:
		return "could not read processes"
	case len(m.reading.Snapshot.Processes) > 0:
		return "no processes to show (press f to include kernel threads)"
	}
	return "no processes"
}

// ---- network ---------------------------------------------------------------

// riskyPorts are services that should rarely be open to the whole network.
var riskyPorts = map[int]string{
	3306:  "MySQL",
	5432:  "PostgreSQL",
	5984:  "CouchDB",
	6379:  "Redis",
	9200:  "Elasticsearch",
	11211: "Memcached",
	27017: "MongoDB",
	2375:  "Docker API without TLS",
}

func riskyExposed(l collector.Listener) (string, bool) {
	if l.Proto != "tcp" || !l.Exposed() {
		return "", false
	}
	what, ok := riskyPorts[l.Port]
	return what, ok
}

// listenerList is what the Network tab shows: sockets reachable from other
// machines first, then by port.
func (m Model) listenerList() []collector.Listener {
	list := slices.Clone(m.reading.Snapshot.Network.Listeners)
	if m.onlyExposed {
		list = slices.DeleteFunc(list, func(l collector.Listener) bool { return !l.Exposed() })
	}
	slices.SortStableFunc(list, func(a, b collector.Listener) int {
		if ae, be := a.Exposed(), b.Exposed(); ae != be {
			if ae {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(a.Port, b.Port); c != 0 {
			return c
		}
		return strings.Compare(a.Proto, b.Proto)
	})
	return list
}

func (m Model) networkNote() string {
	err := m.reading.Snapshot.Errors["network"]
	switch {
	case errorsIsUnavailable(err):
		return "network information is only available on Linux"
	case err != nil:
		return "could not read network information"
	case m.onlyExposed && len(m.reading.Snapshot.Network.Listeners) > 0:
		return "nothing is reachable from other machines"
	}
	return "nothing is listening"
}

// ---- selection and notes ---------------------------------------------------

func (m Model) listLen() int {
	switch m.tab {
	case tabContainers:
		return len(m.containerList())
	case tabServices:
		return len(m.unitList())
	case tabProcesses:
		return len(m.processList())
	case tabNetwork:
		return len(m.listenerList())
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
