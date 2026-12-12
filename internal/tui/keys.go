package tui

import (
	"fmt"
	"regexp"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/Varun0856/nocturn/internal/detector"
	"github.com/Varun0856/nocturn/internal/safety"
)

// validName is what we are willing to put into a command as a container or
// unit name. A name with a space would be split into two arguments and act
// on the wrong thing.
var validName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@:-]*$`)

func (m Model) cols() int {
	if m.width <= 0 {
		return 80
	}
	return m.width
}

func (m Model) pageSize() int {
	if m.height <= 0 {
		return 10
	}
	return max(m.height-10, 3)
}

// logRows is how many log lines fit on screen: the window minus the header
// (2), the footer (1) and the panel's borders (2).
func (m Model) logRows() int {
	if m.height <= 0 {
		return bottom
	}
	return max(m.height-5, 1)
}

func (m Model) onKey(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := k.String()

	if key == "ctrl+c" {
		// Answer "no" so a command waiting for approval does not hang.
		if m.approval != nil {
			m.approval.reply <- false
			m.approval = nil
		}
		return m, tea.Quit
	}
	if m.approval != nil {
		return m.onApprovalKey(k), nil
	}
	if m.help {
		switch key {
		case "esc", "?", "q", "enter":
			m.help = false
		}
		return m, nil
	}
	if key == "?" {
		m.help = true
		return m, nil
	}

	switch m.screen {
	case screenAdvice:
		return m.onAdviceKey(key)
	case screenLogs:
		return m.onLogsKey(key)
	}
	return m.onTabsKey(key)
}

func (m Model) onTabsKey(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "q":
		return m, tea.Quit
	case "tab", "right":
		return m.switchTab((int(m.tab) + 1) % int(numTabs))
	case "shift+tab", "left":
		return m.switchTab((int(m.tab) + int(numTabs) - 1) % int(numTabs))
	case "1", "2", "3", "4", "5", "6":
		return m.switchTab(int(key[0] - '1'))
	case "r":
		if !m.refreshing {
			m.refreshing = true
			return m, m.collect()
		}
		return m, nil
	case "e":
		return m.startExplain()
	}
	if m.tab == tabOverview {
		return m, nil
	}

	switch key {
	case "up", "k":
		return m.moveCursor(-1), nil
	case "down", "j":
		return m.moveCursor(1), nil
	case "pgup":
		return m.moveCursor(-m.pageSize()), nil
	case "pgdown", "pgdn":
		return m.moveCursor(m.pageSize()), nil
	case "home", "g":
		return m.moveCursor(-bottom), nil
	case "end", "G":
		return m.moveCursor(bottom), nil
	}

	switch m.tab {
	case tabProcesses:
		return m.onProcessKey(key)
	case tabNetwork:
		return m.onNetworkKey(key)
	case tabHistory:
		return m, nil
	}

	switch key {
	case "f":
		m.onlyProblems = !m.onlyProblems
		m.cursor[tabContainers], m.cursor[tabServices] = 0, 0
	case "l", "enter":
		return m.openLogs()
	case "R":
		return m.act("restart")
	case "S":
		return m.act("stop")
	case "s":
		return m.act("start")
	}
	return m, nil
}

// onProcessKey handles the keys of the Processes tab: sorting, the tree and
// the kernel thread filter. The tab only looks; it never changes anything.
func (m Model) onProcessKey(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "c":
		m.procSort, m.procTree = sortCPU, false
	case "m":
		m.procSort, m.procTree = sortMemory, false
	case "p":
		m.procSort, m.procTree = sortPID, false
	case "t":
		m.procTree = !m.procTree
	case "f":
		m.showKernelThreads = !m.showKernelThreads
	default:
		return m, nil
	}
	return m.syncProcessCursor(), nil
}

func (m Model) onNetworkKey(key string) (tea.Model, tea.Cmd) {
	if key == "f" {
		m.onlyExposed = !m.onlyExposed
		m.cursor[tabNetwork] = 0
	}
	return m, nil
}

func (m Model) switchTab(i int) (tea.Model, tea.Cmd) {
	m.tab = tabID(i)
	if m.tab == tabHistory && m.deps.History != nil {
		return m, m.loadHistory()
	}
	return m, nil
}

func (m Model) moveCursor(delta int) Model {
	n := m.listLen()
	if n == 0 {
		m.cursor[m.tab] = 0
		return m
	}
	m.cursor[m.tab] = max(min(m.cursor[m.tab]+delta, n-1), 0)
	if m.tab == tabProcesses {
		// Remember which process this is, so a refresh does not move the selection.
		rows := m.processList()
		m.procPID = rows[clampCursor(m.cursor[tabProcesses], len(rows))].PID
	}
	return m
}

// act builds "docker restart NAME" or "systemctl stop UNIT" for the selected
// row and sends it through the engine, which asks for approval.
func (m Model) act(verb string) (tea.Model, tea.Cmd) {
	var tool, name string
	switch m.tab {
	case tabContainers:
		c, ok := m.selectedContainer()
		if !ok {
			return m, nil
		}
		tool, name = "docker", c.Name
		if name == "" {
			name = c.ID
		}
	case tabServices:
		u, ok := m.selectedUnit()
		if !ok {
			return m, nil
		}
		tool, name = "systemctl", u.Name
	default:
		return m, nil
	}

	if !validName.MatchString(name) {
		m.status, m.statusErr = fmt.Sprintf("cannot %s %q: the name has characters nocturn will not put in a command", verb, name), true
		return m, nil
	}
	return m.startRun(tool+" "+verb+" "+name, "requested by you in the dashboard")
}

func (m Model) startRun(command, why string) (tea.Model, tea.Cmd) {
	switch {
	case m.running:
		return m, nil
	case m.deps.Run == nil:
		m.status, m.statusErr = "no command runner is configured", true
		return m, nil
	}
	m.running, m.status = true, ""
	return m, m.run(command, why)
}

func (m Model) openLogs() (tea.Model, tea.Cmd) {
	var ref detector.LogRef
	switch m.tab {
	case tabContainers:
		c, ok := m.selectedContainer()
		if !ok {
			return m, nil
		}
		ref = detector.LogRef{Kind: detector.LogDocker, Name: c.Name}
		if ref.Name == "" {
			ref.Name = c.ID
		}
	case tabServices:
		u, ok := m.selectedUnit()
		if !ok {
			return m, nil
		}
		ref = detector.LogRef{Kind: detector.LogSystemd, Name: u.Name}
	default:
		return m, nil
	}

	switch {
	case m.deps.Logs == nil:
		m.status, m.statusErr = "logs are not available", true
		return m, nil
	case !validName.MatchString(ref.Name):
		m.status, m.statusErr = fmt.Sprintf("cannot read logs for %q: unusual name", ref.Name), true
		return m, nil
	}

	m.screen, m.status = screenLogs, ""
	m.logs = logState{
		ref: ref, title: ref.Name + " (" + ref.Kind + ")",
		loading: true, top: bottom, seq: m.logs.seq + 1,
	}
	return m, m.fetchLogs(m.logs.seq, ref)
}

func (m Model) onLogsKey(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "esc", "q":
		m.screen = screenTabs
	case "up", "k":
		m = m.scrollLogs(-1)
	case "down", "j":
		m = m.scrollLogs(1)
	case "pgup":
		m = m.scrollLogs(-m.logRows())
	case "pgdown", "pgdn":
		m = m.scrollLogs(m.logRows())
	case "home", "g":
		m = m.scrollLogs(-bottom)
	case "end", "G":
		m = m.scrollLogs(bottom)
	case "w":
		m.logs.wrap = !m.logs.wrap
		m.logs.top = bottom
	case "r":
		m.logs.loading, m.logs.err = true, ""
		m.logs.seq++
		return m, m.fetchLogs(m.logs.seq, m.logs.ref)
	}
	return m, nil
}

// scrollLogs moves the view by delta lines. Reaching the newest line puts it
// in "follow" mode (top == bottom), which the view resolves when it draws.
func (m Model) scrollLogs(delta int) Model {
	total := len(m.logDisplay(m.cols() - 4))
	maxTop := max(total-m.logRows(), 0)
	top := max(min(min(m.logs.top, maxTop)+delta, maxTop), 0)
	if top == maxTop {
		top = bottom
	}
	m.logs.top = top
	return m
}

func (m Model) startExplain() (tea.Model, tea.Cmd) {
	switch {
	case m.deps.Explain == nil:
		m.status, m.statusErr = "explain needs a model: set NOCTURN_LLM_MODEL (see .env.example)", true
	case len(m.findings) == 0:
		m.status, m.statusErr = "nothing to explain: no findings", false
	case m.asking:
		// already waiting for the model
	default:
		m.screen, m.asking = screenAdvice, true
		m.advice, m.adviceErr = nil, ""
		m.lastCmd, m.output, m.status = "", "", ""
		return m, m.ask()
	}
	return m, nil
}

func (m Model) onAdviceKey(key string) (tea.Model, tea.Cmd) {
	switch {
	case key == "esc" || key == "q":
		m.screen = screenTabs
		return m, nil
	case len(key) == 1 && key[0] >= '1' && key[0] <= '9':
		return m.runSuggestion(int(key[0] - '1'))
	}
	return m, nil
}

func (m Model) runSuggestion(i int) (tea.Model, tea.Cmd) {
	if m.advice == nil || i >= len(m.advice.Suggestions) {
		return m, nil
	}
	s := m.advice.Suggestions[i]
	return m.startRun(s.Command, "suggested by the AI: "+s.Reason)
}

// onApprovalKey handles keys while the approval box is open. Commands that
// are destructive or unrecognised need the full word "yes", so a stray key
// cannot approve them.
func (m Model) onApprovalKey(k tea.KeyPressMsg) Model {
	a := m.approval
	strict := a.proposal.Level >= safety.Destructive
	key := k.String()

	decide := func(ok bool) {
		a.reply <- ok
		m.approval = nil
	}

	switch {
	case key == "esc":
		decide(false)
	case strict && key == "enter":
		decide(strings.EqualFold(strings.TrimSpace(a.typed), "yes"))
	case strict && key == "backspace":
		if r := []rune(a.typed); len(r) > 0 {
			a.typed = string(r[:len(r)-1])
		}
	case strict:
		if k.Text != "" && len(a.typed) < 16 {
			a.typed += k.Text
		}
	case key == "y":
		decide(true)
	case key == "n" || key == "enter":
		decide(false)
	}
	return m
}
