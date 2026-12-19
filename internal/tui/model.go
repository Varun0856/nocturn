// Package tui is nocturn's terminal dashboard, built on Bubble Tea v2.
//
// It only displays and asks. Collecting data, reading logs, calling the model
// and running commands are functions passed in through Deps, so everything
// here can be tested without a terminal, a machine to inspect, or a language
// model.
package tui

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/Varun0856/nocturn/internal/advisor"
	"github.com/Varun0856/nocturn/internal/audit"
	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/detector"
	"github.com/Varun0856/nocturn/internal/engine"
)

// Reading is one round of collected data.
type Reading struct {
	Snapshot   collector.Snapshot
	CPUPercent float64
	HasCPU     bool               // false until CPU use could be measured
	Trends     []detector.Finding // slow problems found from the agent's history, if there is any
}

// Deps is everything the dashboard needs from the outside world.
type Deps struct {
	// Collect gathers a Reading. Required.
	Collect func(ctx context.Context) Reading

	// Explain asks the language model about findings. Nil means no model is
	// configured, and pressing "e" says how to set one up.
	Explain func(ctx context.Context, findings []detector.Finding) (advisor.Advice, error)

	// Run runs a command through the approval engine (engine.Executor.Execute).
	Run func(ctx context.Context, command, why string) (string, error)

	// Logs returns the last lines of a container's or service's log. Nil
	// means the log viewer is not available.
	Logs func(ctx context.Context, ref detector.LogRef, lines int) (string, error)

	// History returns recent audit entries, oldest first. Nil hides history.
	History func() ([]audit.Entry, error)

	Detect  detector.Config // thresholds, also used to colour the gauges
	Refresh time.Duration   // how often to collect; 0 means 5s
	Host    string          // shown in the header
	Model   string          // model name, shown in the explain view
}

type screenKind int

const (
	screenTabs screenKind = iota
	screenAdvice
	screenLogs
)

type tabID int

const (
	tabOverview tabID = iota
	tabContainers
	tabServices
	tabProcesses
	tabNetwork
	tabHistory
	numTabs
)

var tabNames = [numTabs]string{"Overview", "Containers", "Services", "Processes", "Network", "History"}

// procSort is how the process list is ordered.
type procSort int

const (
	sortCPU procSort = iota
	sortMemory
	sortPID
)

const (
	histLen       = 120     // CPU samples kept for the sparkline
	bottom        = 1 << 20 // "scrolled to the newest line"
	logFetchLines = 300
)

type (
	tickMsg    time.Time
	readingMsg Reading
	adviceMsg  struct {
		advice advisor.Advice
		err    error
	}
	runDoneMsg struct {
		command, output string
		err             error
	}
	approvalMsg struct {
		proposal engine.Proposal
		reply    chan<- bool
	}
	logsMsg struct {
		seq  int
		text string
		err  error
	}
	historyMsg struct {
		entries []audit.Entry
		err     error
	}
)

// pending is an approval the person has not answered yet.
type pending struct {
	proposal engine.Proposal
	reply    chan<- bool
	typed    string // what has been typed so far, for commands that need "yes"
}

// logState is the log viewer.
type logState struct {
	ref     detector.LogRef
	title   string
	lines   []string
	loading bool
	err     string
	top     int // first visible line; bottom means "follow the newest line"
	wrap    bool
	seq     int // identifies the latest request, so late answers can be ignored
}

// Model is the dashboard's state. It implements tea.Model.
type Model struct {
	deps          Deps
	width, height int

	reading     Reading
	haveReading bool
	refreshing  bool
	findings    []detector.Finding
	cpuHist     []float64

	screen       screenKind
	tab          tabID
	cursor       [numTabs]int
	onlyProblems bool
	help         bool

	procSort          procSort
	procTree          bool
	showKernelThreads bool
	procPID           int // the process under the cursor, so the selection follows it when the list reorders
	onlyExposed       bool

	asking    bool
	advice    *advisor.Advice
	adviceErr string

	logs logState

	history       []audit.Entry
	historyErr    string
	historyLoaded bool

	running         bool
	lastCmd, output string
	status          string
	statusErr       bool

	approval *pending
}

// New creates the dashboard. It starts out "refreshing" because Init starts
// the first collection.
func New(deps Deps) Model {
	if deps.Collect == nil {
		panic("tui: Deps.Collect is required")
	}
	if deps.Refresh <= 0 {
		deps.Refresh = 5 * time.Second
	}
	return Model{deps: deps, refreshing: true}
}

// Init implements tea.Model.
func (m Model) Init() tea.Cmd {
	cmds := []tea.Cmd{m.collect(), m.tick()}
	if m.deps.History != nil {
		cmds = append(cmds, m.loadHistory())
	}
	return tea.Batch(cmds...)
}

func (m Model) tick() tea.Cmd {
	return tea.Tick(m.deps.Refresh, func(t time.Time) tea.Msg { return tickMsg(t) })
}

func (m Model) collect() tea.Cmd {
	collect := m.deps.Collect
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return readingMsg(collect(ctx))
	}
}

func (m Model) ask() tea.Cmd {
	explain, findings := m.deps.Explain, slices.Clone(m.findings)
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		advice, err := explain(ctx, findings)
		return adviceMsg{advice: advice, err: err}
	}
}

func (m Model) run(command, why string) tea.Cmd {
	run := m.deps.Run
	return func() tea.Msg {
		// The engine asks for approval through the Approver, which blocks
		// here, in the background, until the person answers in the UI.
		out, err := run(context.Background(), command, why)
		return runDoneMsg{command: command, output: out, err: err}
	}
}

func (m Model) fetchLogs(seq int, ref detector.LogRef) tea.Cmd {
	logs := m.deps.Logs
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		text, err := logs(ctx, ref, logFetchLines)
		return logsMsg{seq: seq, text: text, err: err}
	}
}

func (m Model) loadHistory() tea.Cmd {
	history := m.deps.History
	return func() tea.Msg {
		entries, err := history()
		return historyMsg{entries: entries, err: err}
	}
}

func pushSample(h []float64, v float64) []float64 {
	out := append(slices.Clone(h), v)
	if len(out) > histLen {
		out = out[len(out)-histLen:]
	}
	return out
}

// Update implements tea.Model.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil

	case tickMsg:
		if m.refreshing {
			return m, m.tick() // the last collection is still running
		}
		m.refreshing = true
		return m, tea.Batch(m.tick(), m.collect())

	case readingMsg:
		m.refreshing = false
		r := Reading(msg)
		// Command lines often carry passwords, so they are masked once, here,
		// before anything can draw them.
		r.Snapshot.Processes = maskProcesses(r.Snapshot.Processes)
		m.reading, m.haveReading = r, true
		m.findings = detector.Merge(detector.Detect(m.reading.Snapshot, m.deps.Detect), m.reading.Trends)
		if m.reading.HasCPU {
			m.cpuHist = pushSample(m.cpuHist, m.reading.CPUPercent)
		}
		return m.syncProcessCursor(), nil

	case adviceMsg:
		m.asking = false
		if msg.err != nil {
			m.advice, m.adviceErr = nil, msg.err.Error()
		} else {
			advice := msg.advice
			m.advice, m.adviceErr = &advice, ""
		}
		return m, nil

	case logsMsg:
		if msg.seq != m.logs.seq {
			return m, nil // an older request answering late
		}
		m.logs.loading = false
		if msg.err != nil {
			m.logs.err, m.logs.lines = msg.err.Error(), nil
			return m, nil
		}
		m.logs.err = ""
		if text := strings.TrimRight(msg.text, "\n"); text == "" {
			m.logs.lines = nil
		} else {
			m.logs.lines = strings.Split(text, "\n")
		}
		m.logs.top = bottom // start at the newest line
		return m, nil

	case historyMsg:
		m.historyLoaded = true
		if msg.err != nil {
			m.history, m.historyErr = nil, msg.err.Error()
		} else {
			m.history, m.historyErr = msg.entries, ""
		}
		return m, nil

	case runDoneMsg:
		m.running = false
		m.lastCmd, m.output = msg.command, msg.output
		if msg.err != nil {
			m.status, m.statusErr = fmt.Sprintf("%s: %v", msg.command, msg.err), true
		} else {
			m.status, m.statusErr = "ran: "+msg.command, false
		}
		// A command probably changed something, and it is now in the audit log.
		var cmds []tea.Cmd
		if !m.refreshing {
			m.refreshing = true
			cmds = append(cmds, m.collect())
		}
		if m.deps.History != nil {
			cmds = append(cmds, m.loadHistory())
		}
		return m, tea.Batch(cmds...)

	case approvalMsg:
		if m.approval != nil {
			msg.reply <- false // only one question at a time
			return m, nil
		}
		m.approval = &pending{proposal: msg.proposal, reply: msg.reply}
		return m, nil

	case tea.KeyPressMsg:
		return m.onKey(msg)
	}
	return m, nil
}
