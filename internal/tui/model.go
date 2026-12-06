// Package tui is nocturn's terminal dashboard, built on Bubble Tea v2.
//
// It only displays and asks. Collecting data, calling the model and running
// commands are functions passed in through Deps, so everything here can be
// tested without a terminal, a machine to inspect, or a language model.
package tui

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/Varun0856/nocturn/internal/advisor"
	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/detector"
	"github.com/Varun0856/nocturn/internal/engine"
	"github.com/Varun0856/nocturn/internal/safety"
)

// Reading is one round of collected data.
type Reading struct {
	Snapshot   collector.Snapshot
	CPUPercent float64
	HasCPU     bool // false until CPU use could be measured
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

	Detect  detector.Config // thresholds, also used to colour the gauges
	Refresh time.Duration   // how often to collect; 0 means 5s
	Host    string          // shown in the header
	Model   string          // model name, shown in the explain view
}

type mode int

const (
	modeDashboard mode = iota
	modeAdvice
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
)

// pending is an approval the person has not answered yet.
type pending struct {
	proposal engine.Proposal
	reply    chan<- bool
	typed    string // what has been typed so far, for commands that need "yes"
}

// Model is the dashboard's state. It implements tea.Model.
type Model struct {
	deps          Deps
	width, height int

	reading     Reading
	haveReading bool
	refreshing  bool
	findings    []detector.Finding

	mode      mode
	asking    bool
	advice    *advisor.Advice
	adviceErr string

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
func (m Model) Init() tea.Cmd { return tea.Batch(m.collect(), m.tick()) }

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
		m.reading, m.haveReading = Reading(msg), true
		m.findings = detector.Detect(m.reading.Snapshot, m.deps.Detect)
		return m, nil

	case adviceMsg:
		m.asking = false
		if msg.err != nil {
			m.advice, m.adviceErr = nil, msg.err.Error()
		} else {
			advice := msg.advice
			m.advice, m.adviceErr = &advice, ""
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
		if m.refreshing {
			return m, nil
		}
		m.refreshing = true // a command probably changed something, so look again
		return m, m.collect()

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
	if m.mode == modeAdvice {
		return m.onAdviceKey(key)
	}

	switch key {
	case "q":
		return m, tea.Quit
	case "r":
		if !m.refreshing {
			m.refreshing = true
			return m, m.collect()
		}
	case "e":
		return m.startExplain()
	}
	return m, nil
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
		m.mode, m.asking = modeAdvice, true
		m.advice, m.adviceErr = nil, ""
		m.lastCmd, m.output, m.status = "", "", ""
		return m, m.ask()
	}
	return m, nil
}

func (m Model) onAdviceKey(key string) (tea.Model, tea.Cmd) {
	switch {
	case key == "esc" || key == "q":
		m.mode = modeDashboard
		return m, nil
	case len(key) == 1 && key[0] >= '1' && key[0] <= '9':
		return m.runSuggestion(int(key[0] - '1'))
	}
	return m, nil
}

func (m Model) runSuggestion(i int) (tea.Model, tea.Cmd) {
	switch {
	case m.advice == nil || i >= len(m.advice.Suggestions):
		return m, nil
	case m.running:
		return m, nil
	case m.deps.Run == nil:
		m.status, m.statusErr = "no command runner is configured", true
		return m, nil
	}
	s := m.advice.Suggestions[i]
	m.running, m.status = true, ""
	return m, m.run(s.Command, "suggested by the AI: "+s.Reason)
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
