package tui

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"

	"github.com/Varun0856/nocturn/internal/advisor"
	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/detector"
	"github.com/Varun0856/nocturn/internal/engine"
	"github.com/Varun0856/nocturn/internal/safety"
)

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func plain(s string) string { return ansiRe.ReplaceAllString(s, "") }

func view(m Model) string { return plain(m.View().Content) }

// press builds a key press the way the terminal would deliver it.
func press(s string) tea.KeyPressMsg {
	switch s {
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEscape}
	case "backspace":
		return tea.KeyPressMsg{Code: tea.KeyBackspace}
	case "ctrl+c":
		return tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
	}
	return tea.KeyPressMsg{Code: []rune(s)[0], Text: s}
}

func send(m Model, msg tea.Msg) (Model, tea.Cmd) {
	next, cmd := m.Update(msg)
	return next.(Model), cmd
}

func sampleReading() Reading {
	return Reading{
		Snapshot: collector.Snapshot{
			Time: time.Date(2026, 12, 6, 10, 42, 5, 0, time.UTC),
			System: collector.SystemStats{
				Load1: 0.5, Load5: 0.6, Load15: 0.7,
				MemTotal: 8 << 30, MemAvailable: 4 << 30,
				DiskTotal: 100 << 30, DiskFree: 40 << 30,
				Uptime: 26 * time.Hour,
			},
			Containers: []collector.Container{
				{ID: "aaaaaaaaaaaa", Name: "web", State: "running", Status: "Up 2 hours"},
				{ID: "bbbbbbbbbbbb", Name: "api", State: "restarting", Status: "Restarting (1) 5 seconds ago"},
			},
			Units: []collector.Unit{
				{Name: "nginx.service", Active: "failed", Sub: "failed", Description: "web server"},
				{Name: "ssh.service", Active: "active", Sub: "running"},
			},
			Errors: map[string]error{},
		},
		CPUPercent: 37, HasCPU: true,
	}
}

func testAdvice() advisor.Advice {
	return advisor.Advice{
		Summary: "nginx failed to start",
		Causes:  []string{"port 80 is taken"},
		Suggestions: []advisor.Suggestion{
			{Command: "ss -ltnp", Reason: "see who listens on 80", Level: safety.Read},
			{Command: "systemctl restart nginx", Reason: "retry once the port is free", Level: safety.Write},
		},
	}
}

type fakes struct {
	explainCalls int
	ran, whys    []string
	runErr       error
}

func testModelAt(t *testing.T, r Reading, opts ...func(*Deps)) (Model, *fakes) {
	t.Helper()
	f := &fakes{}
	deps := Deps{
		Collect: func(context.Context) Reading { return r },
		Explain: func(context.Context, []detector.Finding) (advisor.Advice, error) {
			f.explainCalls++
			return testAdvice(), nil
		},
		Run: func(_ context.Context, command, why string) (string, error) {
			f.ran = append(f.ran, command)
			f.whys = append(f.whys, why)
			return "output line\n", f.runErr
		},
		Detect: detector.Config{
			CPUs: 4, MemWarn: 80, MemCrit: 90, DiskWarn: 85, DiskCrit: 95, LoadWarn: 1.5, LoadCrit: 3,
		},
		Refresh: time.Second,
		Host:    "testbox",
		Model:   "tiny",
	}
	for _, o := range opts {
		o(&deps)
	}
	m := New(deps)
	m, _ = send(m, tea.WindowSizeMsg{Width: 100, Height: 40})
	m, _ = send(m, readingMsg(r))
	return m, f
}

func testModel(t *testing.T, opts ...func(*Deps)) (Model, *fakes) {
	t.Helper()
	return testModelAt(t, sampleReading(), opts...)
}

// withAdvice walks through pressing "e" and receiving the model's answer.
func withAdvice(t *testing.T, m Model) Model {
	t.Helper()
	m, cmd := send(m, press("e"))
	if cmd == nil {
		t.Fatal("pressing e did not start a request")
	}
	m, _ = send(m, cmd())
	return m
}

func TestViewShowsEverySection(t *testing.T) {
	m, _ := testModel(t)
	out := view(m)
	for _, want := range []string{
		"nocturn", "testbox", "updated 10:42:05",
		"SYSTEM", "CPU", "37%", "Memory", "50%", "Disk", "60%", "up 1d 2h",
		"FINDINGS (2)", "CRIT", "Service nginx.service has failed",
		"CONTAINERS (2)", "api", "restarting", "web", "running",
		"SERVICES", "2 units, 1 failed", "failed: nginx.service",
		"e explain",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("view is missing %q:\n%s", want, out)
		}
	}
}

func TestContainersThatAreNotRunningComeFirst(t *testing.T) {
	m, _ := testModel(t)
	out := view(m)
	if strings.Index(out, "api") > strings.Index(out, "web ") {
		t.Errorf("api (restarting) should be listed before web (running):\n%s", out)
	}
}

func TestViewBeforeTheFirstReading(t *testing.T) {
	m := New(Deps{Collect: func(context.Context) Reading { return Reading{} }})
	if out := view(m); !strings.Contains(out, "collecting…") {
		t.Errorf("view = %q", out)
	}
}

func TestHealthyMachineSaysSo(t *testing.T) {
	r := sampleReading()
	r.Snapshot.Containers = nil
	r.Snapshot.Units = []collector.Unit{{Name: "ssh.service", Active: "active", Sub: "running"}}
	m, _ := testModelAt(t, r)
	out := view(m)
	if !strings.Contains(out, "no problems found") || !strings.Contains(out, "no containers") {
		t.Errorf("view:\n%s", out)
	}
}

func TestUnavailableSourcesAreExplained(t *testing.T) {
	r := Reading{Snapshot: collector.Snapshot{Errors: map[string]error{
		"system":  collector.ErrUnavailable,
		"docker":  collector.ErrUnavailable,
		"systemd": collector.ErrUnavailable,
	}}}
	m, _ := testModelAt(t, r)
	out := view(m)
	for _, want := range []string{"system data needs Linux", "docker not available", "systemd not available"} {
		if !strings.Contains(out, want) {
			t.Errorf("view is missing %q:\n%s", want, out)
		}
	}
}

func TestNoLineIsWiderThanTheWindow(t *testing.T) {
	for _, width := range []int{40, 60, 100} {
		m, _ := testModel(t)
		m, _ = send(m, tea.WindowSizeMsg{Width: width, Height: 40})
		check := func(label string, m Model) {
			for _, line := range strings.Split(view(m), "\n") {
				if n := utf8.RuneCountInString(line); n > width {
					t.Errorf("%s, width %d: line is %d wide: %q", label, width, n, line)
				}
			}
		}
		check("dashboard", m)
		check("explain", withAdvice(t, m))

		approving, _ := send(m, approvalMsg{
			proposal: engine.Proposal{
				Command: "docker restart a-container-with-a-rather-long-name-indeed",
				Level:   safety.Write, Reason: "docker restart changes state", Why: "suggested by the AI: retry",
			},
			reply: make(chan bool, 1),
		})
		check("approval", approving)
	}
}

func TestFindingsAreTruncatedToTheWindow(t *testing.T) {
	r := sampleReading()
	r.Snapshot.Units = nil
	for i := 0; i < 15; i++ {
		r.Snapshot.Units = append(r.Snapshot.Units, collector.Unit{
			Name: "svc" + string(rune('a'+i)) + ".service", Active: "failed", Sub: "failed", Description: "d",
		})
	}
	m, _ := testModelAt(t, r)
	m, _ = send(m, tea.WindowSizeMsg{Width: 80, Height: 20})

	out := view(m)
	if lines := strings.Count(out, "\n") + 1; lines > 20 {
		t.Errorf("view is %d lines tall in a 20-line window:\n%s", lines, out)
	}
	if !strings.Contains(out, "more") {
		t.Errorf("hidden findings should be summarised:\n%s", out)
	}
	if !strings.Contains(out, "q quit") {
		t.Errorf("the footer must stay visible:\n%s", out)
	}
}

func TestQuit(t *testing.T) {
	m, _ := testModel(t)
	_, cmd := send(m, press("q"))
	if cmd == nil {
		t.Fatal("q returned no command")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Error("q should quit")
	}
}

func TestRefreshKeyAndTick(t *testing.T) {
	m, _ := testModel(t)

	m, cmd := send(m, press("r"))
	if cmd == nil || !m.refreshing {
		t.Fatal("r should start a collection")
	}
	if _, cmd = send(m, press("r")); cmd != nil {
		t.Error("r while refreshing should do nothing")
	}

	m, _ = send(m, readingMsg(sampleReading())) // collection finished
	m, cmd = send(m, tickMsg(time.Now()))
	if cmd == nil || !m.refreshing {
		t.Error("a tick should start a collection")
	}
	m, cmd = send(m, tickMsg(time.Now()))
	if cmd == nil || !m.refreshing {
		t.Error("a tick while refreshing should only schedule the next tick")
	}
}

func TestNewReadingUpdatesFindings(t *testing.T) {
	m, _ := testModel(t)
	healthy := sampleReading()
	healthy.Snapshot.Containers = nil
	healthy.Snapshot.Units = nil
	m, _ = send(m, readingMsg(healthy))
	if len(m.findings) != 0 || !strings.Contains(view(m), "no problems found") {
		t.Errorf("findings = %+v", m.findings)
	}
}

func TestExplainFlow(t *testing.T) {
	m, f := testModel(t)

	m, cmd := send(m, press("e"))
	if cmd == nil || !m.asking {
		t.Fatal("e should start asking the model")
	}
	if !strings.Contains(view(m), "waiting for the model") {
		t.Errorf("view while asking:\n%s", view(m))
	}

	m, _ = send(m, cmd())
	if f.explainCalls != 1 {
		t.Errorf("model asked %d times, want 1", f.explainCalls)
	}
	out := view(m)
	for _, want := range []string{
		"EXPLAIN", "tiny", "Summary", "nginx failed to start",
		"Likely causes", "port 80 is taken",
		"1. [read] ss -ltnp", "2. [write] systemctl restart nginx", "esc back",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("view is missing %q:\n%s", want, out)
		}
	}

	m, _ = send(m, press("esc"))
	if m.mode != modeDashboard {
		t.Error("esc should go back to the dashboard")
	}
}

func TestExplainWithoutAModel(t *testing.T) {
	m, _ := testModel(t, func(d *Deps) { d.Explain = nil })
	m, cmd := send(m, press("e"))
	if cmd != nil || m.asking {
		t.Error("nothing should start without a model")
	}
	if !strings.Contains(view(m), "NOCTURN_LLM_MODEL") {
		t.Errorf("view should say how to configure a model:\n%s", view(m))
	}
}

func TestExplainWithNothingToExplain(t *testing.T) {
	r := sampleReading()
	r.Snapshot.Containers, r.Snapshot.Units = nil, nil
	m, _ := testModelAt(t, r)
	m, cmd := send(m, press("e"))
	if cmd != nil || !strings.Contains(view(m), "nothing to explain") {
		t.Errorf("cmd=%v view:\n%s", cmd, view(m))
	}
}

func TestExplainErrorIsShown(t *testing.T) {
	m, _ := testModel(t, func(d *Deps) {
		d.Explain = func(context.Context, []detector.Finding) (advisor.Advice, error) {
			return advisor.Advice{}, errors.New("ollama: connection refused")
		}
	})
	m = withAdvice(t, m)
	if !strings.Contains(view(m), "connection refused") {
		t.Errorf("view:\n%s", view(m))
	}
}

func TestRunningASuggestion(t *testing.T) {
	m, f := testModel(t)
	m = withAdvice(t, m)

	m, cmd := send(m, press("2"))
	if cmd == nil || !m.running {
		t.Fatal("pressing 2 should run the second suggestion")
	}
	m, _ = send(m, cmd())

	if len(f.ran) != 1 || f.ran[0] != "systemctl restart nginx" {
		t.Fatalf("ran %v", f.ran)
	}
	if !strings.Contains(f.whys[0], "suggested by the AI") || !strings.Contains(f.whys[0], "retry once the port is free") {
		t.Errorf("approver would see why = %q", f.whys[0])
	}
	out := view(m)
	for _, want := range []string{"ran: systemctl restart nginx", "Last command", "output line"} {
		if !strings.Contains(out, want) {
			t.Errorf("view is missing %q:\n%s", want, out)
		}
	}
}

func TestRunErrorIsShown(t *testing.T) {
	m, f := testModel(t)
	f.runErr = errors.New("command denied")
	m = withAdvice(t, m)
	m, cmd := send(m, press("1"))
	m, _ = send(m, cmd())
	if !strings.Contains(view(m), "command denied") {
		t.Errorf("view:\n%s", view(m))
	}
}

func TestBadSuggestionNumbersAreIgnored(t *testing.T) {
	m, f := testModel(t)
	m = withAdvice(t, m)
	for _, key := range []string{"9", "0", "x"} {
		if _, cmd := send(m, press(key)); cmd != nil {
			t.Errorf("key %q started something", key)
		}
	}
	if len(f.ran) != 0 {
		t.Errorf("ran %v", f.ran)
	}
}

func TestOnlyOneCommandRunsAtATime(t *testing.T) {
	m, _ := testModel(t)
	m = withAdvice(t, m)
	m, _ = send(m, press("1"))
	if _, cmd := send(m, press("2")); cmd != nil {
		t.Error("a second command started while one was running")
	}
}

// ---- approval --------------------------------------------------------------

func askToApprove(t *testing.T, m Model, level safety.Level) (Model, chan bool) {
	t.Helper()
	reply := make(chan bool, 1)
	m, _ = send(m, approvalMsg{
		proposal: engine.Proposal{
			Command: "docker restart api", Level: level,
			Reason: "docker restart changes state", Why: "suggested by the AI: retry",
		},
		reply: reply,
	})
	return m, reply
}

func answered(reply chan bool) (value, ok bool) {
	select {
	case v := <-reply:
		return v, true
	default:
		return false, false
	}
}

func TestApprovalBoxShowsTheCommand(t *testing.T) {
	m, _ := testModel(t)
	m, _ = askToApprove(t, m, safety.Write)
	out := view(m)
	for _, want := range []string{"Approval needed", "docker restart api", "write", "suggested by the AI: retry", "press y to run"} {
		if !strings.Contains(out, want) {
			t.Errorf("view is missing %q:\n%s", want, out)
		}
	}
}

func TestLongCommandIsWrappedNotCut(t *testing.T) {
	m, _ := testModel(t)
	m, _ = send(m, tea.WindowSizeMsg{Width: 40, Height: 40})
	long := "docker restart " + strings.Repeat("segment-", 12) + "end"
	m, _ = send(m, approvalMsg{
		proposal: engine.Proposal{Command: long, Level: safety.Write, Reason: "r"},
		reply:    make(chan bool, 1),
	})
	joined := strings.Join(strings.Fields(strings.ReplaceAll(strings.ReplaceAll(view(m), "command", " "), "\n", " ")), "")
	if !strings.Contains(joined, strings.ReplaceAll(long, " ", "")) {
		t.Errorf("the whole command must be visible before approving:\n%s", view(m))
	}
}

func TestApprovalWriteLevel(t *testing.T) {
	tests := []struct {
		key  string
		want bool
	}{
		{"y", true}, {"n", false}, {"enter", false}, {"esc", false},
	}
	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			m, _ := testModel(t)
			m, reply := askToApprove(t, m, safety.Write)
			m, _ = send(m, press(tt.key))
			got, ok := answered(reply)
			if !ok || got != tt.want {
				t.Fatalf("answer = %v (given %v), want %v", got, ok, tt.want)
			}
			if strings.Contains(view(m), "Approval needed") {
				t.Error("the approval box should close after an answer")
			}
		})
	}
}

func TestApprovalWriteLevelIgnoresOtherKeys(t *testing.T) {
	m, _ := testModel(t)
	m, reply := askToApprove(t, m, safety.Write)
	m, _ = send(m, press("x"))
	if _, ok := answered(reply); ok || m.approval == nil {
		t.Error("an unrelated key should leave the question open")
	}
}

func TestApprovalStrictLevelsNeedTheWordYes(t *testing.T) {
	for _, level := range []safety.Level{safety.Destructive, safety.Unknown} {
		t.Run(level.String(), func(t *testing.T) {
			m, reply := askToApprove(t, m0(t), level)
			if !strings.Contains(view(m), `type "yes"`) {
				t.Errorf("view:\n%s", view(m))
			}

			m, _ = send(m, press("y"))
			if _, ok := answered(reply); ok {
				t.Fatal("a single y must not approve a strict command")
			}

			m, _ = send(m, press("e"))
			m, _ = send(m, press("s"))
			m, _ = send(m, press("enter"))
			if got, ok := answered(reply); !ok || !got {
				t.Fatalf("typing yes then Enter should approve; got %v (given %v)", got, ok)
			}
		})
	}
}

func m0(t *testing.T) Model {
	t.Helper()
	m, _ := testModel(t)
	return m
}

func TestApprovalStrictLevelDenials(t *testing.T) {
	tests := map[string][]string{
		"wrong word":       {"n", "o", "enter"},
		"empty":            {"enter"},
		"escape":           {"y", "e", "s", "esc"},
		"typo then erased": {"y", "e", "s", "s", "backspace", "enter"}, // this one approves
	}
	for name, keys := range tests {
		t.Run(name, func(t *testing.T) {
			m, reply := askToApprove(t, m0(t), safety.Unknown)
			for _, k := range keys {
				m, _ = send(m, press(k))
			}
			got, ok := answered(reply)
			if !ok {
				t.Fatal("no answer was given")
			}
			want := name == "typo then erased"
			if got != want {
				t.Errorf("answer = %v, want %v", got, want)
			}
		})
	}
}

func TestCtrlCDeniesAPendingApprovalAndQuits(t *testing.T) {
	m, reply := askToApprove(t, m0(t), safety.Write)
	_, cmd := send(m, press("ctrl+c"))
	if got, ok := answered(reply); !ok || got {
		t.Errorf("answer = %v (given %v), want a denial", got, ok)
	}
	if cmd == nil {
		t.Fatal("ctrl+c returned no command")
	}
	if _, isQuit := cmd().(tea.QuitMsg); !isQuit {
		t.Error("ctrl+c should quit")
	}
}

func TestSecondApprovalIsDeniedAtOnce(t *testing.T) {
	m, first := askToApprove(t, m0(t), safety.Write)
	m, second := askToApprove(t, m, safety.Write)

	if got, ok := answered(second); !ok || got {
		t.Errorf("second request: answer = %v (given %v), want an immediate denial", got, ok)
	}
	if _, ok := answered(first); ok {
		t.Error("the first request should still be open")
	}
	if m.approval == nil {
		t.Error("the first approval box should still be showing")
	}
}

// ---- approver --------------------------------------------------------------

func TestApproverReturnsTheDecision(t *testing.T) {
	a := NewApprover()
	var got engine.Proposal
	a.Attach(func(msg tea.Msg) {
		req := msg.(approvalMsg)
		got = req.proposal
		req.reply <- true
	})

	ok, err := a.Approve(context.Background(), engine.Proposal{Command: "docker restart api"})
	if err != nil || !ok {
		t.Fatalf("Approve = %v, %v", ok, err)
	}
	if got.Command != "docker restart api" {
		t.Errorf("proposal = %+v", got)
	}
}

func TestApproverStopsWaitingWhenCancelled(t *testing.T) {
	a := NewApprover()
	a.Attach(func(tea.Msg) {}) // nobody ever answers
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	ok, err := a.Approve(ctx, engine.Proposal{Command: "x"})
	if ok || !errors.Is(err, context.Canceled) {
		t.Fatalf("Approve = %v, %v; want false and context.Canceled", ok, err)
	}
}

func TestApproverNeedsAProgram(t *testing.T) {
	if ok, err := NewApprover().Approve(context.Background(), engine.Proposal{}); ok || err == nil {
		t.Fatalf("Approve = %v, %v; want a refusal", ok, err)
	}
}

func TestMachineTextCannotInjectEscapeCodes(t *testing.T) {
	r := sampleReading()
	r.Snapshot.Containers = []collector.Container{
		{Name: "evil\x1b[2J", State: "running", Status: "Up\x1b]0;pwned\x07"},
	}
	m, _ := testModelAt(t, r)
	if strings.Contains(plain(m.View().Content), "\x1b") {
		t.Errorf("an escape character from machine data reached the screen: %q", m.View().Content)
	}
}
