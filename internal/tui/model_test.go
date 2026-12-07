package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"

	"github.com/Varun0856/nocturn/internal/advisor"
	"github.com/Varun0856/nocturn/internal/audit"
	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/detector"
	"github.com/Varun0856/nocturn/internal/engine"
	"github.com/Varun0856/nocturn/internal/safety"
)

func view(m Model) string { return stripStyles(m.View().Content) }

// press builds a key press the way the terminal would deliver it.
func press(s string) tea.KeyPressMsg {
	switch s {
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEscape}
	case "backspace":
		return tea.KeyPressMsg{Code: tea.KeyBackspace}
	case "tab":
		return tea.KeyPressMsg{Code: tea.KeyTab}
	case "shift+tab":
		return tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift}
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "pgup":
		return tea.KeyPressMsg{Code: tea.KeyPgUp}
	case "pgdown":
		return tea.KeyPressMsg{Code: tea.KeyPgDown}
	case "ctrl+c":
		return tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
	}
	return tea.KeyPressMsg{Code: []rune(s)[0], Text: s}
}

func send(m Model, msg tea.Msg) (Model, tea.Cmd) {
	next, cmd := m.Update(msg)
	return next.(Model), cmd
}

func keys(m Model, ks ...string) Model {
	for _, k := range ks {
		m, _ = send(m, press(k))
	}
	return m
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
				{ID: "aaaaaaaaaaaa", Name: "web", Image: "nginx:1.27", State: "running", Status: "Up 2 hours"},
				{ID: "bbbbbbbbbbbb", Name: "api", Image: "myorg/api:7", State: "restarting", Status: "Restarting (1) 5 seconds ago"},
			},
			Units: []collector.Unit{
				{Name: "ssh.service", Active: "active", Sub: "running", Description: "OpenSSH server"},
				{Name: "nginx.service", Active: "failed", Sub: "failed", Description: "web server"},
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

func numberedLines(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "line %03d\n", i)
	}
	return b.String()
}

type fakes struct {
	explainCalls int
	ran, whys    []string
	runErr       error
	logRefs      []detector.LogRef
	logText      string
	logErr       error
	history      []audit.Entry
	historyErr   error
}

func testModelAt(t *testing.T, r Reading, opts ...func(*Deps)) (Model, *fakes) {
	t.Helper()
	f := &fakes{logText: numberedLines(100)}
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
		Logs: func(_ context.Context, ref detector.LogRef, _ int) (string, error) {
			f.logRefs = append(f.logRefs, ref)
			return f.logText, f.logErr
		},
		History: func() ([]audit.Entry, error) { return f.history, f.historyErr },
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

func resize(m Model, w, h int) Model {
	m, _ = send(m, tea.WindowSizeMsg{Width: w, Height: h})
	return m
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

func mustContain(t *testing.T, out string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(out, want) {
			t.Errorf("view is missing %q:\n%s", want, out)
		}
	}
}

// ---- overview --------------------------------------------------------------

func TestOverviewShowsPanelsAndHealth(t *testing.T) {
	m, _ := testModel(t)
	mustContain(t, view(m),
		"nocturn", "testbox", "2 critical", "updated 10:42:05",
		"1 Overview", "System", "CPU", "37%", "Memory", "50%", "Disk", "60%", "Uptime", "1d 2h", "4 CPUs",
		"Findings · 2", "CRIT", "Service nginx.service has failed",
		"Summary", "1 running · 1 restarting or dead", "2 units · 1 failed",
		"tab switch",
	)
}

func TestWideOverviewPutsPanelsSideBySide(t *testing.T) {
	m, _ := testModel(t)
	m = resize(m, 120, 40)
	found := false
	for _, line := range strings.Split(view(m), "\n") {
		if strings.Contains(line, "System") && strings.Contains(line, "Findings · 2") {
			found = true
		}
	}
	if !found {
		t.Errorf("System and Findings should share a row on a wide terminal:\n%s", view(m))
	}
}

func TestNarrowOverviewStacksPanels(t *testing.T) {
	m, _ := testModel(t)
	m = resize(m, 80, 40)
	for _, line := range strings.Split(view(m), "\n") {
		if strings.Contains(line, "System") && strings.Contains(line, "Findings") {
			t.Errorf("panels should be stacked on a narrow terminal: %q", line)
		}
	}
	mustContain(t, view(m), "System", "Findings · 2", "┌")
}

func TestHealthBadge(t *testing.T) {
	healthy := sampleReading()
	healthy.Snapshot.Containers, healthy.Snapshot.Units = nil, nil
	m, _ := testModelAt(t, healthy)
	mustContain(t, view(m), "healthy", "no problems found")

	warn := sampleReading()
	warn.Snapshot.Containers, warn.Snapshot.Units = nil, nil
	warn.Snapshot.System.DiskFree = 10 << 30 // 90% used
	m, _ = testModelAt(t, warn)
	mustContain(t, view(m), "1 warning")
}

func TestViewBeforeTheFirstReading(t *testing.T) {
	m := New(Deps{Collect: func(context.Context) Reading { return Reading{} }})
	mustContain(t, view(m), "collecting…")
}

func TestUnavailableSourcesAreExplained(t *testing.T) {
	r := Reading{Snapshot: collector.Snapshot{Errors: map[string]error{
		"system":  collector.ErrUnavailable,
		"docker":  collector.ErrUnavailable,
		"systemd": collector.ErrUnavailable,
	}}}
	m, _ := testModelAt(t, r)
	mustContain(t, view(m), "system data needs Linux", "docker not available", "systemd not available")
}

func TestSparklineGrowsAndIsCapped(t *testing.T) {
	m, _ := testModel(t)
	for i := 0; i < 3; i++ {
		r := sampleReading()
		r.CPUPercent = float64(i * 30)
		m, _ = send(m, readingMsg(r))
	}
	if len(m.cpuHist) != 4 {
		t.Errorf("history has %d samples, want 4", len(m.cpuHist))
	}
	for i := 0; i < 200; i++ {
		m, _ = send(m, readingMsg(sampleReading()))
	}
	if len(m.cpuHist) != histLen {
		t.Errorf("history has %d samples, want it capped at %d", len(m.cpuHist), histLen)
	}
}

// ---- tabs ------------------------------------------------------------------

func TestSwitchingTabs(t *testing.T) {
	m, _ := testModel(t)

	m = keys(m, "tab")
	mustContain(t, view(m), "Containers · 1/2")
	m = keys(m, "tab")
	mustContain(t, view(m), "Services · 1/2")
	m = keys(m, "shift+tab", "shift+tab")
	mustContain(t, view(m), "Findings · 2")

	m = keys(m, "3")
	mustContain(t, view(m), "Services")
	m = keys(m, "2")
	mustContain(t, view(m), "Containers")
	m = keys(m, "1")
	mustContain(t, view(m), "Findings")
}

func TestContainersTab(t *testing.T) {
	m, _ := testModel(t)
	m = keys(m, "2")
	out := view(m)
	mustContain(t, out, "NAME", "STATE", "IMAGE", "STATUS", "api", "restarting", "myorg/api:7", "web", "running", "nginx:1.27")
	if strings.Index(out, "api") > strings.Index(out, "web ") {
		t.Errorf("the restarting container should be listed first:\n%s", out)
	}
}

func TestServicesTab(t *testing.T) {
	m, _ := testModel(t)
	m = keys(m, "3")
	out := view(m)
	mustContain(t, out, "UNIT", "ACTIVE", "SUB", "DESCRIPTION", "nginx.service", "failed", "ssh.service", "OpenSSH server")
	if strings.Index(out, "nginx.service") > strings.Index(out, "ssh.service") {
		t.Errorf("the failed service should be listed first:\n%s", out)
	}
}

func TestCursorMovesAndStaysInRange(t *testing.T) {
	m, _ := testModel(t)
	m = keys(m, "2")
	m = keys(m, "down")
	if m.cursor[tabContainers] != 1 {
		t.Fatalf("cursor = %d after down", m.cursor[tabContainers])
	}
	mustContain(t, view(m), "Containers · 2/2")
	m = keys(m, "down", "down", "j")
	if m.cursor[tabContainers] != 1 {
		t.Errorf("cursor = %d, want it stopped at the last row", m.cursor[tabContainers])
	}
	m = keys(m, "up", "up", "k")
	if m.cursor[tabContainers] != 0 {
		t.Errorf("cursor = %d, want it stopped at the first row", m.cursor[tabContainers])
	}
	m = keys(m, "G")
	if m.cursor[tabContainers] != 1 {
		t.Errorf("G should jump to the last row, cursor = %d", m.cursor[tabContainers])
	}
	m = keys(m, "g")
	if m.cursor[tabContainers] != 0 {
		t.Errorf("g should jump to the first row, cursor = %d", m.cursor[tabContainers])
	}
	m = keys(m, "pgdown")
	if m.cursor[tabContainers] != 1 {
		t.Errorf("pgdown should reach the end of a short list, cursor = %d", m.cursor[tabContainers])
	}
	m = keys(m, "pgup")
	if m.cursor[tabContainers] != 0 {
		t.Errorf("pgup should reach the start, cursor = %d", m.cursor[tabContainers])
	}
}

func TestSelectedRowIsHighlighted(t *testing.T) {
	m, _ := testModel(t)
	m = keys(m, "2")
	if !strings.Contains(m.View().Content, "\x1b[7m") {
		t.Error("the selected row should be drawn in reverse video")
	}
}

func TestLongListsScrollWithTheCursor(t *testing.T) {
	r := sampleReading()
	r.Snapshot.Containers = nil
	for i := 0; i < 40; i++ {
		r.Snapshot.Containers = append(r.Snapshot.Containers,
			collector.Container{Name: fmt.Sprintf("c%02d", i), State: "running", Status: "Up"})
	}
	m, _ := testModelAt(t, r)
	m = resize(m, 100, 20)
	m = keys(m, "2")
	mustContain(t, view(m), "c00", "Containers · 1/40")

	m = keys(m, "G")
	out := view(m)
	mustContain(t, out, "c39", "Containers · 40/40")
	if strings.Contains(out, "c00") {
		t.Errorf("the top of the list should have scrolled away:\n%s", out)
	}
	if lines := strings.Count(out, "\n") + 1; lines != 20 {
		t.Errorf("view is %d lines in a 20-line window", lines)
	}
}

func TestProblemsFilter(t *testing.T) {
	m, _ := testModel(t)
	m = keys(m, "2", "f")
	out := view(m)
	mustContain(t, out, "problems only", "api")
	if strings.Contains(out, "Up 2 hours") {
		t.Errorf("the healthy container should be hidden:\n%s", out)
	}
	m = keys(m, "f")
	mustContain(t, view(m), "Up 2 hours")
}

func TestProblemsFilterWithNothingToShow(t *testing.T) {
	r := sampleReading()
	r.Snapshot.Containers = []collector.Container{{Name: "web", State: "running", Status: "Up"}}
	m, _ := testModelAt(t, r)
	m = keys(m, "2", "f")
	mustContain(t, view(m), "no containers with problems")
}

func TestCursorClampsWhenTheListShrinks(t *testing.T) {
	m, f := testModel(t)
	m = keys(m, "2", "G") // second row selected

	shrunk := sampleReading()
	shrunk.Snapshot.Containers = []collector.Container{{Name: "web", State: "running", Status: "Up"}}
	m, _ = send(m, readingMsg(shrunk))

	m, cmd := send(m, press("R"))
	if cmd == nil {
		t.Fatal("R did nothing")
	}
	send(m, cmd())
	if len(f.ran) != 1 || f.ran[0] != "docker restart web" {
		t.Errorf("ran %v, want the only remaining container", f.ran)
	}
}

// ---- actions ---------------------------------------------------------------

func TestContainerActionsGoThroughTheEngine(t *testing.T) {
	tests := map[string]string{
		"R": "docker restart api",
		"S": "docker stop api",
		"s": "docker start api",
	}
	for key, want := range tests {
		t.Run(key, func(t *testing.T) {
			m, f := testModel(t)
			m = keys(m, "2")
			m, cmd := send(m, press(key))
			if cmd == nil || !m.running {
				t.Fatal("the action did not start")
			}
			m, _ = send(m, cmd())

			if len(f.ran) != 1 || f.ran[0] != want {
				t.Fatalf("ran %v, want %q", f.ran, want)
			}
			if !strings.Contains(f.whys[0], "requested by you") {
				t.Errorf("why = %q", f.whys[0])
			}
			mustContain(t, view(m), "ran: "+want)
		})
	}
}

func TestServiceActionsGoThroughTheEngine(t *testing.T) {
	m, f := testModel(t)
	m = keys(m, "3")
	m, cmd := send(m, press("R"))
	if cmd == nil {
		t.Fatal("the action did not start")
	}
	send(m, cmd())
	if len(f.ran) != 1 || f.ran[0] != "systemctl restart nginx.service" {
		t.Errorf("ran %v", f.ran)
	}
}

func TestActionsAreRefusedForOddNames(t *testing.T) {
	r := sampleReading()
	r.Snapshot.Containers = []collector.Container{{Name: "my app", State: "exited", Status: "Exited (1)"}}
	m, f := testModelAt(t, r)
	m = keys(m, "2")
	m, cmd := send(m, press("R"))
	if cmd != nil || len(f.ran) != 0 {
		t.Error("a name with a space must never reach a command")
	}
	mustContain(t, view(m), "cannot restart")
}

func TestActionKeysDoNothingOnOverviewOrHistory(t *testing.T) {
	m, f := testModel(t)
	for _, tab := range []string{"1", "4"} {
		m = keys(m, tab)
		for _, k := range []string{"R", "S", "s", "l", "f"} {
			if _, cmd := send(m, press(k)); cmd != nil {
				t.Errorf("tab %s: key %s started something", tab, k)
			}
		}
	}
	if len(f.ran) != 0 {
		t.Errorf("ran %v", f.ran)
	}
}

func TestRunErrorIsShown(t *testing.T) {
	m, f := testModel(t)
	f.runErr = errors.New("command denied")
	m = keys(m, "2")
	m, cmd := send(m, press("R"))
	m, _ = send(m, cmd())
	mustContain(t, view(m), "command denied")
}

func TestOnlyOneCommandRunsAtATime(t *testing.T) {
	m, _ := testModel(t)
	m = keys(m, "2")
	m, _ = send(m, press("R"))
	if _, cmd := send(m, press("S")); cmd != nil {
		t.Error("a second command started while one was running")
	}
}

// ---- logs ------------------------------------------------------------------

func openLogs(t *testing.T, m Model) Model {
	t.Helper()
	m = keys(m, "2")
	m, cmd := send(m, press("l"))
	if cmd == nil || m.screen != screenLogs {
		t.Fatal("l should open the log viewer")
	}
	mustContain(t, view(m), "loading…")
	m, _ = send(m, cmd())
	return m
}

func TestLogViewerShowsTheNewestLinesFirst(t *testing.T) {
	m, f := testModel(t)
	m = openLogs(t, m)

	if len(f.logRefs) != 1 || f.logRefs[0] != (detector.LogRef{Kind: detector.LogDocker, Name: "api"}) {
		t.Fatalf("asked for %v", f.logRefs)
	}
	out := view(m)
	mustContain(t, out, "Logs · api (docker)", "line 099", "of 100", "esc back")
	if strings.Contains(out, "line 000") {
		t.Errorf("the oldest lines should be off screen:\n%s", out)
	}
}

func TestLogViewerScrolls(t *testing.T) {
	m, _ := testModel(t)
	m = openLogs(t, m)

	m = keys(m, "up")
	out := view(m)
	mustContain(t, out, "line 064")
	if strings.Contains(out, "line 099") {
		t.Errorf("scrolling up should hide the newest line:\n%s", out)
	}

	m = keys(m, "g")
	out = view(m)
	mustContain(t, out, "line 000")
	if strings.Contains(out, "line 099") {
		t.Errorf("g should jump to the top:\n%s", out)
	}

	m = keys(m, "G")
	mustContain(t, view(m), "line 099")

	m = keys(m, "pgup")
	if strings.Contains(view(m), "line 099") {
		t.Error("a page up from the bottom should move the view")
	}
	m = keys(m, "pgdown")
	mustContain(t, view(m), "line 099")
}

func TestLogViewerWrapToggle(t *testing.T) {
	m, f := testModel(t)
	f.logText = strings.Repeat("word ", 60) + "\nshort\n"
	m = openLogs(t, m)
	m = resize(m, 60, 40)

	unwrapped := view(m)
	m = keys(m, "w")
	wrapped := view(m)
	if strings.Count(wrapped, "word") <= strings.Count(unwrapped, "word") {
		t.Errorf("wrapping should show more of a long line\nbefore:\n%s\nafter:\n%s", unwrapped, wrapped)
	}
}

func TestLogViewerReloadAndStaleAnswers(t *testing.T) {
	m, f := testModel(t)
	m = openLogs(t, m)

	m, cmd := send(m, press("r"))
	if cmd == nil || !m.logs.loading {
		t.Fatal("r should reload")
	}
	stale := logsMsg{seq: m.logs.seq - 1, text: "stale line\n"}
	m, _ = send(m, stale)
	if strings.Contains(view(m), "stale line") || !m.logs.loading {
		t.Error("an answer to an older request must be ignored")
	}

	f.logText = "fresh line\n"
	m, _ = send(m, cmd())
	mustContain(t, view(m), "fresh line")
}

func TestLogViewerBackAndHighlighting(t *testing.T) {
	m, f := testModel(t)
	f.logText = "all fine\nERROR: it broke\nwarning: careful\n"
	m = openLogs(t, m)
	raw := m.View().Content
	if !strings.Contains(raw, "\x1b[31mERROR: it broke") {
		t.Error("error lines should be red")
	}
	if !strings.Contains(raw, "\x1b[33mwarning: careful") {
		t.Error("warning lines should be yellow")
	}
	m = keys(m, "esc")
	if m.screen != screenTabs {
		t.Error("esc should return to the tabs")
	}
}

func TestLogViewerErrorsAndEmptyLogs(t *testing.T) {
	m, f := testModel(t)
	f.logErr = errors.New("docker: no such container")
	m = openLogs(t, m)
	mustContain(t, view(m), "no such container")

	m, f = testModel(t)
	f.logText = ""
	m = openLogs(t, m)
	mustContain(t, view(m), "no log lines")
}

func TestLogsOfAService(t *testing.T) {
	m, f := testModel(t)
	m = keys(m, "3")
	m, cmd := send(m, press("enter"))
	if cmd == nil {
		t.Fatal("enter should open the logs")
	}
	send(m, cmd())
	if len(f.logRefs) != 1 || f.logRefs[0] != (detector.LogRef{Kind: detector.LogSystemd, Name: "nginx.service"}) {
		t.Errorf("asked for %v", f.logRefs)
	}
}

func TestLogsNeedAReader(t *testing.T) {
	m, _ := testModel(t, func(d *Deps) { d.Logs = nil })
	m = keys(m, "2")
	m, cmd := send(m, press("l"))
	if cmd != nil || m.screen != screenTabs {
		t.Error("nothing should open without a log reader")
	}
	mustContain(t, view(m), "logs are not available")
}

// ---- history ---------------------------------------------------------------

func TestHistoryTab(t *testing.T) {
	m, f := testModel(t)
	f.history = []audit.Entry{
		{Time: time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC), Command: "docker restart api", Level: "write", Decision: "approved"},
		{Time: time.Date(2026, 12, 6, 9, 5, 0, 0, time.UTC), Command: "uptime", Level: "read", Decision: "auto"},
	}
	m, cmd := send(m, press("4"))
	if cmd == nil {
		t.Fatal("opening the tab should load the history")
	}
	mustContain(t, view(m), "loading…")

	m, _ = send(m, cmd())
	out := view(m)
	mustContain(t, out, "History · 1/2", "WHEN", "DECISION", "LEVEL", "COMMAND", "approved", "auto", "write", "read", "4 History (2)")
	if strings.Index(out, "uptime") > strings.Index(out, "docker restart api") {
		t.Errorf("the newest entry should come first:\n%s", out)
	}
}

func TestHistoryStates(t *testing.T) {
	m, _ := testModel(t, func(d *Deps) { d.History = nil })
	mustContain(t, view(keys(m, "4")), "history needs the audit log")

	m, f := testModel(t)
	m, cmd := send(m, press("4"))
	m, _ = send(m, cmd())
	mustContain(t, view(m), "no commands have been run yet")

	f.historyErr = errors.New("audit: unreadable entry")
	m, cmd = send(m, press("4"))
	m, _ = send(m, cmd())
	mustContain(t, view(m), "unreadable entry")
}

func TestRunningACommandReloadsTheHistory(t *testing.T) {
	m, _ := testModel(t)
	m = keys(m, "2")
	m, cmd := send(m, press("R"))
	_, after := send(m, cmd())
	if after == nil {
		t.Error("finishing a command should refresh the data and the history")
	}
}

// ---- help, quit, refresh ---------------------------------------------------

func TestHelp(t *testing.T) {
	m, _ := testModel(t)
	m = keys(m, "?")
	mustContain(t, view(m), "Help", "Move around", "Containers and services", "approval", "esc close help")

	m, cmd := send(m, press("q"))
	if cmd != nil || m.help {
		t.Error("q should close the help, not quit")
	}
	if _, cmd = send(m, press("q")); cmd == nil {
		t.Error("q should quit once the help is closed")
	}
}

func TestQuitKeys(t *testing.T) {
	m, _ := testModel(t)
	for _, k := range []string{"q", "ctrl+c"} {
		_, cmd := send(m, press(k))
		if cmd == nil {
			t.Fatalf("%s returned no command", k)
		}
		if _, ok := cmd().(tea.QuitMsg); !ok {
			t.Errorf("%s should quit", k)
		}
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

	m, _ = send(m, readingMsg(sampleReading()))
	m, cmd = send(m, tickMsg(time.Now()))
	if cmd == nil || !m.refreshing {
		t.Error("a tick should start a collection")
	}
	if m, cmd = send(m, tickMsg(time.Now())); cmd == nil || !m.refreshing {
		t.Error("a tick while refreshing should only schedule the next tick")
	}
}

// ---- explain ---------------------------------------------------------------

func TestExplainFlow(t *testing.T) {
	m, f := testModel(t)

	m, cmd := send(m, press("e"))
	if cmd == nil || !m.asking {
		t.Fatal("e should start asking the model")
	}
	mustContain(t, view(m), "waiting for the model")

	m, _ = send(m, cmd())
	if f.explainCalls != 1 {
		t.Errorf("model asked %d times, want 1", f.explainCalls)
	}
	mustContain(t, view(m),
		"Explain · tiny", "Summary", "nginx failed to start",
		"Likely causes", "port 80 is taken",
		"1. [read] ss -ltnp", "2. [write] systemctl restart nginx", "esc back",
	)

	m = keys(m, "esc")
	if m.screen != screenTabs {
		t.Error("esc should go back to the tabs")
	}
}

func TestExplainWorksFromAnyTab(t *testing.T) {
	m, f := testModel(t)
	m = keys(m, "2")
	m = withAdvice(t, m)
	if f.explainCalls != 1 || m.screen != screenAdvice {
		t.Errorf("explain calls = %d, screen = %v", f.explainCalls, m.screen)
	}
}

func TestExplainWithoutAModel(t *testing.T) {
	m, _ := testModel(t, func(d *Deps) { d.Explain = nil })
	m, cmd := send(m, press("e"))
	if cmd != nil || m.asking {
		t.Error("nothing should start without a model")
	}
	mustContain(t, view(m), "NOCTURN_LLM_MODEL")
}

func TestExplainWithNothingToExplain(t *testing.T) {
	r := sampleReading()
	r.Snapshot.Containers, r.Snapshot.Units = nil, nil
	m, _ := testModelAt(t, r)
	m, cmd := send(m, press("e"))
	if cmd != nil {
		t.Error("nothing should start")
	}
	mustContain(t, view(m), "nothing to explain")
}

func TestExplainErrorIsShown(t *testing.T) {
	m, _ := testModel(t, func(d *Deps) {
		d.Explain = func(context.Context, []detector.Finding) (advisor.Advice, error) {
			return advisor.Advice{}, errors.New("ollama: connection refused")
		}
	})
	m = withAdvice(t, m)
	mustContain(t, view(m), "connection refused")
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
	mustContain(t, view(m), "ran: systemctl restart nginx", "Last command", "output line")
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

func baseModel(t *testing.T) Model {
	t.Helper()
	m, _ := testModel(t)
	return m
}

func TestApprovalBoxShowsTheCommand(t *testing.T) {
	m, _ := askToApprove(t, baseModel(t), safety.Write)
	mustContain(t, view(m), "Approval needed", "docker restart api", "write", "suggested by the AI: retry", "press y to run")
}

func TestLongCommandIsWrappedNotCut(t *testing.T) {
	m := resize(baseModel(t), 40, 40)
	long := "docker restart " + strings.Repeat("segment-", 12) + "end"
	m, _ = send(m, approvalMsg{
		proposal: engine.Proposal{Command: long, Level: safety.Write, Reason: "r"},
		reply:    make(chan bool, 1),
	})
	var lines []string
	for _, l := range strings.Split(view(m), "\n") {
		if l = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "command")); strings.Contains(l, "segment") || strings.HasSuffix(l, "end") || strings.HasPrefix(l, "docker") {
			lines = append(lines, l)
		}
	}
	if joined := strings.ReplaceAll(strings.Join(lines, ""), " ", ""); !strings.Contains(joined, strings.ReplaceAll(long, " ", "")) {
		t.Errorf("the whole command must be visible before approving:\n%s", view(m))
	}
}

func TestApprovalWriteLevel(t *testing.T) {
	for key, want := range map[string]bool{"y": true, "n": false, "enter": false, "esc": false} {
		t.Run(key, func(t *testing.T) {
			m, reply := askToApprove(t, baseModel(t), safety.Write)
			m, _ = send(m, press(key))
			got, ok := answered(reply)
			if !ok || got != want {
				t.Fatalf("answer = %v (given %v), want %v", got, ok, want)
			}
			if strings.Contains(view(m), "Approval needed") {
				t.Error("the approval box should close after an answer")
			}
		})
	}
}

func TestApprovalWriteLevelIgnoresOtherKeys(t *testing.T) {
	m, reply := askToApprove(t, baseModel(t), safety.Write)
	m, _ = send(m, press("x"))
	if _, ok := answered(reply); ok || m.approval == nil {
		t.Error("an unrelated key should leave the question open")
	}
}

func TestApprovalStrictLevelsNeedTheWordYes(t *testing.T) {
	for _, level := range []safety.Level{safety.Destructive, safety.Unknown} {
		t.Run(level.String(), func(t *testing.T) {
			m, reply := askToApprove(t, baseModel(t), level)
			mustContain(t, view(m), `type "yes"`)

			m = keys(m, "y")
			if _, ok := answered(reply); ok {
				t.Fatal("a single y must not approve a strict command")
			}
			keys(m, "e", "s", "enter")
			if got, ok := answered(reply); !ok || !got {
				t.Fatalf("typing yes then Enter should approve; got %v (given %v)", got, ok)
			}
		})
	}
}

func TestApprovalStrictLevelOutcomes(t *testing.T) {
	tests := []struct {
		name string
		keys []string
		want bool
	}{
		{"wrong word", []string{"n", "o", "enter"}, false},
		{"empty", []string{"enter"}, false},
		{"escape", []string{"y", "e", "s", "esc"}, false},
		{"typo then erased", []string{"y", "e", "s", "s", "backspace", "enter"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, reply := askToApprove(t, baseModel(t), safety.Unknown)
			keys(m, tt.keys...)
			got, ok := answered(reply)
			if !ok || got != tt.want {
				t.Errorf("answer = %v (given %v), want %v", got, ok, tt.want)
			}
		})
	}
}

func TestCtrlCDeniesAPendingApprovalAndQuits(t *testing.T) {
	m, reply := askToApprove(t, baseModel(t), safety.Write)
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
	m, first := askToApprove(t, baseModel(t), safety.Write)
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

func TestKeysDoNotLeakThroughTheApprovalBox(t *testing.T) {
	m, _ := testModel(t)
	m = keys(m, "2")
	m, reply := askToApprove(t, m, safety.Write)
	if _, cmd := send(m, press("R")); cmd != nil {
		t.Error("an action key must not start something while a question is open")
	}
	if _, ok := answered(reply); ok {
		t.Error("an unrelated key answered the question")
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

// ---- layout and safety of what is drawn ------------------------------------

func TestNoLineIsWiderThanTheWindowOnAnyScreen(t *testing.T) {
	for _, width := range []int{40, 60, 100, 140} {
		m, f := testModel(t)
		f.history = []audit.Entry{{Command: "docker restart a-container-with-a-rather-long-name", Level: "write", Decision: "approved"}}
		m = resize(m, width, 30)

		check := func(label string, m Model) {
			t.Helper()
			out := view(m)
			if rows := strings.Count(out, "\n") + 1; rows > 30 {
				t.Errorf("%s, width %d: %d lines in a 30-line window", label, width, rows)
			}
			for _, line := range strings.Split(out, "\n") {
				if n := utf8.RuneCountInString(line); n > width {
					t.Errorf("%s, width %d: a line is %d wide: %q", label, width, n, line)
				}
			}
		}

		check("overview", m)
		m2, cmd := send(m, press("4"))
		m2, _ = send(m2, cmd())
		check("history", m2)
		check("containers", keys(m, "2"))
		check("services", keys(m, "3"))
		check("help", keys(m, "?"))
		check("explain", withAdvice(t, m))
		check("logs", openLogs(t, m))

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

func TestFindingsAreTruncatedAndTheFooterStays(t *testing.T) {
	r := sampleReading()
	r.Snapshot.Units = nil
	for i := 0; i < 15; i++ {
		r.Snapshot.Units = append(r.Snapshot.Units, collector.Unit{
			Name: fmt.Sprintf("svc%02d.service", i), Active: "failed", Sub: "failed", Description: "d",
		})
	}
	m, _ := testModelAt(t, r)
	m = resize(m, 80, 30)

	out := view(m)
	lines := strings.Split(out, "\n")
	if len(lines) != 30 {
		t.Errorf("view is %d lines in a 30-line window", len(lines))
	}
	mustContain(t, out, "more")
	if last := lines[len(lines)-1]; !strings.Contains(last, "quit") {
		t.Errorf("the key hints should be on the last line, got %q", last)
	}
}

func TestMachineTextCannotInjectEscapeCodes(t *testing.T) {
	r := sampleReading()
	r.Snapshot.Containers = []collector.Container{
		{Name: "evil\x1b[2J", Image: "img\x1b[31m", State: "running", Status: "Up\x1b]0;pwned\x07"},
	}
	r.Snapshot.Units = []collector.Unit{{Name: "x.service", Active: "failed", Sub: "failed", Description: "d\x1b[2J"}}
	m, f := testModelAt(t, r)
	f.history = []audit.Entry{{Command: "cmd\x1b[2J", Level: "read", Decision: "auto"}}

	screens := map[string]Model{
		"overview":   m,
		"containers": keys(m, "2"),
		"services":   keys(m, "3"),
	}
	m4, cmd := send(m, press("4"))
	screens["history"], _ = send(m4, cmd())

	// The log viewer refuses odd names, so it is checked with a normal name
	// and hostile log text.
	lm, lf := testModel(t)
	lf.logText = "log\x1b[2Jline\n"
	screens["logs"] = openLogs(t, lm)

	for name, mm := range screens {
		if strings.Contains(view(mm), "\x1b") {
			t.Errorf("%s: an escape character from machine data reached the screen: %q", name, view(mm))
		}
	}
}

func TestLogsRefuseUnusualNames(t *testing.T) {
	r := sampleReading()
	r.Snapshot.Containers = []collector.Container{{Name: "my app", State: "exited", Status: "Exited (1)"}}
	m, f := testModelAt(t, r)
	m = keys(m, "2")
	m, cmd := send(m, press("l"))
	if cmd != nil || m.screen != screenTabs || len(f.logRefs) != 0 {
		t.Error("a name nocturn will not put in a command must not reach the log reader")
	}
	mustContain(t, view(m), "unusual name")
}
