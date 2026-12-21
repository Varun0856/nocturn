package main

import (
	"strings"
	"testing"
)

func chatDemo(t *testing.T, input string) string {
	t.Helper()
	setup(t)
	out, err := runWith(t, input, "chat", "--demo")
	if err != nil {
		t.Fatalf("chat --demo: %v\n%s", err, out)
	}
	return out
}

func TestChatDemoAnswersWithCitedFacts(t *testing.T) {
	out := chatDemo(t, "why is my system slow?\n/evidence\n/quit\n")
	for _, want := range []string{
		"nocturn chat (demo", "checking findings", "checking investigate",
		"Facts (each one cites the evidence", "apache2 (pid 912)", "[T2]",
		"Hypotheses (guesses, not proven)", "Not known",
		"Confidence: medium (2 kinds of evidence", "worked out by nocturn, not reported by the model",
		"T1   findings", "T2   investigate",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the chat is missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "NOT VERIFIED") {
		t.Errorf("every demo citation is real:\n%s", out)
	}
}

func TestChatDemoSuggestsFixesAndRunsOneAfterApproval(t *testing.T) {
	out := chatDemo(t, "why is it slow?\nwhat should I do about it?\n/plans\n/run P1\ny\n/quit\n")
	for _, want := range []string{
		"Suggested fixes (nothing runs until you choose one",
		"P1 [write] systemctl stop apache2.service", "P2 [write] systemctl restart nginx.service", "P3 [write] docker start postgres",
		"impact:", "undo:",
		"nocturn wants to run:", "systemctl stop apache2.service", "run it? [y/N]", "ran: systemctl stop apache2.service",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the chat is missing %q:\n%s", want, out)
		}
	}
}

func TestChatNeverRunsAFixWithoutApproval(t *testing.T) {
	out := chatDemo(t, "why?\nwhat should I do?\n/run P1\nn\n/quit\n")
	if strings.Contains(out, "ran: ") || !strings.Contains(out, "command denied") {
		t.Errorf("declining must stop the fix:\n%s", out)
	}
}

func TestChatCommandsAndMistakes(t *testing.T) {
	out := chatDemo(t, "/help\n/plans\n/evidence\n/run P9\n/run\n/nope\n\n/clear\n/quit\n")
	for _, want := range []string{
		"/evidence", "no fixes have been suggested yet", "nothing has been gathered yet",
		"usage: /run P<number>; there are 0 suggested fix", `unknown command "/nope"`, "started a new conversation",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the chat is missing %q:\n%s", want, out)
		}
	}
}

func TestChatFollowUpsReuseEvidence(t *testing.T) {
	out := chatDemo(t, "why is it slow?\nshow me the postgres logs\n/evidence\n/quit\n")
	if strings.Count(out, "checking findings") != 1 || strings.Count(out, "checking investigate") != 1 {
		t.Errorf("the second question should reuse the first one's evidence:\n%s", out)
	}
	if !strings.Contains(out, "checking logs (kind=docker, name=postgres)") || !strings.Contains(out, "T3   logs") {
		t.Errorf("the log check is missing:\n%s", out)
	}
}

func TestChatEndsOnEndOfInput(t *testing.T) {
	chatDemo(t, "why is it slow?\n") // no /quit: reaching the end of the input must be a clean exit
}

func TestChatHelpAndMistakes(t *testing.T) {
	setup(t)
	if out, err := runWith(t, "", "chat", "--help"); err != nil || !strings.Contains(out, "Usage: nocturn chat") {
		t.Errorf("help: %q, %v", out, err)
	}
	if _, err := runWith(t, "", "chat", "extra"); err == nil {
		t.Error("stray arguments")
	}
}

func TestChatToolsRefuseWhatTheyShould(t *testing.T) {
	tb := &toolbox{}
	byName := map[string]func(map[string]string) (string, error){}
	for _, tool := range tb.tools() {
		tool := tool
		byName[tool.Name] = func(a map[string]string) (string, error) { return tool.Run(nil, a) }
	}

	for name, args := range map[string]map[string]string{
		"logs":        {"kind": "file", "name": "x"},
		"history":     {"metric": "cpu.percent"},
		"check":       {"command": "ls"},
		"propose_fix": {"action": "explode", "target": "x"},
		"processes":   {},
		"network":     {},
		"disks":       {},
	} {
		if _, err := byName[name](args); err == nil {
			t.Errorf("%s %v on an empty toolbox should be an error, not an empty answer", name, args)
		}
	}
	if _, err := byName["logs"](map[string]string{"kind": "docker", "name": "a b; rm"}); err == nil {
		t.Error("an unusual name must be refused")
	}
	if out, err := byName["findings"](nil); err != nil || !strings.Contains(out, "nothing looks wrong") {
		t.Errorf("findings: %q, %v", out, err)
	}
}
