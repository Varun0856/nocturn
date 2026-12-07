package main

import (
	"os/exec"
	"strings"
	"testing"
)

func TestEveryShellCompletesEveryCommand(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish"} {
		script, err := completionScript(shell)
		if err != nil {
			t.Fatalf("%s: %v", shell, err)
		}
		for _, c := range commandList() {
			if !strings.Contains(script, c.name) {
				t.Errorf("%s completion does not mention %q", shell, c.name)
			}
		}
		for _, flag := range []string{"--json", "--no-logs", "--long"} {
			if !strings.Contains(script, flag[2:]) {
				t.Errorf("%s completion does not mention %s", shell, flag)
			}
		}
	}
}

func TestBashCompletionIsValidBash(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not installed")
	}
	script, _ := completionScript("bash")
	cmd := exec.Command(bash, "-n")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("bash rejected the completion script: %v\n%s\n--- script ---\n%s", err, out, script)
	}
}

func TestBashCompletionBehaves(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not installed")
	}
	script, _ := completionScript("bash")
	driver := script + `
complete_for() {
    COMP_WORDS=("$@")
    COMP_CWORD=$(( ${#COMP_WORDS[@]} - 1 ))
    COMPREPLY=()
    _nocturn
    echo "${COMPREPLY[*]}"
}
complete_for nocturn do
complete_for nocturn doctor --j
complete_for nocturn --config /tmp/x conf
complete_for nocturn config ""
`
	out, err := exec.Command(bash, "-c", driver).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	want := []string{"doctor", "--json", "config", "path show init check --help"}
	if len(lines) != len(want) {
		t.Fatalf("got %q, want %d lines", lines, len(want))
	}
	for i := range want {
		if strings.TrimSpace(lines[i]) != want[i] {
			t.Errorf("completion %d = %q, want %q", i, lines[i], want[i])
		}
	}
}

func TestCompletionWordsOnlyNameRealCommands(t *testing.T) {
	real := map[string]bool{}
	for _, c := range commandList() {
		real[c.name] = true
	}
	for name := range completionWords {
		if !real[name] {
			t.Errorf("completionWords names %q, which is not a command", name)
		}
	}
}

func TestShellSpecificMarkers(t *testing.T) {
	zsh, _ := completionScript("zsh")
	fish, _ := completionScript("fish")
	if !strings.HasPrefix(zsh, "#compdef nocturn") || !strings.Contains(zsh, "_describe") {
		t.Error("the zsh script is missing its markers")
	}
	if !strings.Contains(fish, "complete -c nocturn") || !strings.Contains(fish, "__fish_use_subcommand") {
		t.Error("the fish script is missing its markers")
	}
}

func TestEscaping(t *testing.T) {
	if got := zshEscaper.Replace("a:b'c"); got != `a\:b'\''c` {
		t.Errorf("zsh escaping = %q", got)
	}
	if got := fishEscaper.Replace(`it's`); got != `it\'s` {
		t.Errorf("fish escaping = %q", got)
	}
}

func TestCompletionCommand(t *testing.T) {
	out, err := runWith(t, "", "completion", "bash")
	if err != nil || !strings.Contains(out, "_nocturn") {
		t.Fatalf("out = %q, err = %v", out, err)
	}
	for _, args := range [][]string{{"completion"}, {"completion", "powershell"}, {"completion", "bash", "zsh"}} {
		if _, err := runWith(t, "", args...); err == nil {
			t.Errorf("%v: expected an error", args)
		}
	}
	out, err = runWith(t, "", "completion", "--help")
	if err != nil || !strings.Contains(out, "Usage: nocturn completion") {
		t.Errorf("help: %q, %v", out, err)
	}
}
