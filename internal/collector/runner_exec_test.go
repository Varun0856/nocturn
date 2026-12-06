package collector

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func script(t *testing.T, body string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs /bin/sh")
	}
	path := filepath.Join(t.TempDir(), "noisy.sh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestExecRunnerReturnsStdoutAndStderr(t *testing.T) {
	cmd := script(t, "echo out\necho err >&2\n")
	got, err := ExecRunner{}.Run(context.Background(), cmd)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(got, "out") || !strings.Contains(got, "err") {
		t.Errorf("output = %q, want both streams", got)
	}
}

func TestPlainRunKeepsStderrOut(t *testing.T) {
	cmd := script(t, "echo out\necho err >&2\n")
	got, err := runCommand(context.Background(), cmd, 0, 0, false)
	if err != nil || got != "out\n" {
		t.Fatalf("runCommand = %q, %v; want stdout only", got, err)
	}
}

func TestFailureMessageIncludesTheProgramsOwnWords(t *testing.T) {
	cmd := script(t, "echo boom >&2\nexit 3\n")
	for _, merge := range []bool{true, false} {
		_, err := runCommand(context.Background(), cmd, 0, 0, merge)
		if err == nil || !strings.Contains(err.Error(), "boom") {
			t.Errorf("merge=%v: err = %v, want it to contain the program's message", merge, err)
		}
	}
}
