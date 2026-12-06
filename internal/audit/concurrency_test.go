package audit

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func lineCount(t *testing.T, path string) int {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(b), "\n")
}

// Two Loggers on one file behave like two nocturn processes. Before the lock
// existed, this broke the chain.
func TestConcurrentLoggersKeepChainValid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	const workers, perWorker = 4, 25
	var wg sync.WaitGroup
	for _, l := range []*Logger{a, b} {
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range perWorker {
					if err := l.Record(Entry{Command: "uptime", Level: "read", Decision: DecisionAuto}); err != nil {
						t.Errorf("Record: %v", err)
						return
					}
				}
			}()
		}
	}
	wg.Wait()

	if err := Verify(path); err != nil {
		t.Fatalf("chain is broken after concurrent writers: %v", err)
	}
	if got, want := lineCount(t, path), 2*workers*perWorker; got != want {
		t.Errorf("log has %d lines, want %d", got, want)
	}
}

func TestSecondLoggerContinuesTheChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	a, _ := Open(path)
	defer a.Close()
	b, _ := Open(path)
	defer b.Close()

	for i, l := range []*Logger{a, b, a, b} {
		if err := l.Record(Entry{Command: "uptime", Level: "read", Decision: DecisionAuto}); err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
	}
	if err := Verify(path); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestRecordRefusesToChainOntoAModifiedLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.Record(Entry{Command: "uptime", Level: "read", Decision: DecisionAuto}); err != nil {
		t.Fatal(err)
	}

	raw, _ := os.ReadFile(path)
	tampered := strings.Replace(string(raw), `"command":"uptime"`, `"command":"reboot"`, 1)
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}

	err = l.Record(Entry{Command: "uptime", Level: "read", Decision: DecisionAuto})
	if err == nil || !strings.Contains(err.Error(), "modified") {
		t.Fatalf("err = %v, want it to say the last entry was modified", err)
	}
}
