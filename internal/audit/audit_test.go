package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func newLog(t *testing.T) (*Logger, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "nested", "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { l.Close() })
	return l, path
}

func record(t *testing.T, l *Logger, cmd string) {
	t.Helper()
	err := l.Record(Entry{Command: cmd, Level: "read", Reason: "test", Decision: DecisionAuto})
	if err != nil {
		t.Fatalf("Record(%q): %v", cmd, err)
	}
}

func TestRecordAndVerify(t *testing.T) {
	l, path := newLog(t)
	record(t, l, "ls")
	record(t, l, "docker ps")
	record(t, l, "uptime")
	if err := Verify(path); err != nil {
		t.Fatalf("Verify on a healthy log: %v", err)
	}
}

func TestChainResumesAfterReopen(t *testing.T) {
	l, path := newLog(t)
	record(t, l, "ls")
	l.Close()

	l2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer l2.Close()
	record(t, l2, "docker ps")

	if err := Verify(path); err != nil {
		t.Fatalf("chain should survive a reopen: %v", err)
	}
}

func TestVerifyDetectsEditedLine(t *testing.T) {
	l, path := newLog(t)
	record(t, l, "ls")
	record(t, l, "docker ps")
	l.Close()

	data, _ := os.ReadFile(path)
	tampered := strings.Replace(string(data), "docker ps", "rm -rf /", 1)
	os.WriteFile(path, []byte(tampered), 0o600)

	if err := Verify(path); err == nil {
		t.Fatal("Verify should fail after a line was edited")
	}
}

func TestVerifyDetectsDeletedLine(t *testing.T) {
	l, path := newLog(t)
	record(t, l, "one")
	record(t, l, "two")
	record(t, l, "three")
	l.Close()

	data, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	os.WriteFile(path, []byte(lines[0]+"\n"+lines[2]+"\n"), 0o600) // drop the middle

	if err := Verify(path); err == nil {
		t.Fatal("Verify should fail after a line was deleted")
	}
}

func TestOpenRefusesTamperedLog(t *testing.T) {
	l, path := newLog(t)
	record(t, l, "ls")
	l.Close()

	data, _ := os.ReadFile(path)
	os.WriteFile(path, []byte(strings.Replace(string(data), `"ls"`, `"cat"`, 1)), 0o600)

	if _, err := Open(path); err == nil {
		t.Fatal("Open should refuse a tampered log")
	}
}

func TestVerifyMissingFileIsOK(t *testing.T) {
	if err := Verify(filepath.Join(t.TempDir(), "nope.jsonl")); err != nil {
		t.Fatalf("a missing log is an empty log, got %v", err)
	}
}

func TestFilePermissions(t *testing.T) {
	l, path := newLog(t)
	record(t, l, "ls")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("log permissions = %o, want 600", perm)
	}
}

func TestConcurrentRecord(t *testing.T) {
	l, path := newLog(t)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			record(t, l, fmt.Sprintf("cmd-%d", i))
		}(i)
	}
	wg.Wait()
	if err := Verify(path); err != nil {
		t.Fatalf("concurrent writes broke the chain: %v", err)
	}
}
