package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestTailReturnsTheLastEntriesOldestFirst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for i := 1; i <= 5; i++ {
		if err := l.Record(Entry{Command: fmt.Sprintf("c%d", i), Level: "read", Decision: DecisionAuto}); err != nil {
			t.Fatal(err)
		}
	}

	commands := func(n int) []string {
		t.Helper()
		got, err := Tail(path, n)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range got {
			out = append(out, e.Command)
		}
		return out
	}

	if got := fmt.Sprint(commands(3)); got != "[c3 c4 c5]" {
		t.Errorf("Tail(3) = %s, want [c3 c4 c5]", got)
	}
	if got := fmt.Sprint(commands(0)); got != "[c1 c2 c3 c4 c5]" {
		t.Errorf("Tail(0) = %s, want everything", got)
	}
	if got := fmt.Sprint(commands(10)); got != "[c1 c2 c3 c4 c5]" {
		t.Errorf("Tail(10) = %s, want everything", got)
	}
}

func TestTailOfAMissingLog(t *testing.T) {
	got, err := Tail(filepath.Join(t.TempDir(), "none.log"), 5)
	if err != nil || got != nil {
		t.Fatalf("Tail = %v, %v; want nothing and no error", got, err)
	}
}

func TestTailRejectsGarbage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(path, []byte("not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Tail(path, 5); err == nil {
		t.Fatal("expected an error for an unreadable line")
	}
}
