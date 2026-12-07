package audit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fragment = `{"time":"2026-12-06T10:00:00Z","command":"rm -r` // power cut mid-write

func appendRaw(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyReportsAnUnfinishedLastEntry(t *testing.T) {
	l, path := newLog(t)
	record(t, l, "ls")
	record(t, l, "uptime")
	appendRaw(t, path, fragment)

	if err := Verify(path); !errors.Is(err, ErrIncompleteTail) {
		t.Fatalf("Verify = %v, want ErrIncompleteTail", err)
	}
}

func TestOpenRepairsAnUnfinishedLastEntry(t *testing.T) {
	l, path := newLog(t)
	record(t, l, "ls")
	record(t, l, "uptime")
	appendRaw(t, path, fragment)

	b, err := Open(path)
	if err != nil {
		t.Fatalf("Open must repair a crash, not refuse it: %v", err)
	}
	defer b.Close()

	rec, ok := b.Recovery()
	if !ok || rec.Bytes != int64(len(fragment)) || rec.SavedTo != path+".recovered" {
		t.Fatalf("Recovery = %+v, %v", rec, ok)
	}
	saved, err := os.ReadFile(rec.SavedTo)
	if err != nil || !strings.Contains(string(saved), fragment) {
		t.Errorf("the removed fragment should be kept: %q, %v", saved, err)
	}

	if err := Verify(path); err != nil {
		t.Fatalf("the repaired log should verify: %v", err)
	}
	entries, err := Tail(path, 0)
	if err != nil || len(entries) != 3 {
		t.Fatalf("Tail = %d entries, %v; want 2 real ones and a recovery note", len(entries), err)
	}
	note := entries[2]
	if note.Decision != DecisionRecovered || !strings.Contains(note.Reason, "unfinished") {
		t.Errorf("the repair should be recorded in the log: %+v", note)
	}

	record(t, b, "df")
	if err := Verify(path); err != nil {
		t.Fatalf("writing after a repair broke the chain: %v", err)
	}
}

func TestRecordRepairsWhenAnotherWriterCrashed(t *testing.T) {
	l, path := newLog(t)
	record(t, l, "ls")
	appendRaw(t, path, fragment) // a different process died mid-write

	record(t, l, "df") // a long-running dashboard must not get stuck

	if err := Verify(path); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got := lineCount(t, path); got != 3 {
		t.Errorf("log has %d lines, want the entry, a recovery note and the new entry", got)
	}
	if _, ok := l.Recovery(); !ok {
		t.Error("the Logger should report that it repaired the log")
	}
}

func TestACompleteEntryWithoutANewlineIsKept(t *testing.T) {
	l, path := newLog(t)
	record(t, l, "ls")
	record(t, l, "uptime")

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.TrimSuffix(string(raw), "\n")), 0o600); err != nil {
		t.Fatal(err)
	}

	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, ok := b.Recovery(); ok {
		t.Error("nothing was lost, so nothing should be reported as recovered")
	}
	record(t, b, "df")

	if err := Verify(path); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got := lineCount(t, path); got != 3 {
		t.Errorf("log has %d lines, want 3 (each entry on its own line)", got)
	}
}

func TestAnUnfinishedEntryAloneIsRemoved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	appendRawNew(t, path, fragment)

	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := Verify(path); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	entries, err := Tail(path, 0)
	if err != nil || len(entries) != 1 || entries[0].PrevHash != "" {
		t.Fatalf("Tail = %+v, %v; want just the recovery note at the start of the chain", entries, err)
	}
}

func appendRawNew(t *testing.T, path, s string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestTailIgnoresAnUnfinishedLastEntry(t *testing.T) {
	l, path := newLog(t)
	record(t, l, "ls")
	record(t, l, "uptime")
	appendRaw(t, path, fragment)

	entries, err := Tail(path, 0)
	if err != nil || len(entries) != 2 {
		t.Fatalf("Tail = %d entries, %v; want 2", len(entries), err)
	}
}

func TestTamperingIsNeverMistakenForACrash(t *testing.T) {
	l, path := newLog(t)
	record(t, l, "ls")
	record(t, l, "cat")
	record(t, l, "uptime")

	raw, _ := os.ReadFile(path)
	tampered := strings.Replace(string(raw), `"command":"cat"`, `"command":"rm"`, 1)
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	appendRaw(t, path, fragment) // a crash fragment on top of the tampering

	if _, err := Open(path); err == nil {
		t.Fatal("a log with an edited entry must be refused")
	}
	if _, err := os.Stat(path + ".recovered"); err == nil {
		t.Error("nothing should be repaired in a log that has been tampered with")
	}
}
