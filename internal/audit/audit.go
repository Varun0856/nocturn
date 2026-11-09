// Package audit keeps an append-only, tamper-evident record of every command
// nocturn proposed, approved, denied or ran.
//
// Each line of the log is one JSON object. Every entry stores the hash of the
// entry before it, so editing or deleting an old line breaks the chain and
// Verify reports it. This detects tampering. It does not prevent it: someone
// with write access can rewrite the whole file, so ship the log somewhere
// else if you need stronger guarantees.
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Decision records what happened to a command.
const (
	DecisionAuto     = "auto"     // Read-level command, ran without asking
	DecisionApproved = "approved" // a human said yes
	DecisionDenied   = "denied"   // a human said no
)

// Entry is one line in the audit log.
type Entry struct {
	Time     time.Time `json:"time"`
	Command  string    `json:"command"`
	Level    string    `json:"level"` // safety.Level.String()
	Reason   string    `json:"reason"`
	Decision string    `json:"decision"`
	PrevHash string    `json:"prev_hash"`
	Hash     string    `json:"hash"`
}

// hashOf returns the SHA-256 of the entry with its own Hash field blanked,
// so the hash covers every other field, including PrevHash.
func hashOf(e Entry) string {
	e.Hash = ""
	b, _ := json.Marshal(e) // cannot fail: only strings and a time
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Logger appends entries to a file. It is safe for concurrent use.
type Logger struct {
	mu       sync.Mutex
	f        *os.File
	lastHash string
}

// Open opens (or creates) the log at path and resumes the hash chain.
// It refuses to open a log whose chain is already broken, so you never keep
// appending to a file that has been tampered with.
func Open(path string) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("audit: create directory: %w", err)
	}
	last, err := verify(path)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open log: %w", err)
	}
	return &Logger{f: f, lastHash: last}, nil
}

// Record stamps, chains and appends one entry, and syncs it to disk.
func (l *Logger) Record(e Entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	e.Time = e.Time.UTC()
	e.PrevHash = l.lastHash
	e.Hash = hashOf(e)

	line, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("audit: encode entry: %w", err)
	}
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("audit: write entry: %w", err)
	}
	if err := l.f.Sync(); err != nil {
		return fmt.Errorf("audit: sync log: %w", err)
	}
	l.lastHash = e.Hash
	return nil
}

// Close closes the underlying file.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}

// Verify re-reads the whole log and checks every link in the hash chain.
func Verify(path string) error {
	_, err := verify(path)
	return err
}

// verify returns the hash of the last entry (empty for a missing or empty log).
func verify(path string) (string, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("audit: open for verify: %w", err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024) // lines can be long

	prev := ""
	line := 0
	for sc.Scan() {
		line++
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return "", fmt.Errorf("audit: line %d is not valid JSON: %w", line, err)
		}
		if e.PrevHash != prev {
			return "", fmt.Errorf("audit: line %d breaks the chain (entry removed or reordered)", line)
		}
		if e.Hash != hashOf(e) {
			return "", fmt.Errorf("audit: line %d was modified", line)
		}
		prev = e.Hash
	}
	if err := sc.Err(); err != nil {
		return "", fmt.Errorf("audit: read log: %w", err)
	}
	return prev, nil
}
