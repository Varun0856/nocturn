// Package audit keeps an append-only, tamper-evident record of every command
// nocturn proposed, approved, denied or ran.
//
// Each line of the log is one JSON object. Every entry stores the hash of the
// entry before it, so editing or deleting an old line breaks the chain and
// Verify reports it. This detects tampering. It does not prevent it: someone
// with write access can rewrite the whole file, so ship the log somewhere
// else if you need stronger guarantees.
//
// Several nocturn processes can share one log. Record takes a file lock and
// reads the real last hash from the file each time, so two writers can never
// chain onto the same entry.
package audit

import (
	"bufio"
	"bytes"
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

// maxLineBytes is the longest log line we will read back.
const maxLineBytes = 1 << 20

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

// Logger appends entries to a file. It is safe for concurrent use, both by
// goroutines and by other processes writing the same file.
type Logger struct {
	mu sync.Mutex
	f  *os.File
}

// Open opens (or creates) the log at path.
// It refuses to open a log whose chain is already broken, so you never keep
// appending to a file that has been tampered with.
func Open(path string) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("audit: create directory: %w", err)
	}
	if _, err := verify(path); err != nil {
		return nil, err
	}
	// Read and write access: Record reads the last entry back under the lock.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open log: %w", err)
	}
	return &Logger{f: f}, nil
}

// Record stamps, chains and appends one entry, and syncs it to disk.
func (l *Logger) Record(e Entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if err := lockFile(l.f); err != nil {
		return fmt.Errorf("audit: lock log: %w", err)
	}
	// Closing the file would also release the lock, so a failed unlock is
	// not worth failing the write for.
	defer func() { _ = unlockFile(l.f) }()

	prev, err := lastHash(l.f)
	if err != nil {
		return err
	}

	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	e.Time = e.Time.UTC()
	e.PrevHash = prev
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
	return nil
}

// lastHash returns the hash of the final entry in f, or "" for an empty
// file. It also checks that entry's own hash, so a new entry is never
// chained onto a line that was edited.
func lastHash(f *os.File) (string, error) {
	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("audit: stat log: %w", err)
	}
	size := info.Size()
	if size == 0 {
		return "", nil
	}

	n := min(size, maxLineBytes+1)
	buf := make([]byte, n)
	if _, err := f.ReadAt(buf, size-n); err != nil {
		return "", fmt.Errorf("audit: read last entry: %w", err)
	}
	buf = bytes.TrimRight(buf, "\n")
	start := bytes.LastIndexByte(buf, '\n') + 1 // 0 when there is only one line
	if start == 0 && size > n {
		return "", errors.New("audit: last entry is too long to read")
	}

	var e Entry
	if err := json.Unmarshal(buf[start:], &e); err != nil {
		return "", fmt.Errorf("audit: last line is not valid JSON: %w", err)
	}
	if e.Hash != hashOf(e) {
		return "", errors.New("audit: last entry was modified")
	}
	return e.Hash, nil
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
	sc.Buffer(make([]byte, 0, 64*1024), maxLineBytes) // lines can be long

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
