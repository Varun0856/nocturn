// Package audit keeps an append-only, tamper-evident record of every command
// nocturn proposed, approved, denied or ran.
//
// Each line of the log is one JSON object. Every entry stores the hash of the
// entry before it, so editing or deleting an old line breaks the chain and
// Verify reports it. This detects tampering. It does not prevent it: someone
// with write access can rewrite the whole file, so ship the log somewhere
// else if you need stronger guarantees.
//
// Several nocturn processes can share one log. Writers take a file lock and
// read the real last hash from the file each time, so two writers can never
// chain onto the same entry.
//
// If nocturn or the machine stops in the middle of a write, the log ends with
// an unfinished line. The next writer saves that fragment next to the log
// (audit.jsonl.recovered), removes it, and records that it did so, instead of
// refusing to work.
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// maxLineBytes is the longest log line we will read back.
const maxLineBytes = 1 << 20

// Decision records what happened to a command.
const (
	DecisionAuto      = "auto"      // Read-level command, ran without asking
	DecisionApproved  = "approved"  // a human said yes
	DecisionDenied    = "denied"    // a human said no
	DecisionRecovered = "recovered" // not a command: the log itself was repaired
)

// ErrIncompleteTail means the last entry was only partly written, which
// happens when nocturn or the machine stops mid-write. It is not tampering:
// the next write removes the fragment and keeps a copy.
var ErrIncompleteTail = errors.New("audit: the last entry is incomplete (a write was interrupted); the next write will remove it and keep a copy")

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

// Recovery describes an unfinished entry that was found and removed.
type Recovery struct {
	Bytes   int64  // how much was removed
	SavedTo string // where a copy was kept
}

// Logger appends entries to a file. It is safe for concurrent use, both by
// goroutines and by other processes writing the same file.
type Logger struct {
	mu        sync.Mutex
	f         *os.File
	path      string
	note      string    // a repair that still has to be written into the log
	recovered *Recovery // set once a repair happened
}

// Open opens (or creates) the log at path.
//
// It refuses to open a log whose chain is broken, so you never keep
// appending to a file that has been tampered with. An unfinished last line
// is different: that is a crash, and it is repaired.
func Open(path string) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("audit: create directory: %w", err)
	}
	// Read and write access: writers read the last entry back under the lock.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open log: %w", err)
	}
	l := &Logger{f: f, path: path}
	if err := l.startup(); err != nil {
		if closeErr := f.Close(); closeErr != nil {
			return nil, errors.Join(err, fmt.Errorf("audit: close log: %w", closeErr))
		}
		return nil, err
	}
	return l, nil
}

// startup checks the whole chain and repairs an unfinished last line. It
// holds the file lock throughout: another process may be writing, and its
// half-written line must not be mistaken for a crash.
func (l *Logger) startup() error {
	if err := lockFile(l.f); err != nil {
		return fmt.Errorf("audit: lock log: %w", err)
	}
	defer func() { _ = unlockFile(l.f) }()

	info, err := l.f.Stat()
	if err != nil {
		return fmt.Errorf("audit: stat log: %w", err)
	}
	if _, err := scan(io.NewSectionReader(l.f, 0, info.Size())); err != nil {
		return err
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	prev, err := l.prepareTail()
	if err != nil {
		return err
	}
	_, err = l.writeNote(prev)
	return err
}

// Recovery reports whether this Logger had to repair an unfinished entry.
func (l *Logger) Recovery() (Recovery, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.recovered == nil {
		return Recovery{}, false
	}
	return *l.recovered, true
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

	prev, err := l.prepareTail()
	if err != nil {
		return err
	}
	if prev, err = l.writeNote(prev); err != nil {
		return err
	}
	_, err = l.appendEntry(e, prev)
	return err
}

// appendEntry stamps, hashes and writes one entry after prev, and returns its
// hash. The caller holds l.mu and the file lock.
func (l *Logger) appendEntry(e Entry, prev string) (string, error) {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	e.Time = e.Time.UTC()
	e.PrevHash = prev
	e.Hash = hashOf(e)

	line, err := json.Marshal(e)
	if err != nil {
		return "", fmt.Errorf("audit: encode entry: %w", err)
	}
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		return "", fmt.Errorf("audit: write entry: %w", err)
	}
	if err := l.f.Sync(); err != nil {
		return "", fmt.Errorf("audit: sync log: %w", err)
	}
	return e.Hash, nil
}

// writeNote records a pending repair in the log, so the history shows that it
// happened. It returns the hash the next entry must follow.
func (l *Logger) writeNote(prev string) (string, error) {
	if l.note == "" {
		return prev, nil
	}
	hash, err := l.appendEntry(Entry{
		Command:  "audit log recovery",
		Level:    "read",
		Reason:   l.note,
		Decision: DecisionRecovered,
	}, prev)
	if err != nil {
		return prev, err
	}
	l.note = ""
	return hash, nil
}

// prepareTail makes sure the file ends cleanly, repairing an unfinished last
// line if there is one, and returns the hash of the last entry ("" for an
// empty log). The caller holds l.mu and the file lock.
func (l *Logger) prepareTail() (string, error) {
	info, err := l.f.Stat()
	if err != nil {
		return "", fmt.Errorf("audit: stat log: %w", err)
	}
	size := info.Size()
	if size == 0 {
		return "", nil
	}

	n := min(size, maxLineBytes+1)
	buf := make([]byte, n)
	if _, err := l.f.ReadAt(buf, size-n); err != nil {
		return "", fmt.Errorf("audit: read last entry: %w", err)
	}
	if buf[len(buf)-1] != '\n' {
		return l.repairUnfinished(buf, size)
	}

	trimmed := bytes.TrimRight(buf, "\n")
	start := bytes.LastIndexByte(trimmed, '\n') + 1 // 0 when there is only one line
	if start == 0 && size > n {
		return "", errors.New("audit: last entry is too long to read")
	}

	var e Entry
	if err := json.Unmarshal(trimmed[start:], &e); err != nil {
		return "", fmt.Errorf("audit: last line is not valid JSON: %w", err)
	}
	if e.Hash != hashOf(e) {
		return "", errors.New("audit: last entry was modified")
	}
	return e.Hash, nil
}

// repairUnfinished deals with a file that does not end in a newline.
func (l *Logger) repairUnfinished(buf []byte, size int64) (string, error) {
	cut := bytes.LastIndexByte(buf, '\n') + 1 // where the unfinished line starts in buf
	if cut == 0 && size > int64(len(buf)) {
		return "", errors.New("audit: the unfinished last entry is too long to read")
	}
	frag := buf[cut:]

	// A complete entry that only lost its newline is kept.
	var e Entry
	if json.Unmarshal(frag, &e) == nil && e.Hash == hashOf(e) {
		if _, err := l.f.Write([]byte("\n")); err != nil {
			return "", fmt.Errorf("audit: finish last entry: %w", err)
		}
		if err := l.f.Sync(); err != nil {
			return "", fmt.Errorf("audit: sync log: %w", err)
		}
		return e.Hash, nil
	}

	// Anything else is a write that never finished. Keep a copy, remove it,
	// and make sure the log says so.
	saved := l.path + ".recovered"
	if err := appendFile(saved, append(append([]byte{}, frag...), '\n')); err != nil {
		return "", fmt.Errorf("audit: save unfinished entry: %w", err)
	}
	if err := l.f.Truncate(size - int64(len(frag))); err != nil {
		return "", fmt.Errorf("audit: remove unfinished entry: %w", err)
	}
	if err := l.f.Sync(); err != nil {
		return "", fmt.Errorf("audit: sync log: %w", err)
	}
	l.recovered = &Recovery{Bytes: int64(len(frag)), SavedTo: saved}
	l.note = fmt.Sprintf("removed %d bytes of an unfinished write; a copy is in %s", len(frag), saved)
	return l.prepareTail() // the file now ends cleanly
}

func appendFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}

	if _, err := f.Write(data); err != nil {
		if closeErr := f.Close(); closeErr != nil {
			return errors.Join(err, fmt.Errorf("audit: close recovery file: %w", closeErr))
		}
		return err
	}

	if err := f.Sync(); err != nil {
		if closeErr := f.Close(); closeErr != nil {
			return errors.Join(err, fmt.Errorf("audit: close recovery file: %w", closeErr))
		}
		return err
	}

	if err := f.Close(); err != nil {
		return fmt.Errorf("audit: close recovery file: %w", err)
	}

	return nil
}

// Close closes the underlying file.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}

// Verify re-reads the whole log and checks every link in the hash chain. It
// returns ErrIncompleteTail if the last write was interrupted, which is a
// crash and not tampering.
func Verify(path string) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("audit: open for verify: %w", err)
	}
	defer f.Close()

	// A shared lock keeps a writer's half-finished line from looking like
	// damage. Where locking is unavailable we verify without it.
	if err := lockShared(f); err == nil {
		defer func() { _ = unlockFile(f) }()
	}

	torn, err := scan(f)
	if err != nil {
		return err
	}
	if torn {
		return ErrIncompleteTail
	}
	return nil
}

// scan reads the whole log and checks every entry and every link. A last
// line that is cut off before its newline, and is not a whole entry, is
// reported as torn rather than as an error.
func scan(r io.Reader) (torn bool, err error) {
	br := bufio.NewReaderSize(r, 64*1024)
	prev := ""
	for lineNo := 1; ; lineNo++ {
		line, readErr := br.ReadBytes('\n')
		if len(line) > maxLineBytes {
			return false, fmt.Errorf("audit: line %d is too long", lineNo)
		}
		if len(line) > 0 {
			complete := line[len(line)-1] == '\n'
			var e Entry
			if jerr := json.Unmarshal(bytes.TrimSuffix(line, []byte("\n")), &e); jerr != nil {
				if !complete {
					return true, nil // the write was cut off; there is nothing after it
				}
				return false, fmt.Errorf("audit: line %d is not valid JSON: %w", lineNo, jerr)
			}
			if e.PrevHash != prev {
				return false, fmt.Errorf("audit: line %d breaks the chain (entry removed or reordered)", lineNo)
			}
			if e.Hash != hashOf(e) {
				return false, fmt.Errorf("audit: line %d was modified", lineNo)
			}
			prev = e.Hash
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return false, nil
			}
			return false, fmt.Errorf("audit: read log: %w", readErr)
		}
	}
}
