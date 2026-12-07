package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

// Tail returns the last n entries of the log at path, oldest first. A missing
// log has no entries, and n <= 0 means all of them.
//
// It reads the log but does not check the hash chain; use Verify for that. A
// last line that was cut off by a crash is not an entry yet, so it is skipped.
func Tail(path string, n int) ([]Entry, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("audit: open log: %w", err)
	}
	defer f.Close()

	if err := lockShared(f); err == nil {
		defer func() { _ = unlockFile(f) }()
	}

	br := bufio.NewReaderSize(f, 64*1024)
	var entries []Entry
	for {
		line, readErr := br.ReadBytes('\n')
		if len(line) > 0 {
			complete := line[len(line)-1] == '\n'
			var e Entry
			if jerr := json.Unmarshal(bytes.TrimSuffix(line, []byte("\n")), &e); jerr != nil {
				if complete {
					return nil, fmt.Errorf("audit: unreadable entry: %w", jerr)
				}
			} else {
				entries = append(entries, e)
				if n > 0 && len(entries) > n {
					copy(entries, entries[1:])
					entries = entries[:n]
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return entries, nil
			}
			return nil, fmt.Errorf("audit: read log: %w", readErr)
		}
	}
}
