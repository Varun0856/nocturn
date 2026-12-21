package main

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/Varun0856/nocturn/internal/detector"
	"github.com/Varun0856/nocturn/internal/store"
)

// metricsPath says where the history lives: --db if given, otherwise the
// settings file, otherwise the state directory.
func metricsPath(st settings, override string) (string, error) {
	if override != "" {
		return override, nil
	}
	return st.file.MetricsPath()
}

// historyPath is metricsPath for callers that can live without history: a
// path that cannot be worked out simply means there is none.
func historyPath(st settings) string {
	p, err := metricsPath(st, "")
	if err != nil {
		return ""
	}
	return p
}

// historySource gives commands access to the agent's history without making
// them care whether there is any. It opens the database when it appears, keeps
// it open, and remembers trend findings for a minute so a dashboard that
// refreshes every few seconds does not redo the sums each time.
type historySource struct {
	path string

	mu       sync.Mutex
	db       *store.Store
	problem  error
	cached   []detector.Finding
	cachedAt time.Time
}

func newHistorySource(path string) *historySource { return &historySource{path: path} }

// open returns the database if there is one. The caller holds the lock.
func (h *historySource) open() *store.Store {
	if h.db != nil {
		return h.db
	}
	if h.path == "" {
		return nil
	}
	db, err := store.OpenExisting(h.path)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			h.problem = err // there is history, but it cannot be read
		}
		return nil
	}
	h.db, h.problem = db, nil
	return db
}

// Has reports whether there is history to read.
func (h *historySource) Has() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.open() != nil
}

// Problem is why history exists but could not be opened, if that is the case.
func (h *historySource) Problem() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.problem
}

// Trends returns the slow problems the history shows, or nothing without history.
func (h *historySource) Trends(now time.Time, cfg detector.Config) []detector.Finding {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.cachedAt.IsZero() && now.Sub(h.cachedAt) < time.Minute {
		return slices.Clone(h.cached)
	}
	db := h.open()
	if db == nil {
		return nil // not remembered: an agent that starts later is picked up
	}
	h.cached, h.cachedAt = detector.TrendFindings(db, now, cfg), now
	return slices.Clone(h.cached)
}

// Close closes the database if it was opened.
func (h *historySource) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.db == nil {
		return nil
	}

	err := h.db.Close()
	h.db = nil
	return err
}

// printHistoryNote tells the person about history at the end of a report:
// either why it could not be read, or how to get it.
func printHistoryNote(out io.Writer, h *historySource) {
	switch {
	case h.Problem() != nil:
		fmt.Fprintf(out, "history is unavailable: %s\n", safe(h.Problem().Error()))
	case !h.Has():
		fmt.Fprintln(out, "tip: run the nocturn agent to also catch slow trends, such as a disk that is filling up (see: nocturn help agent)")
	}
}

// Incidents returns the findings recorded since the given time, or false when
// there is no history to read.
func (h *historySource) Incidents(since time.Time) ([]store.FindingRecord, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	db := h.open()
	if db == nil {
		return nil, false
	}
	records, err := db.Incidents(since, 200)
	return records, err == nil
}

// Store returns the open history database, or nil if there is none. The
// caller must not close it.
func (h *historySource) Store() *store.Store {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.open()
}
