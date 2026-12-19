// Package store keeps nocturn's memory: a time series of readings, a record of
// when each finding appeared and went away, and a note of which agent is
// recording. It is one SQLite file, opened through a driver written in Go, so
// nothing here needs a C compiler.
//
// The file is in WAL mode, so the agent can write while the dashboard and the
// command line read.
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // the pure-Go SQLite driver; it registers itself as "sqlite"

	"github.com/Varun0856/nocturn/internal/trend"
)

const schemaVersion = 1

// maxPoints caps one query, so a careless request cannot use all the memory.
const maxPoints = 200_000

// ErrNotFound means there is no history database yet: the agent has not run.
var ErrNotFound = errors.New("store: there is no history yet")

var schema = []string{
	`CREATE TABLE IF NOT EXISTS metrics (
		id   INTEGER PRIMARY KEY,
		name TEXT NOT NULL UNIQUE)`,
	`CREATE TABLE IF NOT EXISTS samples (
		metric INTEGER NOT NULL,
		ts     INTEGER NOT NULL,
		value  REAL NOT NULL,
		PRIMARY KEY (metric, ts)) WITHOUT ROWID`,
	`CREATE TABLE IF NOT EXISTS findings (
		id         TEXT NOT NULL,
		severity   INTEGER NOT NULL,
		title      TEXT NOT NULL,
		detail     TEXT NOT NULL,
		first_seen INTEGER NOT NULL,
		last_seen  INTEGER NOT NULL,
		closed     INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (id, first_seen))`,
	`CREATE INDEX IF NOT EXISTS findings_by_time ON findings (first_seen)`,
	`CREATE TABLE IF NOT EXISTS agent (
		slot      INTEGER PRIMARY KEY CHECK (slot = 1),
		pid       INTEGER NOT NULL,
		started   INTEGER NOT NULL,
		heartbeat INTEGER NOT NULL,
		interval  INTEGER NOT NULL)`,
}

// Store is an open history database. It is safe for concurrent use.
type Store struct {
	db  *sql.DB
	mu  sync.Mutex // serialises writers and guards ids
	ids map[string]int64
}

// Exists reports whether a history database is already there.
func Exists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// Open opens the database, creating it if needed. Use it in the agent.
func Open(path string) (*Store, error) { return open(path, true) }

// OpenExisting opens a database the agent has already created, and reports
// ErrNotFound if there is none. Use it to read history.
func OpenExisting(path string) (*Store, error) { return open(path, false) }

// dsn builds the connection string. busy_timeout makes a connection wait for
// a lock instead of failing at once, WAL lets readers and the writer work
// together, and immediate transactions take the write lock when they begin.
func dsn(path string) string {
	u := url.URL{Path: path}
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(NORMAL)")
	q.Set("_txlock", "immediate")
	return "file:" + u.EscapedPath() + "?" + q.Encode()
}

func open(path string, create bool) (*Store, error) {
	if create {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("store: create directory: %w", err)
		}
		// Create the file ourselves so it is private to this user.
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return nil, fmt.Errorf("store: create %s: %w", path, err)
		}
		if err := f.Close(); err != nil {
			return nil, fmt.Errorf("store: create %s: %w", path, err)
		}
	} else if !Exists(path) {
		return nil, ErrNotFound
	}

	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		return nil, fmt.Errorf("store: open %s: %w", path, err)
	}
	db.SetMaxOpenConns(1) // SQLite has one writer anyway; this keeps use inside the process orderly
	if err := db.Ping(); err != nil {
		closeErr := db.Close()
		return nil, errors.Join(
			fmt.Errorf("store: open %s: %w", path, err),
			closeErr,
		)
	}

	s := &Store{db: db, ids: map[string]int64{}}
	if err := s.migrate(create); err != nil {
		closeErr := db.Close()
		return nil, errors.Join(err, closeErr)
	}
	return s, nil
}

func (s *Store) migrate(create bool) error {
	var version int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("store: read schema version: %w", err)
	}
	switch {
	case version > schemaVersion:
		return fmt.Errorf("store: this history was written by a newer nocturn (schema %d; this one understands %d)", version, schemaVersion)
	case version == schemaVersion:
		return nil
	case !create:
		return ErrNotFound // the file exists but the agent never set it up
	}

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("store: set up: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, stmt := range schema {
		if _, err := tx.Exec(stmt); err != nil {
			return fmt.Errorf("store: set up: %w", err)
		}
	}
	if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", schemaVersion)); err != nil {
		return fmt.Errorf("store: set up: %w", err)
	}
	return tx.Commit()
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// ---- readings ----------------------------------------------------------------

// Append records readings taken at ts, all in one transaction. Readings that
// are not real numbers are skipped.
func (s *Store) Append(ts time.Time, values map[string]float64) error {
	if len(values) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("store: record: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.Prepare("INSERT OR REPLACE INTO samples (metric, ts, value) VALUES (?, ?, ?)")
	if err != nil {
		return fmt.Errorf("store: record: %w", err)
	}
	defer stmt.Close()

	unix := ts.Unix()
	fresh := map[string]int64{} // ids made in this transaction; remembered only once it commits
	for name, v := range values {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			continue
		}
		id, err := s.metricID(tx, name, fresh)
		if err != nil {
			return err
		}
		if _, err := stmt.Exec(id, unix, v); err != nil {
			return fmt.Errorf("store: record %s: %w", name, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: record: %w", err)
	}
	for name, id := range fresh {
		s.ids[name] = id
	}
	return nil
}

func (s *Store) metricID(tx *sql.Tx, name string, fresh map[string]int64) (int64, error) {
	if name == "" || len(name) > 200 {
		return 0, fmt.Errorf("store: invalid metric name %q", name)
	}
	if id, ok := s.ids[name]; ok {
		return id, nil
	}
	if id, ok := fresh[name]; ok {
		return id, nil
	}
	if _, err := tx.Exec("INSERT OR IGNORE INTO metrics (name) VALUES (?)", name); err != nil {
		return 0, fmt.Errorf("store: add metric %s: %w", name, err)
	}
	var id int64
	if err := tx.QueryRow("SELECT id FROM metrics WHERE name = ?", name).Scan(&id); err != nil {
		return 0, fmt.Errorf("store: find metric %s: %w", name, err)
	}
	fresh[name] = id
	return id, nil
}

// Series returns a metric's readings from from (inclusive) to to (exclusive),
// oldest first. With a step, readings are averaged into buckets of that
// length, so a month of data can be drawn in a few hundred points. An unknown
// metric has no readings, and that is not an error.
func (s *Store) Series(name string, from, to time.Time, step time.Duration) ([]trend.Point, error) {
	const metric = "(SELECT id FROM metrics WHERE name = ?)"
	var (
		rows *sql.Rows
		err  error
	)
	if step > 0 {
		secs := max(int64(step/time.Second), 1)
		rows, err = s.db.Query(
			"SELECT (ts / ?) * ? AS bucket, AVG(value) FROM samples WHERE metric = "+metric+
				" AND ts >= ? AND ts < ? GROUP BY bucket ORDER BY bucket LIMIT ?",
			secs, secs, name, from.Unix(), to.Unix(), maxPoints)
	} else {
		rows, err = s.db.Query(
			"SELECT ts, value FROM samples WHERE metric = "+metric+
				" AND ts >= ? AND ts < ? ORDER BY ts LIMIT ?",
			name, from.Unix(), to.Unix(), maxPoints)
	}
	if err != nil {
		return nil, fmt.Errorf("store: read %s: %w", name, err)
	}
	defer rows.Close()

	var out []trend.Point
	for rows.Next() {
		var ts int64
		var v float64
		if err := rows.Scan(&ts, &v); err != nil {
			return nil, fmt.Errorf("store: read %s: %w", name, err)
		}
		out = append(out, trend.Point{T: time.Unix(ts, 0), V: v})
	}
	return out, rows.Err()
}

// Latest returns a metric's newest reading, if it has one.
func (s *Store) Latest(name string) (trend.Point, bool, error) {
	var ts int64
	var v float64
	err := s.db.QueryRow(
		`SELECT ts, value FROM samples WHERE metric = (SELECT id FROM metrics WHERE name = ?)
		 ORDER BY ts DESC LIMIT 1`, name).Scan(&ts, &v)
	if errors.Is(err, sql.ErrNoRows) {
		return trend.Point{}, false, nil
	}
	if err != nil {
		return trend.Point{}, false, fmt.Errorf("store: read %s: %w", name, err)
	}
	return trend.Point{T: time.Unix(ts, 0), V: v}, true, nil
}

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// Names lists the metrics that have readings and whose name starts with prefix.
func (s *Store) Names(prefix string) ([]string, error) {
	rows, err := s.db.Query(
		`SELECT name FROM metrics
		 WHERE name LIKE ? ESCAPE '\' AND EXISTS (SELECT 1 FROM samples WHERE samples.metric = metrics.id)
		 ORDER BY name`, likeEscaper.Replace(prefix)+"%")
	if err != nil {
		return nil, fmt.Errorf("store: list metrics: %w", err)
	}
	defer rows.Close()

	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("store: list metrics: %w", err)
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

// Stats summarises what is stored.
type Stats struct {
	Metrics        int
	Samples        int64
	Oldest, Newest time.Time // zero when empty
}

// Stats counts what is stored.
func (s *Store) Stats() (Stats, error) {
	var st Stats
	var oldest, newest sql.NullInt64
	if err := s.db.QueryRow("SELECT COUNT(*), MIN(ts), MAX(ts) FROM samples").Scan(&st.Samples, &oldest, &newest); err != nil {
		return Stats{}, fmt.Errorf("store: count samples: %w", err)
	}
	if err := s.db.QueryRow("SELECT COUNT(*) FROM metrics WHERE EXISTS (SELECT 1 FROM samples WHERE samples.metric = metrics.id)").Scan(&st.Metrics); err != nil {
		return Stats{}, fmt.Errorf("store: count metrics: %w", err)
	}
	if oldest.Valid {
		st.Oldest = time.Unix(oldest.Int64, 0)
	}
	if newest.Valid {
		st.Newest = time.Unix(newest.Int64, 0)
	}
	return st, nil
}

// Prune removes readings, and findings that ended, from before the given
// time. It returns how many readings it removed.
func (s *Store) Prune(before time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return 0, fmt.Errorf("store: prune: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.Exec("DELETE FROM samples WHERE ts < ?", before.Unix())
	if err != nil {
		return 0, fmt.Errorf("store: prune: %w", err)
	}
	removed, _ := res.RowsAffected()
	if _, err := tx.Exec("DELETE FROM findings WHERE closed != 0 AND closed < ?", before.Unix()); err != nil {
		return 0, fmt.Errorf("store: prune: %w", err)
	}
	if _, err := tx.Exec("DELETE FROM metrics WHERE NOT EXISTS (SELECT 1 FROM samples WHERE samples.metric = metrics.id)"); err != nil {
		return 0, fmt.Errorf("store: prune: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("store: prune: %w", err)
	}
	s.ids = map[string]int64{} // metrics may have been removed, so forget the ids
	return removed, nil
}

// ---- findings ----------------------------------------------------------------

// FindingInput is a finding as the agent sees it right now.
type FindingInput struct {
	ID       string
	Severity int
	Title    string
	Detail   string
}

// FindingRecord is a finding over time: when it appeared, when it was last
// seen, and when it went away (zero while it is still there).
type FindingRecord struct {
	ID        string
	Severity  int
	Title     string
	Detail    string
	FirstSeen time.Time
	LastSeen  time.Time
	Closed    time.Time
}

// Ongoing reports whether the finding is still there.
func (r FindingRecord) Ongoing() bool { return r.Closed.IsZero() }

// ObserveFindings tells the store what is wrong right now. A finding that is
// new starts a record, one that is still there is updated, and one that has
// gone away is closed.
func (s *Store) ObserveFindings(now time.Time, current []FindingInput) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("store: record findings: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.Query("SELECT id, first_seen FROM findings WHERE closed = 0")
	if err != nil {
		return fmt.Errorf("store: record findings: %w", err)
	}
	open := map[string]int64{}
	for rows.Next() {
		var id string
		var first int64
		if err := rows.Scan(&id, &first); err != nil {
			closeErr := rows.Close()
			return errors.Join(
				fmt.Errorf("store: record findings: %w", err),
				closeErr,
			)
		}
		open[id] = first
	}
	closeErr := rows.Close() // the connection must be free before the next statement
	if err := rows.Err(); err != nil {
		return errors.Join(
			fmt.Errorf("store: record findings: %w", err),
			closeErr,
		)
	}
	if closeErr != nil {
		return fmt.Errorf("store: close findings rows: %w", closeErr)
	}

	unix := now.Unix()
	seen := map[string]bool{}
	for _, f := range current {
		if seen[f.ID] {
			continue
		}
		seen[f.ID] = true
		if first, ok := open[f.ID]; ok {
			_, err = tx.Exec("UPDATE findings SET severity = ?, title = ?, detail = ?, last_seen = ? WHERE id = ? AND first_seen = ?",
				f.Severity, f.Title, f.Detail, unix, f.ID, first)
		} else {
			_, err = tx.Exec("INSERT INTO findings (id, severity, title, detail, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?)",
				f.ID, f.Severity, f.Title, f.Detail, unix, unix)
		}
		if err != nil {
			return fmt.Errorf("store: record finding %s: %w", f.ID, err)
		}
	}
	for id, first := range open {
		if seen[id] {
			continue
		}
		if _, err := tx.Exec("UPDATE findings SET closed = ? WHERE id = ? AND first_seen = ?", unix, id, first); err != nil {
			return fmt.Errorf("store: close finding %s: %w", id, err)
		}
	}
	return tx.Commit()
}

// Incidents lists findings that began since the given time, plus any that are
// still ongoing, newest first.
func (s *Store) Incidents(since time.Time, limit int) ([]FindingRecord, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.Query(
		`SELECT id, severity, title, detail, first_seen, last_seen, closed FROM findings
		 WHERE first_seen >= ? OR closed = 0 ORDER BY first_seen DESC, id LIMIT ?`, since.Unix(), limit)
	if err != nil {
		return nil, fmt.Errorf("store: read findings: %w", err)
	}
	defer rows.Close()

	var out []FindingRecord
	for rows.Next() {
		var r FindingRecord
		var first, last, closed int64
		if err := rows.Scan(&r.ID, &r.Severity, &r.Title, &r.Detail, &first, &last, &closed); err != nil {
			return nil, fmt.Errorf("store: read findings: %w", err)
		}
		r.FirstSeen, r.LastSeen = time.Unix(first, 0), time.Unix(last, 0)
		if closed != 0 {
			r.Closed = time.Unix(closed, 0)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---- the agent ---------------------------------------------------------------

// AgentInfo describes the agent that is recording into this database.
type AgentInfo struct {
	PID       int
	Started   time.Time
	Heartbeat time.Time
	Interval  time.Duration
}

// Alive reports whether the agent has been heard from recently: within three
// of its own intervals, and never less than 30 seconds.
func (a AgentInfo) Alive(now time.Time) bool {
	grace := max(3*a.Interval, 30*time.Second)
	return now.Sub(a.Heartbeat) < grace
}

// AgentRunningError means another agent is already recording here.
type AgentRunningError struct{ Info AgentInfo }

func (e *AgentRunningError) Error() string {
	return fmt.Sprintf("another nocturn agent (pid %d) is already recording here; its last sign of life was %s ago",
		e.Info.PID, time.Since(e.Info.Heartbeat).Round(time.Second))
}

// ClaimAgent registers this process as the agent. It fails if a different
// agent has been heard from recently, so two agents never record at once.
func (s *Store) ClaimAgent(pid int, interval time.Duration, now time.Time) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("store: claim agent: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	cur, found, err := scanAgent(tx.QueryRow("SELECT pid, started, heartbeat, interval FROM agent WHERE slot = 1"))
	if err != nil {
		return err
	}
	if found && cur.PID != pid && cur.Alive(now) {
		return &AgentRunningError{Info: cur}
	}
	if _, err := tx.Exec("INSERT OR REPLACE INTO agent (slot, pid, started, heartbeat, interval) VALUES (1, ?, ?, ?, ?)",
		pid, now.Unix(), now.Unix(), int64(interval/time.Second)); err != nil {
		return fmt.Errorf("store: claim agent: %w", err)
	}
	return tx.Commit()
}

// Heartbeat says the agent is still alive.
func (s *Store) Heartbeat(now time.Time) error {
	if _, err := s.db.Exec("UPDATE agent SET heartbeat = ? WHERE slot = 1", now.Unix()); err != nil {
		return fmt.Errorf("store: heartbeat: %w", err)
	}
	return nil
}

// ReleaseAgent removes this process's registration.
func (s *Store) ReleaseAgent(pid int) error {
	if _, err := s.db.Exec("DELETE FROM agent WHERE slot = 1 AND pid = ?", pid); err != nil {
		return fmt.Errorf("store: release agent: %w", err)
	}
	return nil
}

// AgentInfo describes the registered agent, if there is one.
func (s *Store) AgentInfo() (AgentInfo, bool, error) {
	return scanAgent(s.db.QueryRow("SELECT pid, started, heartbeat, interval FROM agent WHERE slot = 1"))
}

func scanAgent(row *sql.Row) (AgentInfo, bool, error) {
	var a AgentInfo
	var started, heartbeat, interval int64
	err := row.Scan(&a.PID, &started, &heartbeat, &interval)
	if errors.Is(err, sql.ErrNoRows) {
		return AgentInfo{}, false, nil
	}
	if err != nil {
		return AgentInfo{}, false, fmt.Errorf("store: read agent: %w", err)
	}
	a.Started, a.Heartbeat, a.Interval = time.Unix(started, 0), time.Unix(heartbeat, 0), time.Duration(interval)*time.Second
	return a, true, nil
}
