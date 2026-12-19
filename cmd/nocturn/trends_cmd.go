package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/Varun0856/nocturn/internal/detector"
	"github.com/Varun0856/nocturn/internal/store"
	"github.com/Varun0856/nocturn/internal/trend"
)

// openHistory opens the history for reading, with a helpful message if the
// agent has not recorded anything yet.
func openHistory(st settings, override string) (*store.Store, error) {
	path, err := metricsPath(st, override)
	if err != nil {
		return nil, err
	}
	db, err := store.OpenExisting(path)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("no history yet at %s: start the agent to record it (see: nocturn help agent)", path)
	}
	return db, err
}

// trendMetrics are the readings shown by `nocturn trends`, besides one line
// per filesystem. Kind says how to print the number.
var trendMetrics = []struct{ metric, label, kind string }{
	{"cpu.percent", "CPU", "percent"},
	{"mem.used_percent", "Memory", "percent"},
	{"load.5", "Load (5 min)", "number"},
	{"pressure.cpu.some", "CPU waiting", "percent"},
	{"pressure.mem.some", "Memory waiting", "percent"},
	{"pressure.io.some", "Disk waiting", "percent"},
	{"net.tcp.established", "TCP connections", "count"},
}

type trendRow struct {
	Metric, Label, Kind string
	Now, Min, Avg, Max  float64
	Samples             int
	Spark               string
}

func formatValue(kind string, v float64) string {
	switch kind {
	case "percent":
		return fmt.Sprintf("%.0f%%", v)
	case "count":
		return fmt.Sprintf("%.0f", v)
	}
	return fmt.Sprintf("%.2f", v)
}

func trendRows(db *store.Store, from, to time.Time) ([]trendRow, error) {
	metrics := slices.Clone(trendMetrics)
	disks, err := db.Names("disk.used_percent:")
	if err != nil {
		return nil, err
	}
	for _, name := range disks {
		metrics = append(metrics, struct{ metric, label, kind string }{name, "Disk " + strings.TrimPrefix(name, "disk.used_percent:"), "percent"})
	}

	var rows []trendRow
	for _, m := range metrics {
		pts, err := db.Series(m.metric, from, to, 0)
		if err != nil {
			return nil, err
		}
		if len(pts) == 0 {
			continue
		}
		vals := trend.Values(pts)
		lo, hi := vals[0], vals[0]
		for _, v := range vals {
			lo, hi = min(lo, v), max(hi, v)
		}
		rows = append(rows, trendRow{
			Metric: m.metric, Label: m.label, Kind: m.kind,
			Now: vals[len(vals)-1], Min: lo, Avg: trend.Mean(vals), Max: hi,
			Samples: len(vals), Spark: trend.Sparkline(vals, 32),
		})
	}
	return rows, nil
}

type jsonTrendMetric struct {
	Metric  string  `json:"metric"`
	Label   string  `json:"label"`
	Now     float64 `json:"now"`
	Min     float64 `json:"min"`
	Avg     float64 `json:"avg"`
	Max     float64 `json:"max"`
	Samples int     `json:"samples"`
}

type jsonTrends struct {
	WindowHours  float64           `json:"window_hours"`
	RecordedFor  string            `json:"recorded_for"`
	AgentRunning bool              `json:"agent_running"`
	Metrics      []jsonTrendMetric `json:"metrics"`
	Findings     []jsonFinding     `json:"findings"`
}

func trendsCommand(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("trends", flag.ContinueOnError)
	hours := fs.Float64("hours", 24, "how far back to look")
	asJSON := fs.Bool("json", false, "print machine-readable JSON")
	dbPath := fs.String("db", "", "the history database (default: from the settings)")
	if done, err := parseFlags(fs, args, out, usageTrends); done || err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("trends takes no arguments, got %q", fs.Arg(0))
	}
	if *hours <= 0 || *hours > 24*365 {
		return fmt.Errorf("--hours must be between 0 and %d, got %g", 24*365, *hours)
	}

	st, err := loadSettings()
	if err != nil {
		return err
	}
	db, err := openHistory(st, *dbPath)
	if err != nil {
		return err
	}
	defer db.Close()

	now := time.Now()
	window := time.Duration(*hours * float64(time.Hour))
	rows, err := trendRows(db, now.Add(-window), now.Add(time.Second))
	if err != nil {
		return err
	}
	findings := detector.Merge(detector.TrendFindings(db, now, st.detector()))
	stats, err := db.Stats()
	if err != nil {
		return err
	}
	info, registered, err := db.AgentInfo()
	if err != nil {
		return err
	}
	running := registered && info.Alive(now)
	recorded := stats.Newest.Sub(stats.Oldest)

	if *asJSON {
		doc := jsonTrends{WindowHours: *hours, RecordedFor: recorded.Round(time.Second).String(), AgentRunning: running,
			Metrics: []jsonTrendMetric{}, Findings: []jsonFinding{}}
		for _, r := range rows {
			doc.Metrics = append(doc.Metrics, jsonTrendMetric{Metric: r.Metric, Label: r.Label, Now: r.Now, Min: r.Min, Avg: r.Avg, Max: r.Max, Samples: r.Samples})
		}
		for _, f := range findings {
			doc.Findings = append(doc.Findings, jsonFinding{ID: f.ID, Severity: f.Severity.String(), Subject: f.Subject, Title: f.Title, Detail: f.Detail})
		}
		return writeJSON(out, doc)
	}
	renderTrends(out, rows, findings, recorded, running, window)
	return nil
}

func renderTrends(out io.Writer, rows []trendRow, findings []detector.Finding, recorded time.Duration, running bool, window time.Duration) {
	state := "agent running"
	if !running {
		state = "agent NOT running"
	}
	fmt.Fprintf(out, "history  %s recorded · %s · showing the last %s\n", spanText(recorded), state, spanText(window))
	if recorded < window {
		fmt.Fprintf(out, "         (only %s has been recorded so far)\n", spanText(recorded))
	}

	if len(rows) == 0 {
		fmt.Fprintln(out, "\nnothing recorded in this period")
	} else {
		fmt.Fprintf(out, "\n%-18s %7s %7s %7s %7s  %s\n", "METRIC", "NOW", "MIN", "AVG", "MAX", "OVER TIME")
		for _, r := range rows {
			fmt.Fprintf(out, "%-18s %7s %7s %7s %7s  %s\n", shorten(safe(r.Label), 18),
				formatValue(r.Kind, r.Now), formatValue(r.Kind, r.Min), formatValue(r.Kind, r.Avg), formatValue(r.Kind, r.Max), r.Spark)
		}
	}

	fmt.Fprintln(out, "\ntrends")
	if len(findings) == 0 {
		fmt.Fprintln(out, "  nothing worrying: no disk is filling fast, no process is leaking, and nothing is unusual for this time")
		return
	}
	for _, f := range findings {
		fmt.Fprintf(out, "  %-8s %s\n", strings.ToUpper(f.Severity.String()), safe(f.Title))
		if f.Detail != "" {
			fmt.Fprintf(out, "           %s\n", safe(f.Detail))
		}
	}
}

// ---- incidents ---------------------------------------------------------------

type jsonIncident struct {
	ID        string     `json:"id"`
	Severity  string     `json:"severity"`
	Title     string     `json:"title"`
	Detail    string     `json:"detail,omitempty"`
	FirstSeen time.Time  `json:"first_seen"`
	LastSeen  time.Time  `json:"last_seen"`
	Ended     *time.Time `json:"ended,omitempty"`
	Ongoing   bool       `json:"ongoing"`
}

func incidentsCommand(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("incidents", flag.ContinueOnError)
	days := fs.Float64("days", 7, "how far back to look")
	asJSON := fs.Bool("json", false, "print machine-readable JSON")
	dbPath := fs.String("db", "", "the history database (default: from the settings)")
	if done, err := parseFlags(fs, args, out, usageIncidents); done || err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("incidents takes no arguments, got %q", fs.Arg(0))
	}
	if *days <= 0 || *days > 3650 {
		return fmt.Errorf("--days must be between 0 and 3650, got %g", *days)
	}

	st, err := loadSettings()
	if err != nil {
		return err
	}
	db, err := openHistory(st, *dbPath)
	if err != nil {
		return err
	}
	defer db.Close()

	now := time.Now()
	records, err := db.Incidents(now.Add(-time.Duration(*days*24*float64(time.Hour))), 200)
	if err != nil {
		return err
	}

	if *asJSON {
		list := []jsonIncident{}
		for _, r := range records {
			j := jsonIncident{ID: r.ID, Severity: detector.Severity(r.Severity).String(), Title: r.Title, Detail: r.Detail,
				FirstSeen: r.FirstSeen, LastSeen: r.LastSeen, Ongoing: r.Ongoing()}
			if !r.Ongoing() {
				ended := r.Closed
				j.Ended = &ended
			}
			list = append(list, j)
		}
		return writeJSON(out, list)
	}

	if len(records) == 0 {
		fmt.Fprintf(out, "no problems were recorded in the last %g days\n", *days)
		return nil
	}
	fmt.Fprintf(out, "%-14s %-9s %-9s %s\n", "STARTED", "LASTED", "SEVERITY", "PROBLEM")
	for _, r := range records {
		lasted := "ongoing"
		if !r.Ongoing() {
			lasted = spanText(r.Closed.Sub(r.FirstSeen))
		}
		fmt.Fprintf(out, "%-14s %-9s %-9s %s\n", r.FirstSeen.Local().Format("Jan 02 15:04"), lasted,
			detector.Severity(r.Severity).String(), safe(r.Title))
	}
	return nil
}
