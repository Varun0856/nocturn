package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/detector"
)

const (
	logLines       = 15 // lines shown under each finding
	maxLogFindings = 3  // only the most urgent findings get logs
)

// logFetcher returns recent log text for a finding.
type logFetcher func(ctx context.Context, ref detector.LogRef) (string, error)

// doctorCommand takes a snapshot, looks for problems and prints them with the
// logs behind the most urgent ones. Its exit status says how bad things are.
func doctorCommand(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print machine-readable JSON")
	noLogs := fs.Bool("no-logs", false, "do not read logs")
	if done, err := parseFlags(fs, args, out, usageDoctor); done || err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("doctor takes no arguments, got %q (see: nocturn help doctor)", fs.Arg(0))
	}

	st, err := loadSettings()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	cfg := st.detector()
	snap := collector.Default().Collect(ctx)
	findings := detector.Detect(snap, cfg)

	// With the agent's history, slow trends join the findings.
	history := newHistorySource(historyPath(st))
	defer history.Close()
	findings = detector.Merge(findings, history.Trends(time.Now(), cfg))

	if *asJSON {
		if err := writeDoctorJSON(out, findings); err != nil {
			return err
		}
	} else {
		var fetch logFetcher
		if !*noLogs {
			fetch = newLogFetcher()
		}
		report(ctx, out, findings, fetch)
		printHistoryNote(out, history)
	}

	if _, code := summarize(findings); code != 0 {
		return &exitError{code: code}
	}
	return nil
}

// summarize names the overall state and the matching exit status.
func summarize(findings []detector.Finding) (status string, code int) {
	status = "healthy"
	for _, f := range findings {
		switch f.Severity {
		case detector.Critical:
			return "critical", exitCritical
		case detector.Warning:
			status, code = "warning", exitWarning
		}
	}
	return status, code
}

type jsonFinding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Subject  string `json:"subject"`
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
}

type jsonDoctor struct {
	Status   string        `json:"status"`
	Findings []jsonFinding `json:"findings"`
}

func writeDoctorJSON(out io.Writer, findings []detector.Finding) error {
	status, _ := summarize(findings)
	doc := jsonDoctor{Status: status, Findings: make([]jsonFinding, 0, len(findings))}
	for _, f := range findings {
		doc.Findings = append(doc.Findings, jsonFinding{
			ID: f.ID, Severity: f.Severity.String(), Subject: f.Subject, Title: f.Title, Detail: f.Detail,
		})
	}
	return writeJSON(out, doc)
}

func newLogFetcher() logFetcher {
	docker := collector.NewDockerCollector(collector.DefaultDockerSocket())
	journal := collector.NewJournalLogs(collector.SafeRunner{})
	return func(ctx context.Context, ref detector.LogRef) (string, error) {
		var src collector.LogSource
		switch ref.Kind {
		case detector.LogDocker:
			src = docker
		case detector.LogSystemd:
			src = journal
		default:
			return "", fmt.Errorf("unknown log source %q", ref.Kind)
		}
		return src.Logs(ctx, ref.Name, logLines)
	}
}

// report prints findings, most urgent first (Detect already sorted them).
// Logs are fetched only for warnings and criticals, and only for the first
// few, so a bad day does not turn into a wall of text. A nil fetch skips logs.
func report(ctx context.Context, out io.Writer, findings []detector.Finding, fetch logFetcher) {
	if len(findings) == 0 {
		fmt.Fprintln(out, "no problems found")
		return
	}
	fmt.Fprintf(out, "%d finding(s)\n\n", len(findings))

	withLogs := 0
	for _, f := range findings {
		fmt.Fprintf(out, "%-8s %s\n", strings.ToUpper(f.Severity.String()), safe(f.Title))
		if f.Detail != "" {
			fmt.Fprintf(out, "         %s\n", safe(f.Detail))
		}
		if f.Logs != nil && f.Severity >= detector.Warning && withLogs < maxLogFindings && fetch != nil {
			withLogs++
			printLogs(ctx, out, fetch, *f.Logs)
		}
		fmt.Fprintln(out)
	}
}

func printLogs(ctx context.Context, out io.Writer, fetch logFetcher, ref detector.LogRef) {
	text, err := fetch(ctx, ref)
	switch {
	case err != nil:
		fmt.Fprintf(out, "         (could not read logs: %s)\n", safe(err.Error()))
	case strings.TrimSpace(text) == "":
		fmt.Fprintln(out, "         (no recent log lines)")
	default:
		fmt.Fprintln(out, "         last log lines:")
		for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
			fmt.Fprintf(out, "           | %s\n", line)
		}
	}
}
