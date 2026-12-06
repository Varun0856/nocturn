package main

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/detector"
)

const (
	logLines        = 15 // lines shown under each finding
	maxLogFindings  = 3  // only the most urgent findings get logs
	dockerSocketDir = "/var/run/docker.sock"
)

// logFetcher returns recent log text for a finding.
type logFetcher func(ctx context.Context, ref detector.LogRef) (string, error)

// doctor takes a snapshot, looks for problems and prints them with the logs
// behind the most urgent ones.
func doctor(out io.Writer) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	snap := collector.Default().Collect(ctx)
	findings := detector.Detect(snap, detector.DefaultConfig())
	report(ctx, out, findings, newLogFetcher())
	return nil
}

func newLogFetcher() logFetcher {
	docker := collector.NewDockerCollector(dockerSocketDir)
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
// few, so a bad day does not turn into a wall of text.
func report(ctx context.Context, out io.Writer, findings []detector.Finding, fetch logFetcher) {
	if len(findings) == 0 {
		fmt.Fprintln(out, "no problems found")
		return
	}
	fmt.Fprintf(out, "%d finding(s)\n\n", len(findings))

	withLogs := 0
	for _, f := range findings {
		fmt.Fprintf(out, "%-8s %s\n", strings.ToUpper(f.Severity.String()), f.Title)
		if f.Detail != "" {
			fmt.Fprintf(out, "         %s\n", f.Detail)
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
		fmt.Fprintf(out, "         (could not read logs: %v)\n", err)
	case strings.TrimSpace(text) == "":
		fmt.Fprintln(out, "         (no recent log lines)")
	default:
		fmt.Fprintln(out, "         last log lines:")
		for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
			fmt.Fprintf(out, "           | %s\n", line)
		}
	}
}
