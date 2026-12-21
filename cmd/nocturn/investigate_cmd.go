package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/demo"
	"github.com/Varun0856/nocturn/internal/detector"
	"github.com/Varun0856/nocturn/internal/investigate"
)

func investigateCommand(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("investigate", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print machine-readable JSON")
	useDemo := fs.Bool("demo", false, "investigate the pretend server of `nocturn demo`")
	if done, err := parseFlags(fs, args, out, usageInvestigate); done || err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("investigate takes no arguments, got %q", fs.Arg(0))
	}

	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	in, err := gatherInvestigation(ctx, *useDemo)
	if err != nil {
		return err
	}

	hyps := investigate.Run(in)
	unexplained := investigate.Unexplained(in.Findings, hyps)
	if *asJSON {
		return writeJSON(out, buildInvestigationJSON(hyps, unexplained))
	}
	renderInvestigation(out, hyps, unexplained)
	return nil
}

// gatherInvestigation collects everything the investigation looks at.
func gatherInvestigation(ctx context.Context, demoMode bool) (investigate.Input, error) {
	if demoMode {
		w := demo.New(time.Now)
		snap, _ := w.Sample(ctx)
		findings := detector.Detect(snap, demo.DetectorConfig())
		fetch := func(ctx context.Context, ref detector.LogRef) (string, error) { return w.Logs(ctx, ref, 50) }
		return investigate.Input{Snapshot: snap, Findings: findings, Logs: collectLogs(ctx, findings, fetch), Now: snap.Time}, nil
	}

	st, err := loadSettings()
	if err != nil {
		return investigate.Input{}, err
	}
	cfg := st.detector()
	snap := collector.Default().Collect(ctx)

	history := newHistorySource(historyPath(st))
	defer history.Close()
	findings := detector.Merge(detector.Detect(snap, cfg), history.Trends(snap.Time, cfg))

	in := investigate.Input{
		Snapshot: snap, Findings: findings, Now: snap.Time,
		Logs: collectLogs(ctx, findings, newLogFetcher()),
	}
	if records, ok := history.Incidents(snap.Time.Add(-24 * time.Hour)); ok {
		in.HaveHistory = true
		for _, r := range records {
			in.Incidents = append(in.Incidents, investigate.Incident{ID: r.ID, First: r.FirstSeen})
		}
	}
	return in, nil
}

func renderInvestigation(out io.Writer, hyps []investigate.Hypothesis, unexplained []detector.Finding) {
	if len(hyps) == 0 && len(unexplained) == 0 {
		fmt.Fprintln(out, "nothing to investigate: no findings")
		return
	}
	if len(hyps) == 0 {
		fmt.Fprintln(out, "no likely cause could be worked out from the evidence available")
	}

	for i, h := range hyps {
		fmt.Fprintf(out, "%d. Likely cause: %s   [confidence: %s]\n", i+1, safe(h.Cause), h.Confidence)
		fmt.Fprintln(out, "   Observed")
		for _, e := range h.Evidence {
			fmt.Fprintf(out, "     %-4s %-14s %s\n", e.ID, e.Source, safe(e.Text))
		}
		if len(h.Possibly) > 0 {
			fmt.Fprintf(out, "   May also be downstream of this: %s\n", safe(strings.Join(h.Possibly, ", ")))
		}
		if len(h.Missing) > 0 {
			fmt.Fprintln(out, "   Not known or not checked")
			for _, m := range h.Missing {
				fmt.Fprintf(out, "     - %s\n", safe(m))
			}
		}
		if len(h.Checks) > 0 {
			fmt.Fprintln(out, "   Read-only checks (run them with: nocturn exec ...)")
			for _, c := range h.Checks {
				fmt.Fprintf(out, "     %s\n", safe(c))
			}
		}
		if len(h.Plans) > 0 {
			fmt.Fprintln(out, "   Possible fix, in this order (each one asks for your approval)")
			for j, p := range h.Plans {
				fmt.Fprintf(out, "     %d. [%s] %s\n", j+1, p.Level, safe(p.Command))
				fmt.Fprintf(out, "        why:    %s\n        impact: %s\n        undo:   %s\n", safe(p.Problem), safe(p.Impact), safe(p.Rollback))
			}
		}
		fmt.Fprintln(out)
	}

	if len(unexplained) > 0 {
		fmt.Fprintln(out, "Not explained by any cause above")
		for _, f := range unexplained {
			fmt.Fprintf(out, "  %-8s %s\n", strings.ToUpper(f.Severity.String()), safe(f.Title))
		}
		fmt.Fprintln(out)
	}
	fmt.Fprintln(out, "Causes are hypotheses worked out by rules from the evidence shown, not proof.")
}

type jsonEvidence struct {
	ID     string `json:"id"`
	Source string `json:"source"`
	Text   string `json:"text"`
}

type jsonPlan struct {
	Problem  string   `json:"problem"`
	Command  string   `json:"command"`
	Risk     string   `json:"risk"`
	Impact   string   `json:"impact"`
	Rollback string   `json:"rollback"`
	Evidence []string `json:"evidence"`
}

type jsonHypothesis struct {
	Cause      string         `json:"cause"`
	Confidence string         `json:"confidence"`
	Explains   []string       `json:"explains"`
	Possibly   []string       `json:"possibly_explains"`
	Evidence   []jsonEvidence `json:"evidence"`
	Missing    []string       `json:"missing"`
	Checks     []string       `json:"checks"`
	Plans      []jsonPlan     `json:"plans"`
}

type jsonInvestigation struct {
	Hypotheses  []jsonHypothesis `json:"hypotheses"`
	Unexplained []jsonFinding    `json:"unexplained"`
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func buildInvestigationJSON(hyps []investigate.Hypothesis, unexplained []detector.Finding) jsonInvestigation {
	doc := jsonInvestigation{Hypotheses: []jsonHypothesis{}, Unexplained: []jsonFinding{}}
	for _, h := range hyps {
		j := jsonHypothesis{
			Cause: h.Cause, Confidence: h.Confidence, Explains: nonNil(h.Explains), Possibly: nonNil(h.Possibly),
			Missing: nonNil(h.Missing), Checks: nonNil(h.Checks), Evidence: []jsonEvidence{}, Plans: []jsonPlan{},
		}
		for _, e := range h.Evidence {
			j.Evidence = append(j.Evidence, jsonEvidence{ID: e.ID, Source: e.Source, Text: e.Text})
		}
		for _, p := range h.Plans {
			j.Plans = append(j.Plans, jsonPlan{Problem: p.Problem, Command: p.Command, Risk: p.Level.String(), Impact: p.Impact, Rollback: p.Rollback, Evidence: nonNil(p.Evidence)})
		}
		doc.Hypotheses = append(doc.Hypotheses, j)
	}
	for _, f := range unexplained {
		doc.Unexplained = append(doc.Unexplained, jsonFinding{ID: f.ID, Severity: f.Severity.String(), Subject: f.Subject, Title: f.Title, Detail: f.Detail})
	}
	return doc
}
