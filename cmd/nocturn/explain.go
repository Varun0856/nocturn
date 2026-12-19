package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/Varun0856/nocturn/internal/advisor"
	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/detector"
	"github.com/Varun0856/nocturn/internal/llm"
)

// llmTimeout bounds one question to the model. Local models can be slow.
const llmTimeout = 3 * time.Minute

type explainer interface {
	Explain(ctx context.Context, in advisor.Input) (advisor.Advice, error)
}

type executor interface {
	Execute(ctx context.Context, command, why string) (string, error)
}

type explainDeps struct {
	fetch  logFetcher
	advise explainer
	run    executor
	target string // shown to the person, e.g. "llama3.2 at http://127.0.0.1:11434"
}

// explainCommand checks the machine, asks the local model what is going on,
// and lets the person run any of its suggestions through the engine.
func explainCommand(ctx context.Context, in io.Reader, out io.Writer) error {
	st, err := loadSettings()
	if err != nil {
		return err
	}
	llmCfg, err := st.llm()
	if err != nil {
		return err
	}
	provider, err := llm.NewOllama(llm.OllamaConfig{
		BaseURL: llmCfg.URL, Model: llmCfg.Model, AllowRemote: llmCfg.AllowRemote,
	})
	if err != nil {
		return err
	}

	collectCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	snap := collector.Default().Collect(collectCtx)
	cancel()

	// With the agent's history, slow trends join the findings.
	detCfg := st.detector()
	history := newHistorySource(historyPath(st))
	defer history.Close()
	findings := detector.Merge(detector.Detect(snap, detCfg), history.Trends(time.Now(), detCfg))

	// One reader for everything: the approval prompt and the menu below must
	// share it, or one could swallow input meant for the other.
	br := bufio.NewReader(in)
	eng, closer, err := newEngine(br, out)
	if err != nil {
		return err
	}
	defer closer.Close()

	return explainFlow(ctx, br, out, findings, explainDeps{
		fetch:  newLogFetcher(),
		advise: advisor.New(provider),
		run:    eng,
		target: fmt.Sprintf("%s at %s", llmCfg.Model, llmCfg.URL),
	})
}

func explainFlow(ctx context.Context, in *bufio.Reader, out io.Writer, findings []detector.Finding, d explainDeps) error {
	if len(findings) == 0 {
		fmt.Fprintln(out, "no problems found")
		return nil
	}

	logs := collectLogs(ctx, findings, d.fetch)
	fmt.Fprintf(out, "asking %s about %d finding(s)...\n", d.target, len(findings))

	askCtx, cancel := context.WithTimeout(ctx, llmTimeout)
	advice, err := d.advise.Explain(askCtx, advisor.Input{Findings: findings, Logs: logs})
	cancel()
	if err != nil {
		return err
	}

	printAdvice(out, advice)
	return chooseAndRun(ctx, in, out, advice.Suggestions, d.run)
}

// collectLogs fetches logs for the most urgent findings that have a source.
// A source that fails is skipped: the model can still work from the finding.
func collectLogs(ctx context.Context, findings []detector.Finding, fetch logFetcher) map[string]string {
	logs := map[string]string{}
	if fetch == nil {
		return logs
	}
	n := 0
	for _, f := range findings {
		if f.Logs == nil || f.Severity < detector.Warning || n >= maxLogFindings {
			continue
		}
		n++
		text, err := fetch(ctx, *f.Logs)
		if err != nil || strings.TrimSpace(text) == "" {
			continue
		}
		logs[f.ID] = text
	}
	return logs
}

func printAdvice(out io.Writer, a advisor.Advice) {
	fmt.Fprintln(out)
	if a.Unstructured {
		fmt.Fprintln(out, "(the model did not reply in the expected format, so this is its raw answer)")
	}
	if a.Summary != "" {
		fmt.Fprintf(out, "Summary\n  %s\n\n", a.Summary)
	}
	if len(a.Causes) > 0 {
		fmt.Fprintln(out, "Likely causes")
		for _, c := range a.Causes {
			fmt.Fprintf(out, "  - %s\n", c)
		}
		fmt.Fprintln(out)
	}
	if len(a.Suggestions) > 0 {
		fmt.Fprintln(out, "Suggested commands (nothing runs until you choose one and approve it)")
		for i, s := range a.Suggestions {
			fmt.Fprintf(out, "  %d. [%s] %s\n", i+1, s.Level, s.Command)
			if s.Reason != "" {
				fmt.Fprintf(out, "     %s\n", s.Reason)
			}
		}
		fmt.Fprintln(out)
	}
	if a.Dropped > 0 {
		fmt.Fprintf(out, "note: %d suggestion(s) were dropped because they were not a single plain command\n", a.Dropped)
	}
	if a.Redacted > 0 {
		fmt.Fprintf(out, "note: %d possible secret(s) were masked before the logs were sent to the model\n", a.Redacted)
	}
}

// chooseAndRun lets the person pick suggestions by number until they quit.
// The engine does the approving and auditing; this only picks.
func chooseAndRun(ctx context.Context, in *bufio.Reader, out io.Writer, sugg []advisor.Suggestion, run executor) error {
	if len(sugg) == 0 {
		return nil
	}
	for {
		fmt.Fprint(out, "run which suggestion? [number, or Enter to quit] ")
		line, err := in.ReadString('\n')
		if err != nil && line == "" {
			fmt.Fprintln(out)
			return nil // end of input
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.EqualFold(line, "q") {
			return nil
		}
		n, convErr := strconv.Atoi(line)
		if convErr != nil || n < 1 || n > len(sugg) {
			fmt.Fprintf(out, "enter a number from 1 to %d\n", len(sugg))
			continue
		}

		s := sugg[n-1]
		stdout, runErr := run.Execute(ctx, s.Command, "suggested by the AI: "+s.Reason)
		fmt.Fprint(out, stdout)
		if runErr != nil {
			fmt.Fprintf(out, "error: %v\n", runErr)
		}
	}
}
