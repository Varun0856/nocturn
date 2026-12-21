package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/Varun0856/nocturn/internal/chat"
	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/demo"
	"github.com/Varun0856/nocturn/internal/detector"
	"github.com/Varun0856/nocturn/internal/engine"
	"github.com/Varun0856/nocturn/internal/investigate"
	"github.com/Varun0856/nocturn/internal/llm"
	"github.com/Varun0856/nocturn/internal/remediate"
	"github.com/Varun0856/nocturn/internal/safety"
)

const chatHelp = `commands:
  /evidence     list what has been gathered so far (T1, T2, ...)
  /plans        list the fixes that have been suggested (P1, P2, ...)
  /run P1       run a suggested fix; it asks for your approval first
  /clear        start a new conversation
  /quit         leave
anything else is a question about this machine.
`

func chatCommand(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	fs := flag.NewFlagSet("chat", flag.ContinueOnError)
	useDemo := fs.Bool("demo", false, "chat about the pretend server, with a scripted stand-in for the model")
	if done, err := parseFlags(fs, args, out, usageChat); done || err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("chat takes no arguments, got %q", fs.Arg(0))
	}

	br := bufio.NewReader(in) // shared with the approval prompt
	tb := &toolbox{}
	var (
		provider llm.Provider
		run      executor
		label    string
	)

	if *useDemo {
		world := demo.New(time.Now)
		eng, err := engine.New(world, newTerminalApprover(br, out), world)
		if err != nil {
			return err
		}
		provider, run, label = demoModel{}, eng, "demo: a scripted stand-in for a model; the tools and safety checks are real"
		tb.fetch = func(ctx context.Context, ref detector.LogRef) (string, error) { return world.Logs(ctx, ref, 30) }
		tb.collect = func(ctx context.Context) {
			snap, _ := world.Sample(ctx)
			tb.snap = snap
			tb.findings = detector.Merge(detector.Detect(snap, demo.DetectorConfig()), world.Trends())
		}
	} else {
		st, err := loadSettings()
		if err != nil {
			return err
		}
		cfg, err := st.llm()
		if err != nil {
			return err
		}
		if provider, err = llm.NewOllama(llm.OllamaConfig{BaseURL: cfg.URL, Model: cfg.Model, AllowRemote: cfg.AllowRemote}); err != nil {
			return err
		}
		eng, closer, err := newEngine(br, out)
		if err != nil {
			return err
		}
		defer closer.Close()

		history := newHistorySource(historyPath(st))
		defer history.Close()
		det := st.detector()
		collectors := collector.Default()

		run, label = eng, fmt.Sprintf("%s at %s", cfg.Model, cfg.URL)
		tb.fetch, tb.history = newLogFetcher(), history
		tb.collect = func(ctx context.Context) {
			snap := collectors.Collect(ctx)
			tb.snap = snap
			tb.findings = detector.Merge(detector.Detect(snap, det), history.Trends(snap.Time, det))
			tb.haveHist, tb.incidents = false, nil
			if recs, ok := history.Incidents(snap.Time.Add(-24 * time.Hour)); ok {
				tb.haveHist = true
				for _, r := range recs {
					tb.incidents = append(tb.incidents, investigate.Incident{ID: r.ID, First: r.FirstSeen})
				}
			}
		}
	}

	// A check runs through the engine, so it is audited like everything else, but
	// only read-only commands get this far: anything else is refused here.
	tb.check = func(ctx context.Context, command string) (string, error) {
		command = strings.TrimSpace(command)
		if res := safety.Classify(command); safety.HasShellSyntax(command) || res.Level != safety.Read {
			return "", fmt.Errorf("only read-only commands can be run from a tool; %q is %s (%s)", command, res.Level, res.Reason)
		}
		return run.Execute(ctx, command, "chat check")
	}

	session := chat.New(provider, tb.tools(), chat.Options{OnTool: func(name string, args map[string]string) {
		fmt.Fprintf(out, "  checking %s%s\n", name, argsText(args))
	}})
	return chatLoop(ctx, br, out, session, tb, run, label)
}

func argsText(args map[string]string) string {
	if len(args) == 0 {
		return ""
	}
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + "=" + safe(args[k])
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

func chatLoop(ctx context.Context, in *bufio.Reader, out io.Writer, s *chat.Session, tb *toolbox, run executor, label string) error {
	fmt.Fprintf(out, "nocturn chat (%s)\nAsk about this machine. /help lists commands, /quit leaves.\n", label)
	for {
		fmt.Fprint(out, "\nyou> ")
		line, err := in.ReadString('\n')
		if err != nil && line == "" {
			fmt.Fprintln(out)
			return nil
		}
		line = strings.TrimSpace(line)

		switch {
		case line == "":
		case line == "/quit" || line == "/exit" || line == "/q":
			return nil
		case line == "/help":
			fmt.Fprint(out, chatHelp)
		case line == "/evidence":
			printEvidence(out, s)
		case line == "/plans":
			printPlans(out, tb, 0)
		case line == "/clear":
			s.Reset()
			tb.plans = nil
			fmt.Fprintln(out, "started a new conversation")
		case strings.HasPrefix(line, "/run"):
			runPlan(ctx, out, tb, run, strings.TrimSpace(strings.TrimPrefix(line, "/run")))
		case strings.HasPrefix(line, "/"):
			fmt.Fprintf(out, "unknown command %q; try /help\n", safe(line))
		default:
			askCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
			before := len(tb.plans)
			tb.refresh(askCtx)
			ans, err := s.Ask(askCtx, line)
			cancel()
			if err != nil {
				fmt.Fprintf(out, "error: %v\n", err)
				continue
			}
			printAnswer(out, ans)
			printPlans(out, tb, before)
		}
	}
}

func printAnswer(out io.Writer, a chat.Answer) {
	fmt.Fprintln(out)
	if a.Unstructured {
		fmt.Fprintf(out, "(the model did not answer in the expected format, so nothing could be checked)\n%s\n", safe(a.Raw))
		return
	}
	if len(a.Facts) > 0 {
		fmt.Fprintln(out, "Facts (each one cites the evidence that shows it)")
		for _, f := range a.Facts {
			mark := ""
			if !f.Verified {
				mark = "  [NOT VERIFIED]"
			}
			fmt.Fprintf(out, "  - %s  [%s]%s\n", safe(f.Text), strings.Join(f.Cites, ", "), mark)
		}
	}
	if len(a.Hypotheses) > 0 {
		fmt.Fprintln(out, "Hypotheses (guesses, not proven)")
		for _, h := range a.Hypotheses {
			fmt.Fprintf(out, "  - %s\n", safe(h))
		}
	}
	if len(a.Unknown) > 0 {
		fmt.Fprintln(out, "Not known")
		for _, u := range a.Unknown {
			fmt.Fprintf(out, "  - %s\n", safe(u))
		}
	}
	fmt.Fprintf(out, "Confidence: %s (%d kinds of evidence back the facts; worked out by nocturn, not reported by the model)\n", a.Confidence, a.Sources)
	if len(a.Unverified) > 0 {
		fmt.Fprintf(out, "Warning: %d claim(s) cited evidence that does not exist or cited nothing; do not rely on them\n", len(a.Unverified))
	}
}

func printEvidence(out io.Writer, s *chat.Session) {
	ev := s.Evidence()
	if len(ev) == 0 {
		fmt.Fprintln(out, "nothing has been gathered yet")
		return
	}
	for _, e := range ev {
		first, _, _ := strings.Cut(strings.TrimSpace(e.Text), "\n")
		fmt.Fprintf(out, "  %-4s %-12s %s\n       %s\n", e.ID, e.Tool, safe(e.Args), shorten(safe(first), 90))
	}
}

// printPlans lists the fixes suggested since index from.
func printPlans(out io.Writer, tb *toolbox, from int) {
	if from >= len(tb.plans) {
		if from == 0 {
			fmt.Fprintln(out, "no fixes have been suggested yet")
		}
		return
	}
	fmt.Fprintln(out, "Suggested fixes (nothing runs until you choose one with /run and approve it)")
	for i := from; i < len(tb.plans); i++ {
		p := tb.plans[i]
		fmt.Fprintf(out, "  P%d [%s] %s\n      why: %s\n      impact: %s\n      undo: %s\n", i+1, p.Level, safe(p.Command), safe(p.Problem), safe(p.Impact), safe(p.Rollback))
	}
}

func runPlan(ctx context.Context, out io.Writer, tb *toolbox, run executor, which string) {
	var n int
	if _, err := fmt.Sscanf(strings.ToUpper(which), "P%d", &n); err != nil || n < 1 || n > len(tb.plans) {
		fmt.Fprintf(out, "usage: /run P<number>; there are %d suggested fix(es)\n", len(tb.plans))
		return
	}
	plan := tb.plans[n-1]
	// Look again before acting: the machine may have changed since the plan was made.
	tb.refresh(ctx)
	if err := remediate.Validate(plan, tb.snap); err != nil {
		fmt.Fprintf(out, "this fix is no longer valid: %v\n", err)
		return
	}
	stdout, err := run.Execute(ctx, plan.Command, fmt.Sprintf("chat plan P%d: %s", n, plan.Problem))
	fmt.Fprint(out, stdout)
	if err != nil {
		fmt.Fprintf(out, "error: %v\n", err)
		return
	}
	fmt.Fprintf(out, "ran: %s\n", plan.Command)
}
