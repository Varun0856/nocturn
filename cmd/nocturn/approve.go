package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/Varun0856/nocturn/internal/engine"
	"github.com/Varun0856/nocturn/internal/safety"
)

// terminalApprover asks the person at the keyboard. It is the approval
// mechanism until the TUI exists, and it denies by default: anything other
// than an explicit yes (including end of input) means no.
type terminalApprover struct {
	in  *bufio.Reader
	out io.Writer
}

func newTerminalApprover(in io.Reader, out io.Writer) *terminalApprover {
	return &terminalApprover{in: bufio.NewReader(in), out: out}
}

// Approve implements engine.Approver.
//
// Write commands need "y". Destructive and Unknown commands need the full
// word "yes", so a stray keypress cannot approve them.
func (t *terminalApprover) Approve(ctx context.Context, p engine.Proposal) (bool, error) {
	fmt.Fprintf(t.out, "\nnocturn wants to run:\n  %s\n", p.Command)
	fmt.Fprintf(t.out, "risk: %s (%s)\n", p.Level, p.Reason)
	if p.Why != "" {
		fmt.Fprintf(t.out, "why:  %s\n", p.Why)
	}

	strict := p.Level >= safety.Destructive // Destructive and Unknown
	if strict {
		fmt.Fprint(t.out, `type "yes" to run it, anything else cancels: `)
	} else {
		fmt.Fprint(t.out, "run it? [y/N] ")
	}

	line, err := t.readLine(ctx)
	if err != nil {
		return false, err
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	if strict {
		return answer == "yes", nil
	}
	return answer == "y" || answer == "yes", nil
}

// readLine reads one line but gives up when ctx is cancelled. End of input
// counts as an empty answer, which means no.
func (t *terminalApprover) readLine(ctx context.Context) (string, error) {
	type result struct {
		line string
		err  error
	}
	ch := make(chan result, 1) // buffered so the goroutine can always finish
	go func() {
		line, err := t.in.ReadString('\n')
		ch <- result{line, err}
	}()

	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case r := <-ch:
		if r.err != nil && !errors.Is(r.err, io.EOF) {
			return "", fmt.Errorf("read answer: %w", r.err)
		}
		return r.line, nil
	}
}
