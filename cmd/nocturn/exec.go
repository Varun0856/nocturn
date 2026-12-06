package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Varun0856/nocturn/internal/audit"
	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/config"
	"github.com/Varun0856/nocturn/internal/engine"
)

// execTimeout bounds one approved command. Restarting a big service can take
// a while, so this is longer than the collectors' 10 seconds.
const execTimeout = 60 * time.Second

// newEngine builds the approval-gated executor with terminal approval. The
// caller must close the returned Closer when done.
func newEngine(in io.Reader, out io.Writer) (*engine.Executor, io.Closer, error) {
	return newEngineWith(newTerminalApprover(in, out))
}

// newEngineWith is newEngine with any approver, such as the dashboard's.
func newEngineWith(approver engine.Approver) (*engine.Executor, io.Closer, error) {
	path, err := config.AuditPath()
	if err != nil {
		return nil, nil, err
	}
	log, err := audit.Open(path)
	if err != nil {
		return nil, nil, err
	}
	eng, err := engine.New(collector.ExecRunner{Timeout: execTimeout}, approver, log)
	if err != nil {
		if closeErr := log.Close(); closeErr != nil {
			return nil, nil, errors.Join(
				err,
				fmt.Errorf("close audit log: %w", closeErr),
			)
		}
		return nil, nil, err
	}
	return eng, log, nil
}

// execCommand runs one command line through the engine: classified,
// approved by the person at the terminal if needed, audited, then run.
func execCommand(ctx context.Context, args []string, in io.Reader, out io.Writer) (retErr error) {
	if len(args) == 0 {
		return errors.New("usage: nocturn exec <command> [args...]")
	}
	// The engine takes one command line and splits it on spaces. An argument
	// that already contains spaces cannot survive that, so refuse it rather
	// than run something different from what the person typed.
	for _, a := range args {
		if strings.ContainsAny(a, " \t\r\n") {
			return fmt.Errorf("argument %q contains whitespace, which is not supported yet", a)
		}
	}

	eng, closer, err := newEngine(in, out)
	if err != nil {
		return err
	}
	defer func() {
		if err := closer.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close audit log: %w", err))
		}
	}()

	stdout, err := eng.Execute(ctx, strings.Join(args, " "), "run by you from the command line")
	fmt.Fprint(out, stdout) // show output even if the command then failed
	return err
}

// auditCommand handles `nocturn audit verify`.
func auditCommand(args []string, out io.Writer) error {
	if len(args) != 1 || args[0] != "verify" {
		return errors.New("usage: nocturn audit verify")
	}
	path, err := config.AuditPath()
	if err != nil {
		return err
	}
	if err := audit.Verify(path); err != nil {
		return err
	}
	fmt.Fprintf(out, "audit log is intact: %s\n", path)
	return nil
}
