// Package collector gathers facts about the machine: CPU, memory, disk,
// Docker containers and systemd services.
//
// Collectors that run commands never do it directly. They go through a
// Runner, and the real Runner (SafeRunner) refuses anything the safety
// classifier does not mark as Read. That keeps "observing" and "changing"
// strictly separate.
package collector

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/Varun0856/nocturn/internal/audit"
	"github.com/Varun0856/nocturn/internal/safety"
)

var (
	// ErrNeedsApproval means the command is not Read-level, so SafeRunner
	// will not run it. Approval is the engine's job, never a collector's.
	ErrNeedsApproval = errors.New("command needs approval")

	// ErrUnavailable means a data source is missing or unreachable, for
	// example Docker is not installed or systemctl does not exist. The UI
	// shows this as "not available", not as a crash.
	ErrUnavailable = errors.New("source unavailable")

	// ErrOutputTooLarge means a command printed more than the allowed limit.
	ErrOutputTooLarge = errors.New("command output too large")
)

// Runner runs one command line and returns what it printed on stdout.
// It is an interface so tests can swap in a fake (see FakeRunner).
type Runner interface {
	Run(ctx context.Context, command string) (string, error)
}

// Recorder is the part of the audit log that SafeRunner needs.
// *audit.Logger satisfies it.
type Recorder interface {
	Record(audit.Entry) error
}

const (
	defaultTimeout   = 10 * time.Second
	defaultMaxOutput = 1 << 20 // 1 MiB
	maxStderr        = 4 << 10 // 4 KiB is plenty for an error message
	waitDelay        = 2 * time.Second
)

// SafeRunner runs only commands the classifier marks as Read.
// The zero value is ready to use, and it has value receivers so both
// SafeRunner{} and &SafeRunner{} satisfy Runner.
type SafeRunner struct {
	Timeout   time.Duration // per command; 0 means 10s
	MaxOutput int           // bytes of stdout kept; 0 means 1 MiB
	Audit     Recorder      // optional; nil means nothing is logged
}

// Run classifies command, refuses it unless it is Read, then executes it.
//
// The command is split with strings.Fields and started directly. There is no
// shell. That is only safe because Classify has already rejected every quote
// and operator, so Fields splits the line exactly the way a shell would.
func (r SafeRunner) Run(ctx context.Context, command string) (string, error) {
	res := safety.Classify(command)
	if res.Level.NeedsApproval() {
		_ = r.record(command, res, audit.DecisionDenied) // refusing anyway
		return "", fmt.Errorf("%w: %q (%s)", ErrNeedsApproval, command, res.Reason)
	}
	// Fail closed: if an audit log is configured and cannot be written,
	// we do not run the command.
	if err := r.record(command, res, audit.DecisionAuto); err != nil {
		return "", err
	}

	return runCommand(ctx, command, r.Timeout, r.MaxOutput, false)
}

func (r SafeRunner) record(command string, res safety.Result, decision string) error {
	if r.Audit == nil {
		return nil
	}
	return r.Audit.Record(audit.Entry{
		Command:  command,
		Level:    res.Level.String(),
		Reason:   res.Reason,
		Decision: decision,
	})
}

// ExecRunner runs any command without classifying it. It exists for the
// engine, which calls it only after a human has approved the exact command
// line. Collectors must never hold an ExecRunner: they use SafeRunner.
//
// A person reads its output, so stdout and stderr are returned together, in
// order. Many tools, `docker logs` among them, print their useful text to
// stderr.
type ExecRunner struct {
	Timeout   time.Duration // per command; 0 means 10s
	MaxOutput int           // bytes kept; 0 means 1 MiB
}

// Run starts command directly (no shell) and returns its output.
func (r ExecRunner) Run(ctx context.Context, command string) (string, error) {
	return runCommand(ctx, command, r.Timeout, r.MaxOutput, true)
}

// runCommand is the one place that starts processes. Zero timeout and
// maxOut fall back to the package defaults.
func runCommand(ctx context.Context, command string, timeout time.Duration, maxOut int, mergeStderr bool) (string, error) {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return "", errors.New("run: empty command")
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	if maxOut <= 0 {
		maxOut = defaultMaxOutput
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Callers have already classified the command or obtained approval.
	cmd := exec.CommandContext(ctx, fields[0], fields[1:]...)
	cmd.Env = append(os.Environ(), "LC_ALL=C") // stable, English output to parse
	// Without WaitDelay, a child that leaves a grandchild holding the output
	// pipe open would make Run block long after the timeout killed the child.
	cmd.WaitDelay = waitDelay
	cmd.WaitDelay = waitDelay
	ownProcessGroup(cmd)
	stdout := &limitWriter{max: maxOut}
	stderr := &limitWriter{max: maxStderr}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if mergeStderr {
		// The same writer for both, so Go copies the two streams in order.
		cmd.Stderr = stdout
	}

	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("run %q: %w", command, ctx.Err())
		}
		msg := strings.TrimSpace(stderr.buf.String())
		if mergeStderr {
			msg = strings.TrimSpace(stdout.buf.String())
			if len(msg) > maxStderr {
				msg = msg[len(msg)-maxStderr:]
			}
		}
		return "", fmt.Errorf("run %q: %w: %s", command, err, msg)
	}
	if stdout.truncated {
		return "", fmt.Errorf("run %q: %w (limit %d bytes)", command, ErrOutputTooLarge, maxOut)
	}
	return stdout.buf.String(), nil
}

// limitWriter keeps at most max bytes and silently drops the rest.
// It always reports a full write so the child process never blocks on a
// full pipe; the truncated flag tells the caller something was dropped.
type limitWriter struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (w *limitWriter) Write(p []byte) (int, error) {
	room := w.max - w.buf.Len()
	if room > 0 {
		n := min(len(p), room)
		w.buf.Write(p[:n])
		if n < len(p) {
			w.truncated = true
		}
	} else if len(p) > 0 {
		w.truncated = true
	}
	return len(p), nil
}
