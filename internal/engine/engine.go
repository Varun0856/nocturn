// Package engine is the only place in nocturn that runs a command which is
// not plainly read-only. It enforces the product promise: nothing changes
// the machine without a human approving the exact command line first.
//
// The flow for every command is:
//
//  1. classify it (internal/safety)
//  2. if it is not Read, ask the Approver
//  3. write the decision to the audit log
//  4. only then run it, and write the outcome to the audit log
//
// Step 3 comes before step 4 on purpose. If the audit log cannot be written,
// the command does not run ("fail closed").
package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Varun0856/nocturn/internal/audit"
	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/redact"
	"github.com/Varun0856/nocturn/internal/safety"
)

// Audit decisions the engine records after a command was started.
const (
	DecisionExecuted = "executed" // process exited successfully
	DecisionFailed   = "failed"   // process could not start, timed out or exited non-zero
)

var (
	// ErrDenied means the human (or a non-interactive policy) said no.
	ErrDenied = errors.New("command denied")

	// ErrShellSyntax means the command has quotes, pipes, redirects or other
	// shell syntax. nocturn does not run a shell, so what a person approves
	// must be exactly what runs. Rewrite it as a plain command.
	ErrShellSyntax = errors.New("shell syntax is not supported")

	// ErrEmptyCommand means there was nothing to run.
	ErrEmptyCommand = errors.New("empty command")
)

// Proposal is everything an Approver needs to decide.
type Proposal struct {
	Command string       // exact command line that will run
	Level   safety.Level // how risky the classifier thinks it is
	Reason  string       // why the classifier chose that level
	Why     string       // who or what suggested it, e.g. "user" or an explanation
}

// Approver decides whether a proposal may run. Implementations are the
// terminal prompt today and the TUI later. They must honour ctx.
type Approver interface {
	Approve(ctx context.Context, p Proposal) (bool, error)
}

// ApproverFunc turns a function into an Approver.
type ApproverFunc func(ctx context.Context, p Proposal) (bool, error)

// Approve implements Approver.
func (f ApproverFunc) Approve(ctx context.Context, p Proposal) (bool, error) { return f(ctx, p) }

// DenyAll refuses everything. It is the safe choice for non-interactive use.
var DenyAll Approver = ApproverFunc(func(context.Context, Proposal) (bool, error) { return false, nil })

// Recorder is the part of the audit log the engine needs.
// *audit.Logger satisfies it.
type Recorder interface {
	Record(audit.Entry) error
}

// Executor runs commands under the approval rules above.
type Executor struct {
	runner   collector.Runner
	approver Approver
	audit    Recorder
}

// New builds an Executor. All three parts are required: an engine without an
// approver or an audit log would quietly weaken the safety promise.
func New(runner collector.Runner, approver Approver, rec Recorder) (*Executor, error) {
	switch {
	case runner == nil:
		return nil, errors.New("engine: runner is required")
	case approver == nil:
		return nil, errors.New("engine: approver is required")
	case rec == nil:
		return nil, errors.New("engine: audit recorder is required")
	}
	return &Executor{runner: runner, approver: approver, audit: rec}, nil
}

// Execute classifies and, if allowed, runs command. why describes where the
// command came from and is shown to the approver. It returns stdout.
func (e *Executor) Execute(ctx context.Context, command, why string) (string, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		return "", ErrEmptyCommand
	}

	res := safety.Classify(command)

	if safety.HasShellSyntax(command) {
		// Logged so that an AI repeatedly proposing such commands is visible.
		_ = e.record(command, res, audit.DecisionDenied, "shell syntax is not supported")
		return "", fmt.Errorf("%w: %q", ErrShellSyntax, command)
	}

	decision := audit.DecisionAuto
	if res.Level.NeedsApproval() {
		ok, err := e.approver.Approve(ctx, Proposal{
			Command: command,
			Level:   res.Level,
			Reason:  res.Reason,
			Why:     why,
		})
		if err != nil {
			return "", fmt.Errorf("engine: approval: %w", err)
		}
		if !ok {
			if rerr := e.record(command, res, audit.DecisionDenied, res.Reason); rerr != nil {
				return "", fmt.Errorf("%w (audit log also failed: %w)", ErrDenied, rerr)
			}
			return "", fmt.Errorf("%w: %q", ErrDenied, command)
		}
		decision = audit.DecisionApproved
	}

	// Fail closed: no audit record, no execution.
	if err := e.record(command, res, decision, res.Reason); err != nil {
		return "", err
	}

	out, runErr := e.runner.Run(ctx, command)
	if runErr != nil {
		if rerr := e.record(command, res, DecisionFailed, runErr.Error()); rerr != nil {
			return out, errors.Join(runErr, rerr)
		}
		return out, runErr
	}
	if rerr := e.record(command, res, DecisionExecuted, res.Reason); rerr != nil {
		// The command already ran, so hand back its output with the error.
		return out, rerr
	}
	return out, nil
}

func (e *Executor) record(command string, res safety.Result, decision, reason string) error {
	// The log is a long-lived file that may be copied around, so secrets in a
	// command line or an error message are masked before they are written.
	// The approver and the process still see the real command.
	command, _ = redact.Secrets(command)
	reason, _ = redact.Secrets(reason)
	return e.audit.Record(audit.Entry{
		Command:  command,
		Level:    res.Level.String(),
		Reason:   reason,
		Decision: decision,
	})
}
