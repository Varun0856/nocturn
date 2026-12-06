package tui

import (
	"context"
	"errors"
	"sync"

	tea "charm.land/bubbletea/v2"

	"github.com/Varun0856/nocturn/internal/engine"
)

// Approver is the engine's engine.Approver for the dashboard. The engine runs
// a command in the background; when it needs a decision it calls Approve,
// which shows the approval box and waits for the person to answer.
type Approver struct {
	mu   sync.Mutex
	send func(tea.Msg)
}

var _ engine.Approver = (*Approver)(nil)

// NewApprover returns an Approver that is not yet connected to a program.
func NewApprover() *Approver { return &Approver{} }

// Attach connects the Approver to a running program. Pass program.Send.
func (a *Approver) Attach(send func(tea.Msg)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.send = send
}

// Approve implements engine.Approver.
func (a *Approver) Approve(ctx context.Context, p engine.Proposal) (bool, error) {
	a.mu.Lock()
	send := a.send
	a.mu.Unlock()
	if send == nil {
		return false, errors.New("tui: approver is not attached to a program")
	}

	reply := make(chan bool, 1) // buffered so the dashboard never blocks on us
	send(approvalMsg{proposal: p, reply: reply})

	select {
	case ok := <-reply:
		return ok, nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}
