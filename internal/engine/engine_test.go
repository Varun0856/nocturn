package engine

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Varun0856/nocturn/internal/audit"
	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/safety"
)

type memLog struct {
	entries []audit.Entry
	failOn  string // decision that makes Record fail; "" never fails
}

func (m *memLog) Record(e audit.Entry) error {
	if m.failOn != "" && e.Decision == m.failOn {
		return errors.New("disk full")
	}
	m.entries = append(m.entries, e)
	return nil
}

func (m *memLog) decisions() []string {
	var d []string
	for _, e := range m.entries {
		d = append(d, e.Decision)
	}
	return d
}

func approveAll(calls *[]Proposal) Approver {
	return ApproverFunc(func(_ context.Context, p Proposal) (bool, error) {
		*calls = append(*calls, p)
		return true, nil
	})
}

func newExec(t *testing.T, r collector.Runner, a Approver, l Recorder) *Executor {
	t.Helper()
	e, err := New(r, a, l)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return e
}

func TestReadCommandRunsWithoutApproval(t *testing.T) {
	runner := &collector.FakeRunner{Outputs: map[string]string{"uptime": "up 3 days"}}
	log := &memLog{}
	asked := false
	e := newExec(t, runner, ApproverFunc(func(context.Context, Proposal) (bool, error) {
		asked = true
		return false, nil
	}), log)

	out, err := e.Execute(context.Background(), "uptime", "test")
	if err != nil || out != "up 3 days" {
		t.Fatalf("Execute = %q, %v", out, err)
	}
	if asked {
		t.Error("approver was asked about a read-only command")
	}
	if got := log.decisions(); !slices.Equal(got, []string{audit.DecisionAuto, DecisionExecuted}) {
		t.Errorf("audit decisions = %v", got)
	}
}

func TestApprovedWriteRuns(t *testing.T) {
	runner := &collector.FakeRunner{Outputs: map[string]string{"docker restart api": "api"}}
	log := &memLog{}
	var proposals []Proposal
	e := newExec(t, runner, approveAll(&proposals), log)

	if _, err := e.Execute(context.Background(), "  docker restart api ", "api is unhealthy"); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(proposals) != 1 {
		t.Fatalf("approver called %d times, want 1", len(proposals))
	}
	p := proposals[0]
	if p.Command != "docker restart api" || p.Level != safety.Write || p.Why != "api is unhealthy" {
		t.Errorf("proposal = %+v", p)
	}
	if got := log.decisions(); !slices.Equal(got, []string{audit.DecisionApproved, DecisionExecuted}) {
		t.Errorf("audit decisions = %v", got)
	}
}

func TestDeniedCommandNeverRuns(t *testing.T) {
	for _, cmd := range []string{"docker restart api", "rm -rf /tmp/x", "curl example.com"} {
		t.Run(cmd, func(t *testing.T) {
			runner := &collector.FakeRunner{}
			log := &memLog{}
			e := newExec(t, runner, DenyAll, log)

			_, err := e.Execute(context.Background(), cmd, "test")
			if !errors.Is(err, ErrDenied) {
				t.Fatalf("err = %v, want ErrDenied", err)
			}
			if len(runner.Calls) != 0 {
				t.Errorf("runner was called: %v", runner.Calls)
			}
			if got := log.decisions(); !slices.Equal(got, []string{audit.DecisionDenied}) {
				t.Errorf("audit decisions = %v", got)
			}
		})
	}
}

func TestUnknownCommandNeedsApproval(t *testing.T) {
	var proposals []Proposal
	runner := &collector.FakeRunner{Outputs: map[string]string{"curl example.com": "ok"}}
	e := newExec(t, runner, approveAll(&proposals), &memLog{})

	if _, err := e.Execute(context.Background(), "curl example.com", "test"); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(proposals) != 1 || proposals[0].Level != safety.Unknown {
		t.Errorf("proposals = %+v, want one Unknown proposal", proposals)
	}
}

func TestShellSyntaxRejectedBeforeApproval(t *testing.T) {
	runner := &collector.FakeRunner{}
	log := &memLog{}
	asked := false
	e := newExec(t, runner, ApproverFunc(func(context.Context, Proposal) (bool, error) {
		asked = true
		return true, nil
	}), log)

	_, err := e.Execute(context.Background(), "ls /tmp; rm -rf /", "test")
	if !errors.Is(err, ErrShellSyntax) {
		t.Fatalf("err = %v, want ErrShellSyntax", err)
	}
	if asked || len(runner.Calls) != 0 {
		t.Errorf("asked=%v calls=%v; neither should happen", asked, runner.Calls)
	}
}

func TestEmptyCommand(t *testing.T) {
	e := newExec(t, &collector.FakeRunner{}, DenyAll, &memLog{})
	if _, err := e.Execute(context.Background(), "   ", "test"); !errors.Is(err, ErrEmptyCommand) {
		t.Fatalf("err = %v, want ErrEmptyCommand", err)
	}
}

func TestApproverErrorStopsExecution(t *testing.T) {
	runner := &collector.FakeRunner{}
	boom := errors.New("terminal closed")
	e := newExec(t, runner, ApproverFunc(func(context.Context, Proposal) (bool, error) {
		return false, boom
	}), &memLog{})

	_, err := e.Execute(context.Background(), "docker restart api", "test")
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want it to wrap %v", err, boom)
	}
	if len(runner.Calls) != 0 {
		t.Errorf("runner was called: %v", runner.Calls)
	}
}

func TestAuditFailureBlocksExecution(t *testing.T) {
	runner := &collector.FakeRunner{Outputs: map[string]string{"uptime": "x"}}
	e := newExec(t, runner, DenyAll, &memLog{failOn: audit.DecisionAuto})

	if _, err := e.Execute(context.Background(), "uptime", "test"); err == nil {
		t.Fatal("expected an error when the audit log is unwritable")
	}
	if len(runner.Calls) != 0 {
		t.Errorf("command ran without an audit record: %v", runner.Calls)
	}
}

func TestRunnerFailureIsAudited(t *testing.T) {
	boom := errors.New("exit status 1")
	runner := &collector.FakeRunner{Errors: map[string]error{"docker restart api": boom}}
	log := &memLog{}
	var proposals []Proposal
	e := newExec(t, runner, approveAll(&proposals), log)

	_, err := e.Execute(context.Background(), "docker restart api", "test")
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want %v", err, boom)
	}
	want := []string{audit.DecisionApproved, DecisionFailed}
	if got := log.decisions(); !slices.Equal(got, want) {
		t.Errorf("audit decisions = %v, want %v", got, want)
	}
	if log.entries[1].Reason != boom.Error() {
		t.Errorf("failure reason = %q, want %q", log.entries[1].Reason, boom.Error())
	}
}

func TestNewRequiresAllParts(t *testing.T) {
	r, a, l := &collector.FakeRunner{}, DenyAll, &memLog{}
	if _, err := New(nil, a, l); err == nil {
		t.Error("nil runner accepted")
	}
	if _, err := New(r, nil, l); err == nil {
		t.Error("nil approver accepted")
	}
	if _, err := New(r, a, nil); err == nil {
		t.Error("nil recorder accepted")
	}
}

func TestAuditLogDoesNotKeepSecrets(t *testing.T) {
	const cmd = "mysql --password hunter2 -e status"
	runner := &collector.FakeRunner{Errors: map[string]error{
		cmd: errors.New("access denied; password=hunter2"),
	}}
	log := &memLog{}
	var proposals []Proposal
	e := newExec(t, runner, approveAll(&proposals), log)

	if _, err := e.Execute(context.Background(), cmd, "test"); err == nil {
		t.Fatal("expected the runner's error")
	}

	// The person approving still sees the real command.
	if len(proposals) != 1 || proposals[0].Command != cmd {
		t.Errorf("proposals = %+v", proposals)
	}
	// The log does not.
	if len(log.entries) == 0 {
		t.Fatal("nothing was logged")
	}
	for _, entry := range log.entries {
		if strings.Contains(entry.Command, "hunter2") || strings.Contains(entry.Reason, "hunter2") {
			t.Errorf("secret reached the audit log: %+v", entry)
		}
	}
}
