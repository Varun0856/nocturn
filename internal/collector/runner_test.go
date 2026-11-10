package collector

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Varun0856/nocturn/internal/audit"
)

func requireLinux(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("needs Linux")
	}
}

func TestSafeRunnerRunsReadCommand(t *testing.T) {
	requireLinux(t)
	out, err := SafeRunner{}.Run(context.Background(), "uname -s")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if strings.TrimSpace(out) != "Linux" {
		t.Errorf("output = %q, want Linux", out)
	}
}

func TestSafeRunnerRefusesNonRead(t *testing.T) {
	commands := []string{
		"docker run alpine", // Unknown
		"ls; rm x",          // shell operator
		"mkdir /tmp/nope",   // Write
	}
	for _, c := range commands {
		_, err := SafeRunner{}.Run(context.Background(), c)
		if !errors.Is(err, ErrNeedsApproval) {
			t.Errorf("Run(%q) error = %v, want ErrNeedsApproval", c, err)
		}
	}
}

// The important property: a refused command must not have any effect.
func TestSafeRunnerDoesNotExecuteRefusedCommand(t *testing.T) {
	victim := filepath.Join(t.TempDir(), "important.txt")
	if err := os.WriteFile(victim, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := SafeRunner{}.Run(context.Background(), "rm "+victim)
	if !errors.Is(err, ErrNeedsApproval) {
		t.Fatalf("error = %v, want ErrNeedsApproval", err)
	}
	if _, statErr := os.Stat(victim); statErr != nil {
		t.Fatalf("the file was deleted even though the command was refused: %v", statErr)
	}
}

type fakeRecorder struct {
	entries []audit.Entry
	err     error
}

func (f *fakeRecorder) Record(e audit.Entry) error {
	if f.err != nil {
		return f.err
	}
	f.entries = append(f.entries, e)
	return nil
}

func TestSafeRunnerAuditsAutoAndDenied(t *testing.T) {
	requireLinux(t)
	rec := &fakeRecorder{}
	r := SafeRunner{Audit: rec}

	if _, err := r.Run(context.Background(), "uname -s"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Run(context.Background(), "rm -rf /tmp/x"); err == nil {
		t.Fatal("rm should be refused")
	}

	if len(rec.entries) != 2 {
		t.Fatalf("got %d audit entries, want 2", len(rec.entries))
	}
	if rec.entries[0].Decision != audit.DecisionAuto || rec.entries[0].Level != "read" {
		t.Errorf("first entry = %+v, want auto/read", rec.entries[0])
	}
	if rec.entries[1].Decision != audit.DecisionDenied || rec.entries[1].Level != "destructive" {
		t.Errorf("second entry = %+v, want denied/destructive", rec.entries[1])
	}
}

func TestSafeRunnerFailsClosedWhenAuditFails(t *testing.T) {
	requireLinux(t)
	boom := errors.New("disk full")
	r := SafeRunner{Audit: &fakeRecorder{err: boom}}
	_, err := r.Run(context.Background(), "uname -s")
	if !errors.Is(err, boom) {
		t.Fatalf("error = %v, want the audit error", err)
	}
}

func TestSafeRunnerOutputLimit(t *testing.T) {
	requireLinux(t)
	_, err := SafeRunner{MaxOutput: 3}.Run(context.Background(), "uname -s")
	if !errors.Is(err, ErrOutputTooLarge) {
		t.Fatalf("error = %v, want ErrOutputTooLarge", err)
	}
}

func TestSafeRunnerTimeout(t *testing.T) {
	requireLinux(t)
	start := time.Now()
	// tail -f on /dev/null never exits, and tail -f is a Read command.
	_, err := SafeRunner{Timeout: 100 * time.Millisecond}.Run(context.Background(), "tail -f /dev/null")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want context.DeadlineExceeded", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("timeout took %v, should be about 100ms", time.Since(start))
	}
}

func TestSafeRunnerMissingBinary(t *testing.T) {
	if _, err := exec.LookPath("lsof"); err == nil {
		t.Skip("lsof is installed here, cannot test the missing-binary path")
	}
	_, err := SafeRunner{}.Run(context.Background(), "lsof -i")
	if !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("error = %v, want exec.ErrNotFound", err)
	}
}

func TestLimitWriter(t *testing.T) {
	w := &limitWriter{max: 5}
	n, err := w.Write([]byte("abcdefgh"))
	if n != 8 || err != nil {
		t.Fatalf("Write = (%d, %v), want (8, nil): it must always report a full write", n, err)
	}
	if got := w.buf.String(); got != "abcde" {
		t.Errorf("kept %q, want abcde", got)
	}
	if !w.truncated {
		t.Error("truncated should be true")
	}
}
