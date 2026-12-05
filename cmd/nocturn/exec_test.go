package main

import (
	"bytes"
	"errors"
	"runtime"
	"strings"
	"testing"

	"github.com/Varun0856/nocturn/internal/engine"
)

const marker = "nocturn-marker-42"

func runWith(t *testing.T, input string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(args, strings.NewReader(input), &out)
	return out.String(), err
}

func setup(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a Unix-like system")
	}
	t.Setenv("NOCTURN_STATE_DIR", t.TempDir())
}

func TestExecReadCommandDoesNotPrompt(t *testing.T) {
	setup(t)
	out, err := runWith(t, "", "exec", "uname")
	if err != nil {
		t.Fatalf("exec uname: %v", err)
	}
	if strings.Contains(out, "nocturn wants to run") {
		t.Errorf("read-only command prompted:\n%s", out)
	}
}

func TestExecApproved(t *testing.T) {
	setup(t)
	// echo is not on the known list, so it is Unknown and needs a full "yes".
	out, err := runWith(t, "yes\n", "exec", "echo", marker)
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if !strings.HasSuffix(out, marker+"\n") {
		t.Errorf("output should end with the command's own output:\n%s", out)
	}
}

func TestExecUnknownRejectsPlainY(t *testing.T) {
	setup(t)
	_, err := runWith(t, "y\n", "exec", "echo", marker)
	if !errors.Is(err, engine.ErrDenied) {
		t.Fatalf("err = %v, want ErrDenied (Unknown commands need the full word)", err)
	}
}

func TestExecDeniedByDefault(t *testing.T) {
	setup(t)
	for name, input := range map[string]string{"no": "no\n", "empty": "\n", "eof": ""} {
		t.Run(name, func(t *testing.T) {
			_, err := runWith(t, input, "exec", "echo", marker)
			if !errors.Is(err, engine.ErrDenied) {
				t.Fatalf("err = %v, want ErrDenied", err)
			}
		})
	}
}

func TestExecRefusesWhitespaceInArgs(t *testing.T) {
	setup(t)
	if _, err := runWith(t, "yes\n", "exec", "cat", "my file"); err == nil {
		t.Fatal("expected an error for an argument with a space")
	}
}

func TestExecRefusesShellSyntax(t *testing.T) {
	setup(t)
	_, err := runWith(t, "yes\n", "exec", "ls;", "rm")
	if !errors.Is(err, engine.ErrShellSyntax) {
		t.Fatalf("err = %v, want ErrShellSyntax", err)
	}
}

func TestExecNeedsACommand(t *testing.T) {
	setup(t)
	if _, err := runWith(t, "", "exec"); err == nil {
		t.Fatal("expected a usage error")
	}
}

func TestAuditVerifyAfterActivity(t *testing.T) {
	setup(t)
	_, _ = runWith(t, "yes\n", "exec", "echo", marker)
	_, _ = runWith(t, "no\n", "exec", "echo", marker)

	out, err := runWith(t, "", "audit", "verify")
	if err != nil {
		t.Fatalf("audit verify: %v", err)
	}
	if !strings.Contains(out, "intact") {
		t.Errorf("output = %q", out)
	}
}

func TestAuditUsage(t *testing.T) {
	setup(t)
	if _, err := runWith(t, "", "audit"); err == nil {
		t.Fatal("expected a usage error")
	}
}
