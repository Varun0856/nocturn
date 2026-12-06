package safety

import (
	"strings"
	"testing"
)

// FuzzClassify checks the promises the rest of nocturn relies on, for any
// input at all:
//   - a command with shell syntax is never "read"
//   - "read" is only ever given to a tool on the read-only list, and never
//     to a read-only tool pointed at a sensitive file
//   - putting sudo in front of a command never lowers its level
func FuzzClassify(f *testing.F) {
	for _, seed := range []string{
		"ls -la", "cat /etc/shadow", "cat /etc/hostname", "docker ps", "docker restart api",
		"systemctl status nginx", "journalctl -u nginx -n 50 --no-pager",
		"sudo rm -rf /", "rm -rf /", "ls; rm -rf /", "echo $(id)", "ls | wc -l",
		"/bin/ls", "", "   ", "sudo", "sudo sudo cat /root/x", "cat -- /etc/shadow",
		"kill -9 1", "ls\nrm x", "grep -f/etc/shadow x", "head --file=/etc/shadow",
		"docker ps .env", "cat ../../etc/shadow",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, cmd string) {
		res := Classify(cmd)

		if res.Level < Read || res.Level > Unknown {
			t.Fatalf("Classify(%q) returned level %d, which does not exist", cmd, res.Level)
		}
		if res.Reason == "" {
			t.Errorf("Classify(%q) gave no reason", cmd)
		}

		if res.Level == Read {
			if HasShellSyntax(cmd) {
				t.Errorf("%q contains shell syntax but was classified read", cmd)
			}
			fields := strings.Fields(cmd)
			if len(fields) == 0 {
				t.Fatalf("an empty command was classified read: %q", cmd)
			}
			tool := fields[0]
			if !readOnlyBinaries[tool] && tool != "docker" && tool != "systemctl" && tool != "journalctl" {
				t.Errorf("%q was classified read, but %q is not a read-only tool", cmd, tool)
			}
			if readOnlyBinaries[tool] {
				if path, found := sensitiveArg(fields[1:]); found {
					t.Errorf("%q was classified read but names the sensitive path %q", cmd, path)
				}
			}
		}

		if sudo := Classify("sudo " + cmd); sudo.Level < res.Level {
			t.Errorf("sudo lowered the level of %q from %s to %s", cmd, res.Level, sudo.Level)
		}
	})
}
