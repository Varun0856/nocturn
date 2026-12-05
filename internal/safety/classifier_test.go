package safety

import "testing"

func TestClassify(t *testing.T) {
	tests := []struct {
		name    string // what this row proves
		command string
		want    Level
	}{
		// Plain read-only commands run without asking.
		{"ls is read", "ls -la /var/log", Read},
		{"cat is read", "cat /var/log/syslog", Read},
		{"tail is read", "tail -n 100 app.log", Read},

		// Dangerous names are caught, including path-qualified ones.
		{"rm is destructive", "rm -rf /tmp/x", Destructive},
		{"absolute rm is still destructive", "/bin/rm -rf x", Destructive},
		{"mkfs prefix is destructive", "mkfs.ext4 /dev/sda1", Destructive},
		{"mv is write", "mv a b", Write},

		// A safe name is only trusted when it is a bare name.
		{"path-qualified ls is unknown", "./ls", Unknown},
		{"absolute-path ls is unknown", "/tmp/ls", Unknown},

		// docker
		{"docker ps", "docker ps", Read},
		{"docker logs", "docker logs api", Read},
		{"docker restart", "docker restart api", Write},
		{"docker rm", "docker rm api", Destructive},
		{"docker run is unknown", "docker run alpine", Unknown},
		{"docker exec is unknown", "docker exec api sh", Unknown},
		{"docker with no subcommand", "docker", Unknown},
		{"docker global flag before subcommand", "docker -H tcp://x ps", Unknown},

		// systemctl
		{"systemctl status", "systemctl status nginx", Read},
		{"systemctl restart", "systemctl restart nginx", Write},
		{"systemctl mask", "systemctl mask nginx", Destructive},
		{"systemctl daemon-reload", "systemctl daemon-reload", Write},
		{"systemctl global flag first", "systemctl --user status x", Unknown},

		// journalctl uses a flag allowlist, so abbreviations cannot sneak through.
		{"journalctl normal use", "journalctl -u nginx -n 100 --no-pager", Read},
		{"journalctl flag with =", "journalctl --since=today", Read},
		{"journalctl vacuum", "journalctl --vacuum-size=1M", Unknown},
		{"journalctl abbreviated --rotate", "journalctl --rot", Unknown},
		{"journalctl full --rotate", "journalctl -u --rotate", Unknown},

		// Shell operators: anything chained or substituted is refused outright.
		{"semicolon chain", "ls; rm -rf /", Unknown},
		{"pipe to shell", "cat x | sh", Unknown},
		{"command substitution", "echo $(rm -rf /)", Unknown},
		{"newline chain", "ls\nrm -rf /", Unknown},
		{"and-and chain", "ls && rm x", Unknown},
		{"quoting", `cat "a b"`, Unknown},
		{"redirect", "cat > file", Unknown},

		// Empty input.
		{"empty", "", Unknown},
		{"spaces only", "   ", Unknown},

		// sudo never lowers the level, and raises Read to Write.
		{"sudo ls is write", "sudo ls", Write},
		{"sudo rm is destructive", "sudo rm -rf /", Destructive},
		{"bare sudo", "sudo", Unknown},
		{"sudo with flag only", "sudo -s", Unknown},
		{"nested sudo", "sudo sudo ls", Write},

		// Commands we deliberately do not trust.
		{"date can set the clock", "date -s 2020-01-01", Unknown},
		{"find can delete", "find . -delete", Unknown},
		{"env can run programs", "env rm x", Unknown},
		{"curl is not known", "curl http://example.com", Unknown},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Classify(tt.command)
			if got.Level != tt.want {
				t.Errorf("Classify(%q) = %v (%s), want %v",
					tt.command, got.Level, got.Reason, tt.want)
			}
			if got.Reason == "" {
				t.Errorf("Classify(%q) returned an empty reason", tt.command)
			}
		})
	}
}

func TestNeedsApproval(t *testing.T) {
	tests := []struct {
		level Level
		want  bool
	}{
		{Read, false},
		{Write, true},
		{Destructive, true},
		{Unknown, true},
	}
	for _, tt := range tests {
		if got := tt.level.NeedsApproval(); got != tt.want {
			t.Errorf("%v.NeedsApproval() = %v, want %v", tt.level, got, tt.want)
		}
	}
}

func TestLevelString(t *testing.T) {
	tests := map[Level]string{
		Read: "read", Write: "write", Destructive: "destructive", Unknown: "unknown",
	}
	for level, want := range tests {
		if got := level.String(); got != want {
			t.Errorf("Level(%d).String() = %q, want %q", level, got, want)
		}
	}
}

func TestHasShellSyntax(t *testing.T) {
	tests := []struct {
		command string
		want    bool
	}{
		{"ls -la", false},
		{"docker restart api", false},
		{"ls | wc -l", true},
		{"echo $HOME", true},
		{"cat \"a b\"", true},
		{"rm x; rm y", true},
		{"echo `id`", true},
		{"ls\nrm x", true},
	}
	for _, tt := range tests {
		if got := HasShellSyntax(tt.command); got != tt.want {
			t.Errorf("HasShellSyntax(%q) = %v, want %v", tt.command, got, tt.want)
		}
	}
}
