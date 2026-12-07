package safety

import (
	"path/filepath"
	"strings"
)

type Level int

const (
	Read        Level = iota // only observes state, safe to run
	Write                    // write changes state but is normally reversible
	Destructive              // can destroy data or availability
	Unknown                  // we could not confidently classify the command
)

// handy for logs and the audit trail
func (l Level) String() string {
	switch l {
	case Read:
		return "read"
	case Write:
		return "write"
	case Destructive:
		return "destructive"
	default:
		return "unknown"
	}
}

func (l Level) NeedsApproval() bool {
	return l != Read
}

type Result struct {
	Level  Level
	Reason string
}

// shellMeta lists characters that let a shell chain, substitute or redirect commands
const shellMeta = "|&;<>()$`\\\"'{}\r\n"

var readOnlyBinaries = map[string]bool{
	"ls": true, "cat": true, "head": true, "tail": true, "grep": true, "wc": true, "df": true, "du": true, "free": true, "uptime": true, "ps": true, "uname": true, "whoami": true, "id": true, "lsof": true,
}

var writeBinaries = map[string]bool{
	"mv": true, "cp": true, "mkdir": true, "touch": true, "chmod": true, "chown": true, "ln": true, "tee": true,
}

var destructiveBinaries = map[string]bool{
	"rm": true, "rmdir": true, "dd": true, "shred": true, "truncate": true, "wipefs": true, "fdisk": true, "parted": true, "shutdown": true, "reboot": true, "poweroff": true, "halt": true, "kill": true, "killall": true, "pkill": true,
}

var dockerLevels = map[string]Level{
	"ps": Read, "logs": Read, "inspect": Read, "stats": Read, "images": Read, "top": Read, "info": Read, "version": Read, "start": Write, "stop": Write, "restart": Write, "pause": Write, "unpause": Write, "rm": Destructive, "rmi": Destructive, "kill": Destructive, "system": Destructive,
}

var systemctlLevels = map[string]Level{
	"status": Read, "is-active": Read, "is-enabled": Read, "is-failed": Read, "list-units": Read, "list-unit-files": Read, "show": Read, "cat": Read, "start": Write, "stop": Write, "restart": Write, "reload": Write, "enable": Write, "disable": Write, "daemon-reload": Write, "mask": Destructive, "kill": Destructive, "poweroff": Destructive, "reboot": Destructive, "halt": Destructive,
}

var journalctlSafeFlags = map[string]bool{
	"-u": true, "--unit": true, "-n": true, "--lines": true, "-f": true, "--follow": true, "-p": true, "--priority": true, "-b": true, "--boot": true, "-r": true, "--reverse": true, "-o": true, "--output": true, "-s": true, "--since": true, "-U": true, "--until": true, "-k": true, "--dmesg": true, "--no-pager": true, "-g": true, "--grep": true, "-x": true, "-e": true,
}

// HasShellSyntax reports whether command contains quotes, operators or other
// characters a shell would interpret. nocturn never starts a shell, so a
// command like that would not do what it appears to do when read by a human.
func HasShellSyntax(command string) bool {
	return strings.ContainsAny(command, shellMeta)
}

func Classify(command string) Result {
	if HasShellSyntax(command) {
		return Result{Unknown, "contains shell operators or quoting; cannot verify safely"}
	}

	fields := strings.Fields(command)
	if len(fields) == 0 {
		return Result{Unknown, "empty command"}
	}
	name, args := fields[0], fields[1:]
	base := filepath.Base(name)

	switch {
	case destructiveBinaries[base] || strings.HasPrefix(base, "mkfs"):
		return Result{Destructive, base + " can destroy data or availability"}
	case writeBinaries[base]:
		return Result{Write, base + " changes system state"}
	}

	if strings.Contains(name, "/") {
		return Result{Unknown, "path-qualified command: cannot trust it"}
	}

	switch base {
	case "sudo":
		return classifySudo(args)
	case "docker":
		return classifySubcommand("docker", dockerLevels, args)
	case "systemctl":
		return classifySubcommand("systemctl", systemctlLevels, args)
	case "journalctl":
		return classifyJournalctl(args)
	}

	if readOnlyBinaries[base] {
		if base == "grep" && searchesRecursively(args) {
			return Result{Unknown, "grep searches directories recursively and could reach files that hold secrets"}
		}
		if path, found := sensitiveArg(args); found {
			return Result{Unknown, base + " would read a sensitive file (" + path + ")"}
		}
		return Result{Read, base + " only reads state"}
	}
	return Result{Unknown, base + " is not in the known-command list"}
}

func classifySudo(args []string) Result {
	inner := Classify(strings.Join(args, " "))
	if inner.Level < Write {
		inner.Level = Write
	}
	inner.Reason = "runs as root: " + inner.Reason
	return inner
}

func classifySubcommand(tool string, levels map[string]Level, args []string) Result {
	if len(args) == 0 {
		return Result{Unknown, tool + " needs a subcommand"}
	}
	level, ok := levels[args[0]]
	if !ok {
		return Result{Unknown, tool + " " + args[0] + " is not in the known-command list"}
	}
	return Result{level, tool + " " + args[0] + " is " + level.String()}
}

func classifyJournalctl(args []string) Result {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			continue
		}
		flag, _, _ := strings.Cut(a, "=")
		if !journalctlSafeFlags[flag] {
			return Result{Unknown, "journalctl flag " + flag + " is not in the safe list"}
		}
	}
	return Result{Read, "journalctl with only read-only flags"}
}
