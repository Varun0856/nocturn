package main

import (
	"fmt"
	"io"
)

const usageTop = `%s %s: a local-first AI copilot for DevOps and SRE

It watches a Linux machine, explains what is wrong with a model that runs on
your own computer, and never changes anything without your approval.

Usage:
  nocturn [--config FILE] <command> [arguments]

Commands:
%s
Run "nocturn help <command>" for details about a command.

Options:
  --config FILE   use this settings file instead of ~/.config/nocturn/config.toml
  -h, --help      show this help
  -v, --version   show the version
`

const usageDashboard = `Usage: nocturn dashboard

Open the full-screen dashboard: system gauges, findings, containers, services
and the audit history. Select a container or service to read its logs, or to
restart, stop or start it. Press e to ask your local model about the
findings, and ? for every key.

Anything that changes the machine asks for your approval first.
`

const usageStatus = `Usage: nocturn status [--json]

Print one snapshot of the machine: load, CPU, memory, disk, Docker containers
and systemd services.

Options:
  --json   print machine-readable JSON instead of text
`

const usageDoctor = `Usage: nocturn doctor [--json] [--no-logs]

Check this machine and list what looks wrong, most urgent first, with the
recent logs behind the top findings. Thresholds and ignore lists come from
the settings file (see "nocturn help config").

Options:
  --json      print machine-readable JSON instead of text
  --no-logs   do not read logs

Exit status:
  0   healthy, or only informational findings
  1   at least one warning
  2   at least one critical finding
`

const usageExplain = `Usage: nocturn explain

Check the machine, then ask your local language model what is going on. It
suggests commands; you pick one by number. Anything that is not read-only
asks for your approval first, and every decision is written to the audit log.

The model comes from the [llm] section of the settings file or from the
NOCTURN_LLM_MODEL environment variable.
`

const usageExec = `Usage: nocturn exec <command> [arguments]

Run one command through the approval engine. Read-only commands run at once.
Anything else shows you the command and waits for your approval, and every
decision is written to the audit log.

Commands are run directly, not through a shell, so quotes, pipes and
redirects are refused rather than guessed at.
`

const usageAudit = `Usage: nocturn audit verify

Check that the audit log has not been edited. Every entry holds the hash of
the one before it, so a change or removal in the middle of the log is found.
`

const usageConfig = `Usage: nocturn config <subcommand>

Subcommands:
  path          print where the settings file lives
  show          print the settings in effect
  init          write a commented settings file (--force to overwrite one)
  check         check the settings file for mistakes

Settings: dashboard refresh, thresholds for findings, containers and units to
ignore, and the model for explanations. Every setting is optional. The
NOCTURN_LLM_MODEL, NOCTURN_LLM_URL and NOCTURN_LLM_ALLOW_REMOTE environment
variables override the [llm] section.
`

const usageVersion = `Usage: nocturn version [--long]

Print the version.

Options:
  --long   also print the commit, build time, Go version and platform
           (useful in bug reports)
`

const usageDemo = `Usage: nocturn demo

Try nocturn on a pretend server. It opens the real dashboard, but the machine
is made up: nginx will not start because apache2 holds port 80, the api
container keeps restarting because postgres was killed, and the disk is
filling up.

Read the logs, press e for an explanation, and run the suggested fixes. They
go through the real approval box, but nothing real is touched and nothing is
written to your audit log. Restarting nginx fails until you stop apache2;
starting postgres makes api recover. Press ? for every key and q to quit.
`

const usageCompletion = `Usage: nocturn completion <bash|zsh|fish>

Print a script that completes nocturn commands and options in your shell.

  bash:  source <(nocturn completion bash)
         or save it as /etc/bash_completion.d/nocturn
  zsh:   nocturn completion zsh > "${fpath[1]}/_nocturn"
  fish:  nocturn completion fish > ~/.config/fish/completions/nocturn.fish

Packages install these for you.
`

const usageHelp = `Usage: nocturn help [command]

Show help for nocturn, or for one command.
`

func printHelp(out io.Writer) {
	list := ""
	for _, c := range commandList() {
		list += fmt.Sprintf("  %-10s %s\n", c.name, c.summary)
	}
	fmt.Fprintf(out, usageTop, appName, version, list)
}

func helpCommand(args []string, out io.Writer) error {
	switch len(args) {
	case 0:
		printHelp(out)
		return nil
	case 1:
		for _, c := range commandList() {
			if c.name == args[0] {
				fmt.Fprint(out, c.usage)
				return nil
			}
		}
		return fmt.Errorf("no help for %q: it is not a command (see: nocturn help)", args[0])
	}
	return fmt.Errorf("help takes one command name, got %d arguments", len(args))
}
