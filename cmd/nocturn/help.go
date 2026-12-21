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

const usageAgent = `Usage: nocturn agent <run|status|unit>

The agent is a small background service that records readings (CPU, memory,
disks, pressure, the biggest programs, connections) and notes when each
problem begins and ends. That memory lets nocturn do what a single look
cannot:

  - say that a disk will be full in 3 days at the current rate
  - flag a program whose memory keeps climbing, a likely leak
  - flag readings that are unusual for this time of day
  - show when problems started and how long they lasted

Subcommands:
  run      record until stopped (Ctrl-C). Use it under systemd, see "unit".
  status   show whether the agent is running and how much it has recorded
  unit     print a systemd service file, to install the agent in the background

Options for run and status:
  --db FILE         the history database (default: metrics.db in the state directory)
Options for run:
  --interval 30s    how often to record (at least 5s)
  --retention 14d   how long to keep history (at least 1h)
  --metrics-listen ADDR   serve Prometheus metrics at http://ADDR/metrics (default: off)
Options for unit:
  --binary PATH     where nocturn is installed (default /usr/bin/nocturn)

To run it in the background:

  nocturn agent unit | sudo tee /etc/systemd/system/nocturn-agent.service
  sudo systemctl daemon-reload
  sudo systemctl enable --now nocturn-agent

The history is private to the user running the agent. With the service above
that is root, so run "nocturn trends" and "nocturn doctor" as root (or give
your user read access to /var/lib/nocturn). The history holds numbers and
program names only: no command lines, logs or file contents.

"nocturn agent status" exits with 3 if the agent is not running.
`

const usageTrends = `Usage: nocturn trends [--hours N] [--json] [--db FILE]

Show how the machine has behaved over time: the latest, lowest, average and
highest value of each reading, a small chart, and any slow problems the
history reveals (a filling disk, a leaking program, unusual load). Needs the
agent: see "nocturn help agent".

Options:
  --hours N    how far back to look (default 24)
  --json       print machine-readable JSON
  --db FILE    the history database
`

const usageIncidents = `Usage: nocturn incidents [--days N] [--json] [--db FILE]

List the problems the agent has seen: when each began, how long it lasted, and
how serious it was. Problems that are still there are marked "ongoing".
Needs the agent: see "nocturn help agent".

Options:
  --days N     how far back to look (default 7)
  --json       print machine-readable JSON
  --db FILE    the history database
`

const usageInvestigate = `Usage: nocturn investigate [--json] [--demo]

Work out the likely cause behind the findings. It combines findings with
processes, listening ports, kernel messages, logs and (with the agent) the
history, and gives for each cause:

  - what was observed, with where each fact came from
  - how confident it is (how many independent sources agree)
  - what could not be checked
  - read-only commands that would settle it
  - a possible fix with its risk, impact and how to undo it

Fixes are only suggested: each one is checked against a safety policy (it will
never suggest stopping sshd or docker, for example), and running one still
needs your approval. Causes are rules applied to evidence, not proof.

Options:
  --json   print machine-readable JSON
  --demo   investigate the pretend server of "nocturn demo"
`

const usageChat = `Usage: nocturn chat [--demo]

Ask questions about this machine in plain language and follow up. The model can
only use a fixed set of tools (findings, investigate, processes, network,
disks, kernel, services, logs, history, check, propose_fix). Each result
becomes numbered evidence (T1, T2, ...). Answers separate facts, each citing
its evidence, from hypotheses and from what is not known. nocturn checks the
citations itself and works out the confidence from how many kinds of evidence
agree; the model's own claims are never taken on trust.

The model cannot change the machine. It can suggest a fix, and you run it with
/run P1, which shows the exact command and asks for your approval.

Inside the chat: /evidence, /plans, /run P1, /clear, /help, /quit.

Options:
  --demo   chat about the pretend server of "nocturn demo", with a scripted
           stand-in for the model (no model needed)

The model comes from the [llm] settings, as for "nocturn explain".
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
