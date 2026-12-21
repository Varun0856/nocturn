# nocturn

**A local-first AI copilot for DevOps and SRE.** nocturn watches a Linux
machine, works out what is wrong and why, explains it with a language model
that runs on your own computer, and can run the fix, but only after you approve
the exact command.

[![CI](https://github.com/Varun0856/nocturn/actions/workflows/ci.yml/badge.svg)](https://github.com/Varun0856/nocturn/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Varun0856/nocturn)](https://github.com/Varun0856/nocturn/releases)
[![Go](https://img.shields.io/github/go-mod/go-version/Varun0856/nocturn)](go.mod)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

<!-- After recording a short demo: ![nocturn demo](docs/demo.gif) -->

## Why nocturn

AI assistants that work near servers tend to share three problems: they can
run a harmful command, they send your logs to someone else's cloud, and text
inside a log file can steer them. nocturn is built on the opposite rules.

- **The AI proposes; code decides.** Every command is classified by
  deterministic code. Only read-only commands run on their own; everything else
  needs your approval, and every decision is written to a tamper-evident audit
  log before the command runs.
- **Your data stays with you.** The model runs locally through
  [Ollama](https://ollama.com). Secrets are masked before anything reaches it,
  and a model server on another machine is refused unless you opt in.
- **Evidence over opinion.** Answers separate what was observed from what is
  guessed, say where each fact came from, and list what could not be checked.

## Try it in 30 seconds

```
go install github.com/Varun0856/nocturn/cmd/nocturn@latest
nocturn demo
```

`demo` opens the real dashboard on a pretend broken server: nginx will not
start, a container crash-loops, the disk is filling. Read the logs, press `e`
for an explanation, and run the suggested fixes through the real approval box.
Nothing real is touched.

## Install

**From a release** (Linux, amd64 and arm64): download a `.deb`, `.rpm` or
`.tar.gz` from the [releases page](https://github.com/Varun0856/nocturn/releases).

```
sudo dnf install ./nocturn_*.rpm        # Fedora, RHEL
sudo dpkg -i nocturn_*.deb              # Debian, Ubuntu
```

Packages include shell completions and a systemd unit for the background agent.

**With Go 1.26 or newer:** `go install github.com/Varun0856/nocturn/cmd/nocturn@latest`

**From source:** `git clone https://github.com/Varun0856/nocturn && cd nocturn && make build`
(the binary is `bin/nocturn`).

Docker or Podman, systemd and Ollama are all optional: nocturn tells you when
something is missing and shows the rest.

## What it does

| Command                               | What it does                                                                                                                                                                                   |
| ------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `nocturn dashboard`                   | Full-screen live view with six tabs: overview, containers, services, processes, network and command history. Read logs, restart or stop things, press `e` to explain. Press `?` for every key. |
| `nocturn status [--json]`             | One snapshot: load, CPU, memory, every filesystem, processes, listening ports, pressure, containers, services, kernel events.                                                                  |
| `nocturn doctor [--json]`             | Lists what is wrong, most urgent first, with the logs behind it. Exits 0 when healthy, 1 for warnings, 2 for critical findings, so it works in scripts and monitoring.                         |
| `nocturn investigate [--json]`        | Works out the **likely cause** behind the findings, with evidence, confidence, what was not checked and safe fixes.                                                                            |
| `nocturn chat`                        | Ask questions in plain language and follow up. Answers cite checked evidence.                                                                                                                  |
| `nocturn explain`                     | Ask your local model what is going on, then act on its suggestions with approval.                                                                                                              |
| `nocturn exec <command>`              | Run one command through the approval engine.                                                                                                                                                   |
| `nocturn agent run\|status\|unit`     | A background recorder that keeps history (see below).                                                                                                                                          |
| `nocturn trends`, `nocturn incidents` | How the machine behaved over time, and when each problem began and ended.                                                                                                                      |
| `nocturn audit verify`                | Check that the audit log has not been edited.                                                                                                                                                  |
| `nocturn config init\|show\|check`    | Create, inspect and validate the settings file.                                                                                                                                                |
| `nocturn demo`                        | The pretend broken server.                                                                                                                                                                     |

Run `nocturn help <command>` for details. All reporting commands accept
`--json`.

### What it looks at

CPU, memory, load and disk; every real filesystem including inode use;
processes and who owns each listening port; TCP connection states; how long
work is _stalling_ for CPU, memory or disk (kernel pressure stall information,
which says "slow" more directly than "busy"); Docker and Podman containers;
systemd services; and the kernel log for out-of-memory kills, crashes, hung
tasks and disk errors. It is all read from `/proc` or with read-only commands.

## Finding the cause

```
$ nocturn investigate
1. Likely cause: nginx cannot start because apache2 (pid 912) is already listening on port 80   [confidence: high]
   Observed
     E1   logs           nginx: [emerg] bind() to 0.0.0.0:80 failed (98: Address already in use)
     E2   network        apache2 (pid 912) listens on 0.0.0.0:80
     E3   service state  service apache2.service is active
   Read-only checks (run them with: nocturn exec ...)
     lsof -i :80
   Possible fix, in this order (each one asks for your approval)
     1. [write] systemctl stop apache2.service
        why:    Free port 80
        impact: apache2.service stops and stays stopped until it is started again
        undo:   start it again with: systemctl start apache2.service
```

_(abridged)_ Causes come from rules applied to evidence, not from a model, so
they are predictable and testable. Confidence is how many independent kinds of
evidence agree. Fixes are typed actions checked against a policy: nocturn will
never suggest stopping `sshd` or `docker`, for example.

## Chat

```
you> why is my system slow?
  checking findings
  checking investigate

Facts (each one cites the evidence that shows it)
  - nginx cannot start because apache2 (pid 912) is already listening on port 80  [T2]
Hypotheses (guesses, not proven)
  - once postgres is running again, api should recover without being restarted
Not known
  - why postgres needed so much memory
Confidence: medium (2 kinds of evidence back the facts; worked out by nocturn, not reported by the model)
```

_(abridged)_ The model can only call a fixed set of read-only tools. Every
result becomes numbered evidence, and nocturn verifies that each cited item
exists and computes the confidence itself. Claims with missing or invalid
citations are flagged. The model cannot change anything: fixes are suggested as
plans and run with `/run P1`, through the approval engine. Try it without a
model: `nocturn chat --demo`.

## How it keeps you safe

Every command takes the same path:

1. **Classify.** Commands are `read`, `write`, `destructive` or `unknown`, and
   anything not recognised is `unknown`, never `read`. Reading files that hold
   secrets (`/etc/shadow`, `~/.ssh`, `.env`, `*.pem`), searching directories
   recursively, and reading raw disks all need approval.
2. **Approve.** Only `read` runs on its own. `write` needs `y`; `destructive`
   and `unknown` need you to type `yes`.
3. **Audit.** The decision is written to an append-only, hash-chained log
   _before_ the command runs. If the log cannot be written, the command does
   not run. Secrets in commands are masked in the log.
4. **Run without a shell.** What you approve is exactly what executes.
   Quotes, pipes and redirects are refused rather than guessed at. Commands
   have timeouts and output limits, and cancelling kills the whole process
   group.

Text from logs and from the model is treated as untrusted: logs are fenced and
labelled as data, terminal escape codes and look-alike characters are stripped
before anything is drawn, and a model's suggestions are re-classified by nocturn's
own rules. The audit log survives crashes (an unfinished entry is saved and
removed) and is safe across processes. The full threat model is in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), and vulnerabilities are handled as
described in [SECURITY.md](SECURITY.md).

## History: the agent

A single look can say "memory is at 80%". It cannot say whether that is normal.
The agent is a small background service that records readings every 30 seconds
into one local file (kept 14 days), which lets nocturn tell you:

- **a disk will be full in about 3 days** at the rate it has been filling,
- **a program's memory has grown steadily** from 1.2 to 3.9 GiB (a likely leak),
- **CPU is unusually high for this time of day**: a nightly backup at 3 am is
  normal, the same load at 3 pm is not,
- **when each problem began, and how long it lasted.**

```
nocturn agent unit | sudo tee /etc/systemd/system/nocturn-agent.service
sudo systemctl daemon-reload
sudo systemctl enable --now nocturn-agent
nocturn trends
```

The history holds numbers and program names only, never command lines, logs or
file contents, and the file is private to its owner. Comparing with "this time
of day" needs about three days of history; until then nocturn compares with
everything it has.

### Prometheus

The agent can serve metrics, including metrics about nocturn itself. It is off
by default and has no authentication, so keep it on loopback:

```toml
[agent]
metrics_listen = "127.0.0.1:9477"
```

`curl localhost:9477/metrics` shows series such as `nocturn_cpu_percent`,
`nocturn_mem_used_percent`, `nocturn_disk_used_percent{mount="/"}`,
`nocturn_findings{severity="critical"}` and `nocturn_agent_samples_total`.

## Configuration

`nocturn config init` writes `~/.config/nocturn/config.toml` with every setting
explained. Everything is optional, and mistakes (a misspelt key, a warning
threshold above the critical one) are reported with line numbers by
`nocturn config check`.

```toml
[thresholds]
memory_warn = 80.0
memory_crit = 90.0
disk_full_warn = "7d"      # warn when a disk is predicted to fill within a week

[ignore]
containers = ["buildkit*"]
units = ["fwupd-refresh.service"]

[agent]
interval = "30s"
retention = "14d"

[llm]
model = "qwen2.5-coder:3b"   # any model from `ollama list`
```

`NOCTURN_LLM_MODEL`, `NOCTURN_LLM_URL` and `NOCTURN_LLM_ALLOW_REMOTE` override
the `[llm]` section. State (the audit log, history) lives in
`~/.local/state/nocturn`, or in `$NOCTURN_STATE_DIR`.

## How it fits together

```
machine ----> collectors ----> detector ----> findings ---+
(/proc, docker,  (read-only)        ^                      +--> investigate --> causes
 systemd, kernel)                   |                      |    + typed, checked fixes
                       agent --> history --> trends -------+

person --> dashboard / chat / CLI --> engine: classify -> approve -> audit -> run
                                         ^
local model (Ollama) --> suggestions ----+   (never executes anything itself)
```

| Package                                     | Job                                        |
| ------------------------------------------- | ------------------------------------------ |
| `internal/safety`, `engine`, `audit`        | Classify, approve, record and run commands |
| `internal/collector`, `detector`            | Read the machine and turn it into findings |
| `internal/store`, `trend`, `agent`          | History, statistics, and the recorder      |
| `internal/investigate`, `remediate`, `chat` | Causes, typed fixes, and the conversation  |
| `internal/advisor`, `llm`, `redact`         | Talking to a local model safely            |
| `internal/tui`, `prom`, `config`, `demo`    | Dashboard, metrics, settings, the demo     |

## Requirements and permissions

Linux. Nothing here needs root, but two things depend on who runs it: **kernel
messages** need access to the journal (root, or the `systemd-journal` or `adm`
group), and the **owner of a listening port** is only visible for processes you
may inspect. `nocturn status` says when something is not available. The
dashboard and chat run as your user and need no special setup.

## Limitations

- Linux only. The code builds elsewhere, but the data comes from `/proc`.
- The classifier is a hand-written allow-list. It looks at the paths a command
  names, so it cannot see through symlinks.
- The audit log is tamper-evident, not tamper-proof: someone who can write to
  it can rewrite all of it. Ship it elsewhere if you need more.
- Secret masking recognises common shapes (passwords, tokens, keys, URL
  credentials); it cannot know every secret.
- Small local models give uneven advice. The structure around the model (tools,
  citation checks, safety rules) does not depend on its quality.

## Development

Go 1.26 or newer.

```
make check    # formatting, vet and tests with the race detector (what CI runs)
make lint     # golangci-lint
make fuzz     # fuzz the command classifier and the secret masker
make demo     # try it
```

Most of the code is tested against fakes behind small interfaces, so the tests
need no Docker, systemd or model. See [CONTRIBUTING.md](CONTRIBUTING.md); the
changelog is in [CHANGELOG.md](CHANGELOG.md).

## License

Apache 2.0. See [LICENSE](LICENSE).
