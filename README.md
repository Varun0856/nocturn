# nocturn

A private, local-first AI copilot for DevOps and SRE. It watches a Linux
machine, explains what is wrong, and suggests fixes, but **never changes
anything without your approval**. The language model runs on your own machine,
so your logs stay with you.

> **Status: alpha.** It works, it is tested, and it is not yet proven on many
> machines. Try it on a test box before a production one.

## Try it first

```
nocturn demo
```

This opens the real dashboard on a pretend server where nginx will not start,
a container keeps crash-looping and the disk is filling up. Read the logs,
press `e` for an explanation and run the suggested fixes. They go through the
real approval box, but nothing real is touched and nothing is written to your
audit log.

## Install

Requires Linux. Docker, systemd and [Ollama](https://ollama.com) are optional:
nocturn tells you when one is missing and shows the rest.

```
go install github.com/Varun0856/nocturn/cmd/nocturn@latest
```

Packages (`.deb`, `.rpm`) and binaries appear on the
[releases page](https://github.com/Varun0856/nocturn/releases) once the first
version is tagged.

## Use

```
nocturn dashboard         # full-screen live view (press ? for every key)
nocturn status [--json]   # one snapshot: load, CPU, memory, disk, Docker, systemd
nocturn doctor [--json]   # find problems and show the logs behind them
nocturn explain           # ask a local model what is wrong; act on it with approval
nocturn exec <command>    # run a command through the approval engine
nocturn audit verify      # check the audit log has not been tampered with
nocturn config init       # create a settings file (also: show, check, path)
nocturn demo              # try it on a pretend broken server: nothing real is touched
nocturn completion bash   # shell completion (also zsh, fish)
nocturn help [command]
nocturn agent run         # record history (run it under systemd: nocturn agent unit)
nocturn trends            # how the machine behaved over time, and slow problems
nocturn incidents         # when each problem began and how long it lasted
```

`nocturn doctor` exits with 0 when healthy, 1 for warnings and 2 for critical
findings, so it works in scripts and monitoring checks:

```
nocturn doctor --json | jq '.findings[] | select(.severity == "critical")'
```

The dashboard has six tabs: **Overview**, **Containers**, **Services**,
**Processes** (sort, tree view, full command of the selected process),
**Network** (every listening port and whether other machines can reach it) and
**History** (every command that ran, from the audit log). On the overview, the
_Waiting_ line shows how long work stalled for CPU, memory or disk, which says
more about "is it slow?" than "is it busy?". Press `?` for every key.

## What it looks at

CPU, memory, disk and load; every real filesystem including inode usage;
processes and who owns each listening port; TCP connection states; how long
work is stalling for CPU, memory or disk (pressure stall information); Docker
and Podman containers; systemd services; and the kernel log for out-of-memory
kills, crashes, hung tasks and disk errors. All of it is read from `/proc` or
with read-only commands.

Two things depend on permissions: kernel messages need access to the journal
(root, or the `systemd-journal` or `adm` group), and the owner of a listening
port is only visible for processes you may inspect (run as root to see all).
`nocturn status` says so when something is not available.

## Memory: the agent

A single look can say "memory is at 80%". It cannot say whether that is
normal, or whether it was 60% yesterday. The agent is a small background
service that records readings every 30 seconds, kept for 14 days, in one
local file. With it, nocturn can tell you:

- **a disk will be full in about 3 days** at the rate it has been filling,
- **a program's memory has grown steadily** from 1.2 to 3.9 GiB over two days,
  a likely leak,
- **CPU is unusually high for this time of day**: a nightly backup at 3 am is
  normal, the same load at 3 pm is not,
- **when each problem began, and how long it lasted**.

```
nocturn agent unit | sudo tee /etc/systemd/system/nocturn-agent.service
sudo systemctl daemon-reload
sudo systemctl enable --now nocturn-agent
```

After a few hours, `nocturn trends` shows how the machine has behaved, and
`doctor`, `explain` and the dashboard include trend findings. Comparing with
"this time of day" needs about three days of history; until then nocturn
compares with everything it has recorded. The history contains numbers and
program names only: no command lines, logs or file contents.

### The AI

```
nocturn config init       # then set model = "..." under [llm]
nocturn config check
nocturn dashboard         # press e to explain the findings
```

The `NOCTURN_LLM_MODEL` environment variable also works, and overrides the file.

## Configuration

`nocturn config init` writes `~/.config/nocturn/config.toml` with every setting
explained. Everything is optional:

- **thresholds** for memory, disk and load, and when they become warnings or
  critical findings
- **ignore** lists, with `*` and `?` wildcards, for containers and units that
  should never raise findings (one-off jobs, known-noisy services)
- **dashboard** refresh interval
- **llm** model and server

A mistake, such as a misspelt setting or a warning threshold above the
critical one, is reported with its line number by `nocturn config check`
instead of being ignored. Use `--config FILE` or `NOCTURN_CONFIG` to point at
another file.

- Secrets in logs (passwords, tokens, keys, credentials in URLs) are masked
  before the model sees them. This is best effort, so check what you share.
- A model server that is not on this machine is refused unless you set
  `NOCTURN_LLM_ALLOW_REMOTE=true`.
- Log text is treated as untrusted, and suggestions are only suggestions.

## How it keeps you safe

Every command takes the same path:

1. **Classify.** Commands are `read`, `write`, `destructive` or `unknown`.
   Anything not recognised is `unknown`, never `read`. Reading files that hold
   secrets (`/etc/shadow`, `~/.ssh`, `.env`, `*.pem`, ...) is never plain `read`.
2. **Approve.** Only `read` runs on its own. Everything else waits for you.
   Destructive and unknown commands need you to type `yes`.
3. **Audit.** Each decision is written to an append-only, hash-chained log
   _before_ the command runs. If the log cannot be written, the command does
   not run. Secrets in commands are masked in the log.
4. **Run without a shell.** What you approve is exactly what executes.
   Commands with quotes, pipes or redirects are refused instead of guessed at.

The audit log detects tampering; it does not prevent it. The full threat model
and known limitations are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Develop

Requires Go 1.26 or newer. See [CONTRIBUTING.md](CONTRIBUTING.md).

```
make check    # formatting, vet and tests, same as CI
make lint     # golangci-lint
make fuzz     # explore the fuzz tests
make build    # writes bin/nocturn
```

## Layout

```
cmd/nocturn        command line entry point
internal/safety    command classifier
internal/engine    approval-gated command execution
internal/audit     tamper-evident audit log
internal/collector system, Docker and systemd data, plus the command runners
internal/detector  turns snapshots into prioritised findings
internal/redact    masks secrets and control characters
internal/llm       talks to the language model (Ollama)
internal/advisor   builds prompts and checks the model's answers
internal/tui       the terminal dashboard (Bubble Tea)
internal/config    where files and settings come from
```

## License

Apache 2.0, see [LICENSE](LICENSE).
