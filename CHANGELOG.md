# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com), and versions follow
[Semantic Versioning](https://semver.org). Until 1.0, minor versions may
change behaviour.

## [Unreleased]

## [0.3.0] - 2026-12-21

### Added

- Command classifier (read, write, destructive, unknown) that fails closed.
- Approval engine: classify, approve, audit, then run, with no shell.
- Tamper-evident audit log, safe across processes.
- Collectors for system, Docker and systemd state; detector with prioritised findings.
- Log collectors for systemd and Docker.
- Local AI advisor (Ollama) with secret redaction and prompt-injection defences.
- Terminal dashboard with in-app approval.
- Commands: `status`, `doctor`, `explain`, `exec`, `audit verify`, `dashboard`, `version`.
- Fuzz tests for the classifier and the redactor.
- Settings file (`~/.config/nocturn/config.toml`): thresholds, ignore lists, refresh interval and model; `nocturn config init|show|check|path`.
- Containers and units can be ignored by wildcard pattern.
- `nocturn help`, per-command help, `--version` and `--config`.
- `--json` output for `status` and `doctor`; `doctor` exits 1 for warnings and 2 for critical findings.
- Ctrl-C and SIGTERM now cancel running commands and the dashboard cleanly.
- Dashboard v2: tabs, selection, log viewer, container and service actions, audit history.
- Podman and rootless Docker sockets are found automatically.
- `nocturn demo`: the dashboard on a pretend broken server, using the real approval engine.
- Shell completions for bash, zsh and fish (`nocturn completion`), shipped in the packages.
- `nocturn version --long` with commit, build time, Go version and platform.
- Recursive `grep` and raw device reads now need approval.
- Processes (with CPU and memory), listening ports with their owners and exposure, TCP connection states, all real filesystems with inode usage, pressure stall information, and kernel events (OOM kills, crashes, hung tasks, disk I/O errors).
- New findings: filesystem and inode pressure, memory/disk/CPU pressure, zombie pile-ups, a process holding most of the memory, connections stuck in CLOSE_WAIT or SYN_RECV, and kernel events.
- `nocturn status` and `status --json` show all of the above. Command lines in JSON output have secrets masked.
- Dashboard: Processes tab (sort, tree, kernel-thread filter, selection that follows the process) and Network tab (listeners, owners, exposure, risky open database ports).
- Overview: pressure ("Waiting") line, a Disks panel with inode warnings, and a summary of processes, network and kernel events.
- Demo: processes, ports, disks, pressure and a kernel OOM event, so the explanation cites evidence.
- `nocturn agent`: a background recorder (`run`, `status`, `unit`) that keeps 14 days of readings in a local SQLite file, plus a systemd service file shipped in the packages.
- Trend findings from the history: a filesystem predicted to fill, a process whose memory keeps growing, and CPU, memory, load or pressure that is unusual for this time of day.
- `nocturn trends` and `nocturn incidents`, with `--json`.
- Every detector threshold can now be set in the config file, including the new agent settings.
- `nocturn investigate`: works out likely causes by correlating findings, processes, ports, the kernel log, logs and history. Facts are kept apart from hypotheses, with confidence, what was not checked, read-only checks, and typed fix plans.
- Fix plans are typed actions validated by a policy (unknown targets and protected services such as sshd and docker are refused); risk levels come from nocturn's own classifier.
- `nocturn chat`: a conversation over a fixed set of read-only tools. Results are numbered evidence, answers must cite it and nocturn verifies the citations and computes confidence. Fixes are typed plans run with `/run` through the approval engine. `--demo` needs no model.
- Prometheus metrics from the agent (`metrics_listen`, off by default), including self-monitoring counters; hand-written, no new dependency.

### Security

- Reading well-known secret files now needs approval.
- Secrets in commands and error text are masked before they reach the audit log.
- Text from the machine is stripped of terminal escape codes in `status` and `doctor` output.
- Cancelling or timing out a command now kills its whole process group, not just the first process.

### Fixed

- The audit log no longer becomes unusable after a crash in the middle of a write: the unfinished entry is saved, removed and noted.
- `audit verify`, `Open` and the history view no longer mistake another process's write in progress for damage.
