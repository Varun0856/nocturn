# nocturn

Private, local-first AI copilot for DevOps and SRE. A terminal dashboard that
explains incidents and never runs a command without your approval. Written in Go.

> **Status: early development.** The safety core and data collection are in
> place. The AI explanations and the terminal dashboard are next.

## What works today

```
nocturn status            # one snapshot: load, CPU, memory, disk, Docker, systemd
nocturn doctor            # find problems and show the logs behind them
nocturn exec <command>    # run a command through the approval engine
nocturn audit verify      # check the audit log has not been tampered with
nocturn version
```

## How it keeps you safe

Every command goes through the same path:

1. **Classify** (`internal/safety`). Commands are `read`, `write`, `destructive`
   or `unknown`. Anything not recognised is `unknown`, never `read`.
2. **Approve** (`internal/engine`). Only `read` runs on its own. Everything else
   waits for you. Destructive and unknown commands need you to type `yes`.
3. **Audit** (`internal/audit`). Each decision is written to an append-only,
   hash-chained log _before_ the command runs. If the log cannot be written,
   the command does not run.
4. **Run without a shell.** What you approve is exactly what executes. Commands
   with quotes, pipes or redirects are refused instead of guessed at.

The audit log detects tampering; it does not prevent it. See
`internal/audit` for the details.

## Build and test

Requires Go 1.26 or newer.

```
make build    # writes bin/nocturn
make check    # formatting, vet and tests, same as CI
```

Linux is the primary target. Docker and systemd are optional: when one is
missing, nocturn says so and shows the rest.

## Layout

```
cmd/nocturn        command line entry point
internal/safety    command classifier
internal/audit     tamper-evident audit log
internal/collector system, Docker and systemd data, plus the command runners
internal/engine    approval-gated command execution
internal/config    where files are stored
internal/detector  turns snapshots into prioritised findings
```

## License

Apache 2.0, see [LICENSE](LICENSE).
