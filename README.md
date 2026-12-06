# nocturn

Private, local-first AI copilot for DevOps and SRE. A terminal dashboard that
explains incidents and never runs a command without your approval. Written in Go.

> **Status: early development.** The safety core and data collection are in
> place. The AI explanations and the terminal dashboard are next.

## What works today

```
nocturn status            # one snapshot: load, CPU, memory, disk, Docker, systemd
nocturn doctor            # find problems and show the logs behind them
nocturn explain           # ask a local model what is wrong; run its suggestions with your approval
nocturn dashboard         # full-screen live view: e explain, 1-9 run a suggestion, q quit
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

## Using the AI

`nocturn explain` talks to a model on your own machine through
[Ollama](https://ollama.com). Nothing is sent to the cloud.

```
export NOCTURN_LLM_MODEL=<a model from `ollama list`>
nocturn explain
```

- Secrets in logs (passwords, tokens, keys, credentials in URLs) are masked
  before the model sees them. This is best effort, so check what you share.
- A server that is not on this machine is refused unless you set
  `NOCTURN_LLM_ALLOW_REMOTE=true`.
- Log text is treated as untrusted. The model's suggestions are only
  suggestions: running one goes through the same classify, approve and audit
  path as every other command.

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
internal/redact    masks secrets and control characters
internal/llm       talks to the language model (Ollama)
internal/advisor   builds prompts and checks the model's answers
internal/tui       the terminal dashboard (Bubble Tea)
```

## License

Apache 2.0, see [LICENSE](LICENSE).
