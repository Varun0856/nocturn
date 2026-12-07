# Architecture and threat model

## How a command flows

```
machine ──► collectors ──► detector ──► findings
 (logs,        (read-only,                 │
  docker,       SafeRunner)                ▼
  systemd)                        redact + fence ──► local model
                                                          │
 person ◄── dashboard / CLI ◄── advisor (parse, clean) ◄──┘
   │
   │ chooses a suggestion, or types a command
   ▼
 engine:  classify ─► approve ─► audit (fsync) ─► run (no shell) ─► audit
```

## Packages

| Package                            | Job                                                                                                 |
| ---------------------------------- | --------------------------------------------------------------------------------------------------- |
| `internal/safety`                  | Classifies a command as read, write, destructive or unknown. Unknown is the default.                |
| `internal/engine`                  | The only place that runs anything not plainly read-only. Enforces classify → approve → audit → run. |
| `internal/audit`                   | Append-only, hash-chained log, safe across processes (file lock).                                   |
| `internal/collector`               | Reads system, Docker and systemd state. Its runner refuses anything not read-only.                  |
| `internal/detector`                | Turns a snapshot into findings with plain rules.                                                    |
| `internal/redact`                  | Masks secrets and strips control characters.                                                        |
| `internal/llm`, `internal/advisor` | Talks to a local model; treats everything it receives and returns as untrusted.                     |
| `internal/tui`, `cmd/nocturn`      | The dashboard and the command line.                                                                 |

## Trust boundaries

1. **Text from the machine** (logs, container names, unit descriptions) is
   untrusted. Anyone who can make a program print something controls it.
2. **Text from the model** is untrusted. It may be wrong, or steered by text
   in a log.
3. **The person at the keyboard** is the only one who can approve a change.
4. **Files in your home directory** are as trustworthy as your account.

## Threats and what we do about them

| Threat                                            | Mitigation                                                                                                                                                                                                                           |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| A log line tells the model to run something       | Logs are fenced and labelled as data; fence markers are stripped from them; the model's output is only ever a suggestion.                                                                                                            |
| The model suggests a harmful command              | Every command is re-classified by our own code, shell syntax is dropped, and anything not read-only needs approval.                                                                                                                  |
| A command that does not do what it looks like     | No shell is ever started, so what is approved is what runs. Quotes, pipes and redirects are refused. Control and right-to-left override characters are stripped from suggestions. The approval box shows the whole command, wrapped. |
| A "read" command that leaks a secret              | Reading well-known secret files (`/etc/shadow`, `.ssh`, `.env`, `*.pem`, ...) needs approval.                                                                                                                                        |
| Secrets sent to the model                         | Secrets are masked before prompts are built, and before logs are cut. Only a local server is accepted unless the person opts in.                                                                                                     |
| Secrets stored in the audit log                   | Commands and error text are masked before they are written.                                                                                                                                                                          |
| Audit log edited after the fact                   | Each entry holds the hash of the one before; `nocturn audit verify` finds edits and removals in the middle of the log.                                                                                                               |
| Two processes corrupt the log                     | Writes take a file lock and re-read the real last hash.                                                                                                                                                                              |
| Terminal escape codes in logs or names            | Stripped before anything is drawn.                                                                                                                                                                                                   |
| A redirect or remote model server                 | Redirects are not followed; non-loopback servers need `NOCTURN_LLM_ALLOW_REMOTE`.                                                                                                                                                    |
| A vulnerable dependency                           | `govulncheck` and Dependabot run in CI.                                                                                                                                                                                              |
| A command that hangs, or starts other programs    | Every command has a timeout and an output limit. Cancelling kills the whole process group, not only the first process.                                                                                                               |
| Power loss or a crash while writing the audit log | An unfinished last line is saved to `audit.jsonl.recovered`, removed, and noted in the log. Repair only happens while holding the file lock, so another process's write in progress is never mistaken for a crash.                   |
| Reading secrets in bulk                           | Recursive `grep` and raw devices (`/dev/sda`, `/dev/zero`, ...) need approval, as do well-known secret files.                                                                                                                        |

## Known limitations

- The classifier is an allow-list written by hand. It names paths a command
  mentions, but cannot see through symlinks, or a recursive search such as
  `grep -r x /home` that reaches a secret on its own.
- The audit log is tamper-evident, not tamper-proof. Removing the last lines
  of the log is not detected, and it is not rotated.
- Redaction recognises common secret shapes only.
- `docker inspect` prints container environment variables, including secrets
  passed to a container, and counts as read-only.
- Linux only. systemd and Docker are optional.
- Removing the final entries of the audit log is not detected, and the log is not rotated. Both are planned.
