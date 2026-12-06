# Security policy

nocturn sits between an AI model and a real machine, so security reports are
taken seriously.

## Supported versions

Until 1.0, only the latest release is supported.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private reporting instead:
**Security tab → Report a vulnerability**. Include the command or input that
triggers the problem, what you expected, and what happened.

You can expect an acknowledgement within a week. This is a small project, so
that is a best-effort target, not a contract.

## What counts as a vulnerability

- A command that runs without the approval it should need (a classifier or
  approval bypass).
- A command that does something different from what the approval prompt
  showed.
- Text from logs or the model that can run a command, hide one, or draw on the
  screen outside its place.
- Secrets reaching the model, the screen or the audit log when they should
  have been masked.
- A way to edit the audit log without `nocturn audit verify` noticing.
- Prompts being sent to a non-local server without the person asking for it.

## What does not

- Someone with write access to your home directory can rewrite the audit log
  completely. It detects edits; it does not prevent them. Ship the log
  elsewhere if you need more.
- A model giving poor advice. Suggestions are never run without approval.
- Secrets in a form the redaction patterns do not recognise. Redaction is a
  safety net, and the README says so.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full threat model and
known limitations.
