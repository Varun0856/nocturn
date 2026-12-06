# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com), and versions follow
[Semantic Versioning](https://semver.org). Until 1.0, minor versions may
change behaviour.

## [Unreleased]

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

### Security

- Reading well-known secret files now needs approval.
- Secrets in commands and error text are masked before they reach the audit log.
