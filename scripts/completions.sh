#!/bin/sh
# Generates the files that the release packages ship alongside the binary:
# shell completions, and the systemd service for the agent.
set -e
rm -rf completions packaging
mkdir completions packaging
for shell in bash zsh fish; do
  go run ./cmd/nocturn completion "$shell" >"completions/nocturn.$shell"
done
go run ./cmd/nocturn agent unit >packaging/nocturn-agent.service
