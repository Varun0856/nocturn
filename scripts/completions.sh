#!/bin/sh
# Generates the shell completion scripts that the release packages ship.
set -e
rm -rf completions
mkdir completions
for shell in bash zsh fish; do
  go run ./cmd/nocturn completion "$shell" >"completions/nocturn.$shell"
done
