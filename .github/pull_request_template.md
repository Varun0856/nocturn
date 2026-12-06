## What and why

## Checklist

- [ ] `make check` passes
- [ ] New behaviour has tests
- [ ] If this touches `internal/safety`, `internal/engine`, `internal/audit` or `internal/redact`: I added test cases for the new situation, and `make fuzz` finds nothing
- [ ] If a command can now run without approval, I explained why that is safe
- [ ] `CHANGELOG.md` is updated
