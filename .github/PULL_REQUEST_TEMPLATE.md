## What and why

## Checklist
- [ ] Tests added or updated (detection changes: a positive case **and** a benign look-alike)
- [ ] `pytest` and `ruff check src tests scripts` pass
- [ ] No new runtime dependencies (or discussed in an issue first)
- [ ] Defaults stay safe: nothing new blocks traffic unless explicitly enabled
- [ ] No secrets can reach logs, the audit trail or socket responses
- [ ] `CHANGELOG.md` updated under "Unreleased"
