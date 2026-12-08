# peekfeed — Repository Guidelines

This is a standalone open-source project for harness-independent, read-only live sharing of AI coding agent and bot sessions.

## Rules

- Work only inside this repository. Never touch external personal repositories, global agent configs (`~/.gemini`, `~/.claude`, `~/.codex`), private memory stores, or user credential files.
- Never commit secrets, personal persona files, or local machine paths. Personal local agent rules belong in `.git/info/exclude` only.
- Test security and redaction thoroughly with synthetic dummy secrets only — never read or print real user `.env` or credential files.
- Keep runtime dependencies minimal (zero runtime dependencies by default) and document any runtime prerequisites clearly in `README.md`.
- See `docs/SPEC-v0.md` for the v0 specification, security boundaries, and milestones.
