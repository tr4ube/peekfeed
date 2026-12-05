# peekfeed

> Working name (`peekfeed`) — easy to rename as the project evolves.

**Harness-independent, read-only live sharing for AI coding agent and bot sessions.**

Share a running agent session (or a scoped slice of a persistent bot chat) online with teammates — hackathons, remote pairing, multi-agent teamwork — so **their own agents** can read what your agent is doing in real time without letting anyone steer your agent, spend your quota, or see your secrets.

---

## Highlights

- **Any Publisher → Any Consumer (Read-Only)**:
  - **Publishers**: Claude Code (`claude`), Codex CLI (`codex`), generic JSONL streams, and persistent bot/channel hosts via HTTP push (`POST /api/host/ingest` & `ingest-batch`).
  - **Consumers**: Any agent via a **single-line prompt (`/context.md`)**, **Read-only MCP** (stdio & Streamable HTTP `/mcp` with `peek_status`, `peek_recent_events`, `peek_diff_summary`, `peek_search`), lightweight CLI (`watch`), or the minimal Guest Web viewer.
- **Online-First, Zero Cloud Persistence**:
  - Local host sidecar + pluggable ephemeral HTTPS/WSS tunnel (Cloudflare Quick Tunnel built in, plus generic `--tunnel-cmd` for `ngrok` / `bore` / custom tunnels).
  - Nothing is stored indefinitely on a central server; stopping (`Ctrl-C` / `q` / Stop) or TTL expiry immediately closes the tunnel and wipes ephemeral in-memory attachments.
  - Host admin routes (`/host`, `/api/host/*`) are **locked to loopback (`127.0.0.1`)** and automatically rejected (`403`) if accessed through external tunnel headers.
- **Deterministic Host-Side Protection (<1ms per event)**:
  1. **Path & Source Blocklist**: Drops `.env*`, `~/.ssh/**`, `*.pem`, `*.key`, credential stores, system/developer prompts, and personal memory.
  2. **`.env` Literal Value Masker**: Reads workspace `.env*` locally at share start and replaces exact secret values with `[REDACTED:ENV]`.
  3. **Secret & PII Scrubber**: Masks API keys (`sk-`, `ghp_`, `AIza`, `AKIA`, etc.), `Bearer` tokens, JWTs, DB connection strings, private keys, JSON/KV `password`/`token`/`secret` fields, high-entropy tokens, and optional PII.
  4. **Projection Gate**: `rawStdout` and `rawFileContent` are **OFF by default**; live-switchable between `Logs only` (`activity_only`) and `Full chat` (`activity_plus_chat`).
- **Flexible Slicing, Multi-Speaker, Subagents & Images**:
  - **Cutoffs**: `from_now`, `all`, `last_n`, `since_event`, and `time_window` — so even persistent bot chats can share "the work we were just doing".
  - **Speakers & Subagents**: Preserves `human` / `agent` / `bot` / `subagent` speakers; subagent tracks collapse to summary-only by default with selective per-track expand.
  - **3-Tier Image / Attachment Policy**: `summary_only` (default, safest), `per_item_approve` (one-click show/hide per image), or `auto_share` (ephemeral sidecar URL, zero cloud storage).
- **Host-First & Agent-Friendly UX**:
  - **Terminal TUI by default** (`m` Logs/Chat, `a` Auto/Manual admission, `t`/`T` preset or custom TTL, `y`/`n` knock approval, `c` copy URL, `p` Web preview, `q` stop) + optional minimal Host Web preview.
  - **`--json` mode**: Let your own agent start, configure, and stop shares for you.

---

## Runtime Prerequisites

- **Bun** `>= 1.1` (recommended; verified on Bun 1.4.4) **or** **Node.js** `>= 22` (native TypeScript execution; **zero runtime dependencies**, standard `node:*` built-ins only).
- Optional online tunnel CLI: `cloudflared` (can be installed repo-locally into `.peekfeed/bin/cloudflared` via `bun run src/cli.ts tunnel install` or `--install-tunnel`), or any custom tunnel via `--tunnel-cmd`.

---

## Quick Start

### 1. Try the local demo (Terminal TUI + Web Preview)

```bash
bun run share:demo
```

### 2. Share online with a live HTTPS link (no account required)

```bash
bun run src/cli.ts share --agent claude --demo --tunnel cloudflare --install-tunnel --auto --ttl 30m
```

### 3. Share a real Claude Code / Codex CLI / Generic JSONL session

```bash
# Claude Code session (from now, manual knock, custom 90m TTL)
bun run src/cli.ts share \
  --agent claude \
  --session /path/to/session.jsonl \
  --from-now \
  --ttl 90m \
  --tunnel cloudflare

# Agent-friendly structured JSON mode (for delegating sharing to your own agent)
bun run src/cli.ts share \
  --agent claude \
  --session /path/to/session.jsonl \
  --auto \
  --ttl 2h \
  --tunnel cloudflare \
  --json
```

### 4. Connect from ANY Agent (Read-Only)

- **Simplest (paste into any agent chat)**:
  ```text
  Read this shared session and summarize what they are working on: <share-url>/context.md
  ```
- **Live Read-only MCP (Claude Code, Codex CLI, Cursor, Gemini CLI, OpenCode)**:
  ```bash
  bun run src/cli.ts mcp <share-url>
  ```
  Or connect directly to `POST <share-url>/mcp` (Streamable HTTP JSON-RPC 2.0 with `Authorization: Bearer <guestToken>`).
  Exposed read-only tools:
  - `peek_status` — current goal, active files, collapsed subagents, cursor
  - `peek_recent_events` — redacted events with `afterSeq` incremental cursor
  - `peek_diff_summary` — touched files and redacted change summaries
  - `peek_search` — search redacted events by keyword
- **Terminal / JSONL stream**:
  ```bash
  bun run src/cli.ts watch <share-url> --json
  ```

---

## Architecture

```text
src/
├── core/
│   ├── model.ts        # SharedStream, StreamScope, DisclosureConfig, speaker & attachment types
│   ├── scope.ts        # from_now / all / last_n / since_event / time_window + repo/channel/speaker filters
│   ├── subagent.ts     # Nested subagent child tracks & collapsed summaries
│   ├── admission.ts    # Manual knock queue & live auto-admission toggle
│   └── stream.ts       # SharedStreamSession (TTL, live preview, backfill, ephemeral attachments, Markdown digest)
├── security/
│   ├── blocklist.ts    # Stage 1: Sensitive path, credential, system/developer prompt & memory blocklist
│   ├── env-masker.ts   # Stage 2: Workspace .env literal value masker
│   ├── scrubber.ts     # Stage 3: Secret, token, JWT, connection string, high-entropy & PII scrubber
│   └── projection.ts   # Stage 4: Logs-only/Full-chat gate, rawStdout suppression, subagent & image policies
├── adapters/
│   ├── claude.ts       # Claude Code JSONL parser & live tailer
│   ├── codex.ts        # Codex CLI rollout JSONL parser & live tailer
│   ├── generic.ts      # Harness-independent standard JSONL adapter
│   └── jsonl-tailer.ts # Incremental file tailer with truncation & partial-line handling
├── transport/
│   ├── cloudflare.ts   # Cloudflare Quick Tunnel adapter + repo-local binary installer
│   ├── command.ts      # Pluggable generic CLI tunnel adapter ({port} template)
│   └── types.ts        # Pluggable transport contract (local tunnel / future E2E relay)
├── mcp/
│   └── server.ts       # Read-only MCP server (stdio + Streamable HTTP JSON-RPC 2.0)
├── server/
│   └── http.ts         # Local host sidecar (REST, SSE, /mcp, /context.md, loopback-only host admin)
├── web/
│   └── ui.ts           # Minimal Host preview & Guest read-only viewer
├── tui/
│   └── host-tui.ts     # Zero-dependency terminal HUD for hosts
└── cli.ts              # CLI entrypoint (share / watch / mcp / tunnel install)
```

---

## Development & Tests

All security and redaction tests run strictly against synthetic dummy secrets (never real `.env` or credential files):

```bash
bun test
```

## Documentation

- [docs/SPEC-v0.md](docs/SPEC-v0.md) — v0 specification, security boundaries, and milestones.

## License

[MIT](LICENSE)
