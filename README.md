# peekfeed

[![CI](https://github.com/tr4ube/peekfeed/actions/workflows/ci.yml/badge.svg)](https://github.com/tr4ube/peekfeed/actions/workflows/ci.yml)

[English](README.md) | [日本語](README.ja.md)

> Working name (`peekfeed`) — easy to rename as the project evolves.

**Harness-independent, read-only live sharing for AI coding agent and bot sessions.**

Share a running agent session (or a scoped slice of a persistent bot chat) online with teammates — hackathons, remote pairing, multi-agent teamwork — so **their own agents** can read what your agent is doing in real time without letting anyone steer your agent, spend your quota, or see your secrets.

---

## Highlights

- **Any Consumer (Read-Only)** — Agents can read `/context.md`, connect through MCP (stdio or Streamable HTTP), or fetch `/api/stream/events`. People can follow along in the Guest Web viewer.
- **Pluggable Publisher** — Use common HTTP push or JSONL ingest. Thin adapters support Claude Code and Codex CLI session logs, generic JSONL, and T3 push or thread polling.
- **Online-First, Zero Cloud Persistence & Easy Sharing**:
  - Local host sidecar + pluggable ephemeral HTTPS/WSS tunnel (Cloudflare Quick Tunnel built in, plus generic `--tunnel-cmd` for custom tunnels).
  - Nothing is stored indefinitely on a central server; stopping (`Ctrl-C` / `q` / Stop) or TTL expiry immediately closes the tunnel and wipes ephemeral in-memory attachments.
  - **Loopback-Only Host Admin Lockdown**: Host admin routes (`/host`, `/api/host/*`) are strictly bound to loopback (`127.0.0.1`) and automatically rejected (`403`) if reached through external tunnel headers.
  - **1-Click Discord Share & Privacy-Safe OGP Cards**: Copy ready-to-paste Discord share snippets in one click, backed by privacy-safe Open Graph preview cards that never leak live transcript contents or secrets into link unfurls.
- **4-Stage Deterministic Host-Side Redaction (<5ms target for typical events)**:
  1. **Path & Source Blocklist**: Drops `.env*`, `~/.ssh/**`, `*.pem`, `*.key`, credential stores, system/developer prompts, and personal memory.
  2. **`.env` Literal Value Masker**: Reads workspace `.env*` locally at share start and replaces exact secret values with `[REDACTED:ENV]`.
  3. **Secret, Local Path & PII Scrubber**: Masks API keys (`sk-`, `ghp_`, `AIza`, `AKIA`, etc.), `Bearer` tokens, JWTs, DB connection strings, private keys, JSON/KV `password`/`token`/`secret` fields, high-entropy tokens, **automatic local home path redaction**, and optional PII.
  4. **Projection Gate**: `rawStdout` and `rawFileContent` are **OFF by default**. The server enforces the host’s disclosure ceiling.
- **Bot-Style Slicing, Multi-Speaker, Subagents & Images**:
  - **History Slicing (Cutoffs)**: `from_now`, `all`, `last_n`, `since_event`, and `time_window` — so even persistent bot chats can share just "the work we were just doing".
  - **Multi-Speaker & Selective Subagent Expand**: Preserves `human` / `agent` / `bot` / `subagent` speakers; subagent tracks collapse to summary-only by default with selective per-track expand.
  - **3-Tier Image / Attachment Policy**: `summary_only` (default, safest), `per_item_approve` (one-click show/hide per image), or `auto_share` (ephemeral sidecar URL, zero cloud storage).
- **Host-First & Agent-Friendly UX**:
  - **Terminal TUI by default** (`l` disclosure ceiling, `a` Auto/Manual admission, `t`/`T` preset or custom TTL, `y`/`n` knock approval, `d` copy Discord share message, `c` copy URL, `p` Web preview, `q` stop) + optional minimal Host Web preview.
  - **`--json` mode**: Let your own agent start, configure, and stop shares for you.

---

## Runtime Prerequisites

- **Bun** `>= 1.1` (recommended) **or** **Node.js** `>= 22` (native TypeScript execution; **zero runtime dependencies**, standard `node:*` built-ins only).
- Optional online tunnel CLI: `cloudflared` (can be installed repo-locally into `.peekfeed/bin/cloudflared` via `bun run src/cli.ts tunnel install` or `--install-tunnel`), or any custom tunnel via `--tunnel-cmd`.
- Optional T3 thread polling (`--agent t3 --source poll`): requires `T3_ACP_MCP_NODE` (and optional `T3_ACP_MCP_ENTRYPOINT`) pointing to the T3 ACP runtime executable.

---

## 5-Second Start (Zero Patches Required)

- **One-click Browser Session Picker** — Run `bun run src/cli.ts` (zero args!) to start the local `127.0.0.1` picker server and print its local tokenized URL. Open it in your browser, click **Universal Workspace Live** (works on T3 Code, Antigravity, Cursor, Windsurf, or any editor in ~300ms with zero patches) or pick a Claude/Codex session, and copy the Discord share text in 1 click.
- **Zero-patch Nonce Bind (`--bind`)** — Run `bun run src/cli.ts share --bind --auto --tunnel cloudflare` and let your agent run the printed `echo pf-bind-...` once to auto-pin its exact underlying session log (zero ongoing LLM tokens).
- **Universal Workspace Live (`--workspace-live`)** — Run `bun run src/cli.ts share --workspace-live --auto --tunnel cloudflare` to live-stream redacted file edits, diffs, and git commits from *any* harness; add `bun run src/cli.ts note "..."` (`--goal`) or `bun run src/cli.ts mcp-publish` for lightweight goal/status narration.
- **Agent-assisted sharing (Desktop App & CLI)** — Point your desktop or CLI agent at [the peekfeed sharing skill](skills/peekfeed-share/SKILL.md) (or paste this repo URL) and say “share this session with peekfeed.”

## Quick Start

### 1. Try the local demo (Terminal TUI + Web Preview)

```bash
bun run share:demo
```

### 2. Share online with a live HTTPS link (Cloudflare Quick Tunnel, no account required)

```bash
bun run src/cli.ts share --agent claude --demo --tunnel cloudflare --install-tunnel --auto --ttl 30m
```

### 3. Share a real Claude Code / Codex CLI / Generic JSONL session

```bash
# Claude Code session (from now, manual knock, custom 90m TTL)
bun run src/cli.ts share \
  --agent claude \
  --session session.jsonl \
  --from-now \
  --ttl 90m \
  --tunnel cloudflare

# Agent-friendly structured JSON mode (for delegating sharing to your own agent)
bun run src/cli.ts share \
  --agent claude \
  --session session.jsonl \
  --auto \
  --ttl 2h \
  --tunnel cloudflare \
  --json
```

### 4. Share a live T3 thread (Real-time polling bridge)

```bash
bun run src/cli.ts share \
  --agent t3 \
  --thread "$THREAD_ID" \
  --from-now \
  --tunnel cloudflare
```

### 5. Push T3 events from an external reader

Start the share in one terminal. In a second terminal in the same directory, send each T3 thread page as it arrives.

```bash
# Host terminal
bun run src/cli.ts share --agent t3 --source ingest --auto --tunnel cloudflare --json
# Publisher terminal
bun run src/cli.ts ingest t3 --file thread-page.json
```

`ingest t3` also accepts JSON from stdin. It reads local host metadata and sends the page to `POST /api/host/ingest/t3`, a loopback-only endpoint requiring host authentication. Keep the startup JSON and `.peekfeed/host.json` private. Generic publishers can send a normalized event or an `events` array to `POST /api/host/ingest`.

### 6. Connect from ANY Agent (Read-Only)

- **Simplest (paste into any agent chat)**:
  ```text
  Read this shared session and summarize what they are working on: <share-url>/context.md
  ```
- **Live Read-only MCP**:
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
- **HTTP long-poll for sub-second updates** — Request `GET /api/stream/events?afterSeq=<cursor>&waitMs=500` with guest access. Available events return immediately. When caught up, the request waits for new events or the timeout. Use the returned `nextCursor` for the next request. The server caps `waitMs` at 25 seconds.

---

## Disclosure Ceiling & Guest Web Viewer

The host sets the disclosure ceiling with `--level all|chat_only|activity`, TUI `[l]`, or the Host Web UI.

| Mode | `--level` value | Internal setting |
| --- | --- | --- |
| All (default) | `all` | `activity_plus_chat` |
| Chat only | `chat_only` | `chat_only` |
| Logs only | `activity` | `activity_only` |

`chat` remains an alias for `all` (`activity_plus_chat`).

With **All**, guests can freely switch between **All / Chat only / Logs only** in their browser. Agents receive the full host-allowed stream through MCP and `/api/stream/events`, plus a latest-40 snapshot digest at `/context.md`. With **Chat only** or **Logs only**, the server enforces the ceiling across the Web UI, `/context.md`, search, file and subagent summaries, and live SSE updates.

- Zero-dependency, XSS-safe Markdown rendering with headings, copyable code blocks, tables, lists, and safe `http(s)` links, plus color-coded unified diff previews.
- Collapsible tool-call bursts, live keyword search, clickable active-file filter chips, and detailed subagent cards.
- Scroll-aware auto-follow with a jump-to-unread button, plus one-click **Copy for your Agent** in the Guest UI.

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
│   ├── scrubber.ts     # Stage 3: Secret, local path, JWT, connection string, high-entropy & PII scrubber
│   └── projection.ts   # Stage 4: three-mode disclosure ceiling, rawStdout suppression, subagent & image policies
├── adapters/
│   ├── claude.ts       # Claude Code JSONL parser & live tailer
│   ├── codex.ts        # Codex CLI rollout JSONL parser & live tailer
│   ├── generic.ts      # Harness-independent standard JSONL adapter
│   ├── jsonl-tailer.ts # Incremental file tailer with truncation & partial-line handling
│   └── live-sync.ts    # Cursor-based real-time polling bridge (T3 thread / live source sync)
├── transport/
│   ├── cloudflare.ts   # Cloudflare Quick Tunnel adapter + repo-local binary installer
│   ├── command.ts      # Pluggable generic CLI tunnel adapter ({port} template)
│   └── types.ts        # Pluggable transport contract (local tunnel / future E2E relay)
├── mcp/
│   └── server.ts       # Read-only MCP server (stdio + Streamable HTTP JSON-RPC 2.0)
├── server/
│   └── http.ts         # Local host sidecar (REST, SSE, /mcp, /context.md, privacy-safe OGP, loopback-only host admin)
├── web/
│   ├── discord.ts      # 1-click Discord share formatter & privacy-safe Open Graph card builder
│   ├── markdown.ts     # Zero-dependency Markdown and unified diff renderer
│   └── ui.ts           # Minimal Host preview (with 1-click Discord share) & Guest read-only viewer
├── tui/
│   └── host-tui.ts     # Zero-dependency terminal HUD for hosts
└── cli.ts              # CLI entrypoint (share / ingest t3 / watch / mcp / tunnel install)
```

---

## Development & Tests

GitHub Actions CI runs Bun tests and a bundle build, plus native TypeScript smoke checks for exports and CLI help on Node.js 24, on pushes to main and pull requests.

All security and redaction tests run strictly against synthetic dummy secrets (never real `.env` or credential files):

```bash
bun test
```

## Documentation

- [docs/SPEC-v0.md](docs/SPEC-v0.md) — v0 specification, security boundaries, and milestones.

## License

[MIT](LICENSE)
