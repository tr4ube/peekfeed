# peekfeed v0 Specification

Working name: `peekfeed` (standalone open-source repository; easy to rename later).

## 1. Locked Owner Decisions (2026-12-06)

1. **v0 Publishers**: **Claude Code** and **Codex CLI** (verified on real local sessions).
2. **v0 Consumers**: **Read-only MCP server** + **lightweight CLI** (so any agent can subscribe), plus a **minimal Web viewer** (especially so the host can preview exactly what teammates see and tune disclosure levels live).
3. **Network (Online-first)**: Do NOT require same LAN or Tailscale. Must work cleanly online for teammates without accounts/install friction.
   - v0 primary transport: local host sidecar + ephemeral HTTPS/WSS tunnel (e.g., Cloudflare Quick Tunnel / pluggable tunnel adapter), storing **nothing** indefinitely on a central cloud server.
   - Extension point: pluggable transport interface so a lightweight E2E-encrypted WebSocket relay can be added later without changing the stream protocol.
4. **Disclosure Level (Provisional default, tunable with live preview)**:
   - Provisional default: **Structured Live Activity** (current goal, touched files, summarized tool calls, redacted diff summary) **+ Redacted Conversation Text**.
   - **Raw shell stdout and full file read contents are OFF by default.**
   - Host preview UI must let the owner inspect the exact outgoing payload and switch between `activity_only` and `activity_plus_chat` live.
5. **Admission, Cutoff, and Lifetime**:
   - On share start, owner chooses **"from now on"** (default, safe) or **"all so far"** (with pre-share redaction preview).
   - **Knock approval**: opening a link/code sends a join request; host explicitly approves/denies before any events stream to that guest.
   - **TTL auto-expiry**: default 4 hours, plus immediate termination on stop (`Ctrl-C` / stop button).

## 2. Structural Requirements Built Into the Data Model from Day 1

### A. Scoped Streams & Flexible Cutoffs (for Bot-style / Long-lived Chats)
Do not hard-code the share unit to a raw 1:1 session ID or "from now only". Model every share as a `SharedStream` with an explicit `scope`:
- `kind: "session" | "project" | "topic" | "channel"` (v0 default: `"session"`)
- `cutoff`:
  - `{ mode: "from_now", sinceTs }`
  - `{ mode: "all" }`
  - `{ mode: "last_n", count }` (last N events/turns — lets Bot hosts share "the work we were just doing")
  - `{ mode: "since_event", eventId }` (slice from a chosen message/milestone forward)
  - `{ mode: "time_window", sinceTs, untilTs? }` (e.g. last 30m / 2h)
- `filter?: { repoPath?: string; branch?: string; topicTag?: string; channelId?: string; threadId?: string; speakers?: string[] }`
- `speaker?: { name: string; kind: "human" | "agent" | "bot" | "subagent"; id?: string }` on conversational events so multi-bot / human-bot dialogues preserve who said what.

### B. Subagent Child Tracks (Tree Structure & Per-Track Expand)
Coding agents and bots routinely spawn subagents. Represent subagents as child tracks attached to the parent `SharedStream`:
- `parentEventId` / `childId` / `title` / `status: "running" | "done" | "failed"`
- Default emission for subagents: **collapsed summary only** (task title, status, touched file paths, final summary).
- Host can opt in globally (`includeSubagentLogs`) OR expand specific subagent tracks (`expandedSubagentIds`) when that child's view is part of what the host wants to share.

### C. Images & Attachments Policy (Safe by Default, Zero Cloud Storage)
Images cannot be scrubbed reliably by regex, so outgoing attachments use a 3-level host-controlled policy (`attachmentPolicy`):
1. `summary_only` (default, safest): share filename, mime type, and redacted caption/summary only — never raw image bytes.
2. `per_item_approve`: host sees thumbnails in preview and one-click approves/revokes individual images.
3. `auto_share`: serve images ephemerally from the host sidecar (TTL-bound, immediately revoked on stop/expiry, zero external cloud storage; blocked secret paths still dropped).

### D. Host UX & Admission
- Zero-arg `peekfeed` opens the browser Shutter → Live Pill surface (`127.0.0.1` loopback-only); `peekfeed share` remains the terminal-first host surface.
- Host default surface (`share`): **terminal TUI** (with optional one-key Web preview), plus Agent-friendly `--json` CLI and Host Control API.
- Guest surface: single share link (live readable session + one-click "pass to my Agent" prompt via `/context.md` + Read-only MCP).
- Admission mode: switchable live between `manual` (knock approval) and `auto` (instant admission).
- TTL: presets (`30m` / `1h` / `4h`) plus custom freeform duration (e.g. `15m`, `90m`, `2h`).

## 3. Host-Side Protection & Redaction Pipeline (Deterministic, Low-Latency)

Every outgoing event passes through a host-local synchronous pipeline (<5ms target) before touching the network:

1. **Path & Source Blocklist**: Never emit contents/diffs for `.env*`, `~/.ssh/**`, `*.pem`, `*.key`, credential files, or user-configured deny patterns. Never emit system/developer prompts or personal memory stores.
2. **`.env` Literal Value Masker**: Discover values in workspace `.env*` files at share start and replace exact matches with `[REDACTED:ENV]` (documented honestly as a seatbelt, not a vault against re-encoding).
3. **Secret & PII Pattern/Entropy Scrubber**: Mask common API key prefixes (`sk-`, `ghp_`, `AIza`, `Bearer `, JWTs, connection strings, `password`/`token`/`secret` JSON fields) and obvious PII (emails/phone numbers when enabled).
4. **Projection Gate**: Drop raw stdout / raw file bodies unless the host explicitly switches disclosure mode.

## 4. Consumer Interfaces (Read-Only)

- **Read-only MCP Server** (`peekfeed mcp` or stdio/HTTP MCP):
  - Tools:
    - `peek_status` — current stream metadata, goal, active files, active subagents
    - `peek_recent_events` — latest N structured events (with cursor for incremental polling)
    - `peek_diff_summary` — redacted summary of files touched and changes so far
    - `peek_search` — search filtered events in the shared stream
- **Lightweight CLI**:
  - `peekfeed share --agent claude|codex [--from-now|--all] [--ttl 4h] [--level activity|chat]`
  - `peekfeed watch <share-url>` (live stream in terminal / JSONL)
  - `peekfeed mcp <share-url>` (expose a subscribed share to any MCP-compatible agent)
- **Minimal Web Viewer**:
  - Host view: live outgoing preview ("exact view guests see"), knock approval queue, disclosure level toggle, one-click Stop/Extend.
  - Guest view: clean live activity + subagent tree + redacted conversation view (after host approval).

## 5. v0 Milestones (Acceptance Bar)

1. **Core protocol + redaction engine** with thorough unit tests (including dummy `.env`, Bearer tokens, JSON `password` fields, raw stdout suppression, `from_now` cutoff, subagent collapse, knock admission & TTL expiry).
2. **Claude Code + Codex CLI local session adapters** verified against real local session files/formats on this host.
3. **Online sharing transport + host preview web UI + knock approval** working end-to-end.
4. **Read-only MCP server + CLI consumer** verified live: a second agent reads a running shared session and accurately answers "what is the other agent working on right now?" with zero secrets leaked.
