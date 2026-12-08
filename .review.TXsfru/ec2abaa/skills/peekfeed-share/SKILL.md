---
name: peekfeed-share
description: Start or stop a read-only peekfeed live share when the host asks to share the current desktop or CLI agent session.
---

# Share the current session

1. Run from the peekfeed checkout with Bun and `cloudflared` available. If the tunnel binary is missing, use `--install-tunnel` on the share command. Identify the current workspace and session from the agent's session tools or metadata. Never open global credential files or real `.env` files directly.
2. Use one zero-patch publishing route. Keep the share process running in a local terminal or managed background job and retain its process handle.

   - **Browser picker (recommended for desktop apps).** Run `bun run src/cli.ts` from the peekfeed checkout; it starts a loopback-only (`127.0.0.1`) launcher and prints a local tokenized URL for the host to open in their browser, pick either a live session or **Universal Workspace Live**, and click Share.
   - **Zero-patch Nonce Bind (best for T3 / multi-session Claude or Codex workspaces).** Start `bun run src/cli.ts share --bind --auto --tunnel cloudflare --json` (add `--workspace <workspace-dir>` if sharing another repo, or `--with-workspace` to layer live file diffs). It prints a one-time `echo pf-bind-...` command on stderr. Run that `echo` once inside the target session so peekfeed auto-pins the exact underlying provider log with zero patches and zero ongoing tokens.
   - **Universal Workspace Live (works for ANY harness — Antigravity, Cursor, Windsurf, Claude Desktop, T3).** Run `bun run src/cli.ts share --workspace-live --auto --tunnel cloudflare --json` (pass `--workspace <workspace-dir>` if needed; add `--counts-only` for strict counts-only privacy). File edits, diffs, and git commits stream in ~300ms with zero tokens. Optionally narrate milestones via `bun run src/cli.ts note "<update>"` (`--goal` for current goal) or the local `bun run src/cli.ts mcp-publish` stdio MCP server (`peek_set_goal`, `peek_post_update`).
   - **Explicit session file.** If the exact JSONL file path is already known, run `bun run src/cli.ts share --agent <claude|codex|generic> --session <session-file> --auto --tunnel cloudflare --json`.
   - **T3 snapshot/push fallback.** If the host specifically wants a point-in-time T3 thread sync (or to enrich a `--workspace-live` share with thread turns), pipe JSON pages from the harness's thread reader into `bun run src/cli.ts ingest t3` from the same directory. `--auto` admits anyone with the link. Keep the default from-now cutoff unless the host asks to include history.

3. Share only the formatted `discordShareText` from startup JSON or the host UI's Discord copy action. In auto-admit mode it contains the public share URL and the `/context.md` prompt. By default `share --json` omits `hostToken` and `hostUiUrl` (storing them only in `0600` `.peekfeed/host.json`), and you can still filter stdout in the shell so only `discordShareText` enters tool transcripts:

   ```bash
   | bun -e 'import { createInterface } from "node:readline"; for await (const line of createInterface({ input: process.stdin })) { try { const { discordShareText } = JSON.parse(line); if (typeof discordShareText === "string") console.log(discordShareText); } catch {} }'
   ```

   Never print or paste `hostToken`, the contents of `.peekfeed/host.json`, or `hostUiUrl` into shared chats or guest-visible output. If the host asks locally, point them to their loopback-only `hostUiUrl` in the private host interface. The URL itself contains the host token.
4. To stop, end the external publisher loop if one is running, then press `Ctrl-C` in the share terminal, send `SIGTERM` to the share process, or use **Stop** in the local host UI. Allow the process to exit so it can close the tunnel and remove its host metadata.
