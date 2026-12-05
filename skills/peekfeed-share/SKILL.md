---
name: peekfeed-share
description: Start or stop a read-only peekfeed live share when the host asks to share the current desktop or CLI agent session.
---

# Share the current session

1. Run from the peekfeed checkout with Bun and `cloudflared` available. If the tunnel binary is missing, use `--install-tunnel` on the share command. Identify the current workspace and session from the agent's session tools or metadata. Never open global credential files or real `.env` files directly.
2. Use one publishing route. Keep the share process running in a local terminal or managed background job and retain its process handle.

   - **Workspace session.** Prefer passing the exact current session file whenever known: `bun run src/cli.ts share --agent <claude|codex|generic> --session <session-file> --auto --tunnel cloudflare --json` (and `--workspace <workspace-dir>` if the session belongs to another workspace). If multiple sessions may exist in the same workspace and the exact file is unknown, open the **Browser picker** instead so the host can confirm which session to share rather than relying on newest-file auto-detection. Bare `bun run src/cli.ts share --auto --tunnel cloudflare --json` should only be used when there is a single unambiguous active session in the workspace. Confirm the source before starting. `--auto` admits anyone with the link. Keep the default from-now cutoff unless the host asks to include history.
   - **Browser picker.** Run `bun run src/cli.ts` from the peekfeed checkout; it starts a loopback-only (`127.0.0.1`) launcher and prints a local tokenized URL for the host to open in their browser, pick the current session, and click Share. If a non-interactive route is required, use the explicit session-file or T3 push route.
   - **T3 push.** Start `bun run src/cli.ts share --agent t3 --source ingest --auto --tunnel cloudflare --json`. Use the harness's thread reader to fetch pages from the current thread and pipe each JSON page to `bun run src/cli.ts ingest t3` from the same directory. Repeat as new pages arrive. The CLI loads its own local host metadata and posts to the loopback ingest endpoint. For other external publishers, use a supported JSONL feed or the generic host ingest API with normalized events.

3. Share only the formatted `discordShareText` from startup JSON or the host UI's Discord copy action. In auto-admit mode it contains the public share URL and the `/context.md` prompt. Keep the raw JSON out of tool transcripts by filtering stdout in the shell before it reaches the agent. For example, append this filter to the chosen JSON startup command:

   ```bash
   | bun -e 'import { createInterface } from "node:readline"; for await (const line of createInterface({ input: process.stdin })) { try { const { discordShareText } = JSON.parse(line); if (typeof discordShareText === "string") console.log(discordShareText); } catch {} }'
   ```

   Never print or paste `hostToken`, the contents of `.peekfeed/host.json`, or `hostUiUrl` into shared chats or guest-visible output. If the host asks locally, point them to their loopback-only `hostUiUrl` in the private host interface. The URL itself contains the host token.
4. To stop, end the external publisher loop if one is running, then press `Ctrl-C` in the share terminal, send `SIGTERM` to the share process, or use **Stop** in the local host UI. Allow the process to exit so it can close the tunnel and remove its host metadata.
