import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PathSourceBlocklist } from "../src/security/blocklist.ts";
import {
  EnvLiteralMasker,
  loadEnvLiteralsFromDirectory,
  parseEnvLiterals,
} from "../src/security/env-masker.ts";
import { RedactionPipeline } from "../src/security/projection.ts";
import { scrubSecretsAndPii } from "../src/security/scrubber.ts";
import { DEFAULT_DISCLOSURE_CONFIG, type RawAgentEvent } from "../src/core/model.ts";

describe("Stage 1: Path & Source Blocklist", () => {
  const blocklist = new PathSourceBlocklist({
    extraDenyPatterns: ["**/private-notes/**"],
  });

  test("blocks sensitive credential, key, env, ssh, memory, and global agent paths", () => {
    const blockedPaths = [
      ".env",
      "/repo/.env.local",
      "/repo/.env.production",
      "~/.ssh/id_ed25519",
      "/home/dummy/.ssh/config",
      "/repo/certs/server.pem",
      "/repo/certs/tls.key",
      "/repo/credentials.json",
      "/home/dummy/.aws/credentials",
      "/home/dummy/.claude/settings.json",
      "/home/dummy/.codex/auth.json",
      "/home/dummy/.gemini/config.json",
      "/repo/MEMORY.md",
      "/repo/memory/2026-12-06.md",
      "/repo/private-notes/diary.md",
    ];

    for (const p of blockedPaths) {
      expect(blocklist.isBlockedPath(p)).toBe(true);
    }

    const safePaths = [
      "/repo/src/index.ts",
      "/repo/docs/SPEC-v0.md",
      "/repo/package.json",
      "/repo/tests/redaction.test.ts",
    ];
    for (const p of safePaths) {
      expect(blocklist.isBlockedPath(p)).toBe(false);
    }
  });

  test("drops system/developer prompts and personal memory messages unconditionally", () => {
    const systemMsg: RawAgentEvent = {
      id: "m1",
      ts: 1,
      kind: "message",
      role: "system",
      text: "Internal system prompt",
    };
    const devMsg: RawAgentEvent = {
      id: "m2",
      ts: 2,
      kind: "message",
      role: "developer",
      text: "Developer policy",
    };
    const memMsg: RawAgentEvent = {
      id: "m3",
      ts: 3,
      kind: "message",
      role: "assistant",
      text: "Private memory recall",
      isMemory: true,
    };

    expect(blocklist.checkEvent(systemMsg)).toEqual({
      blocked: true,
      reason: "blocked_source",
    });
    expect(blocklist.checkEvent(devMsg)).toEqual({
      blocked: true,
      reason: "blocked_source",
    });
    expect(blocklist.checkEvent(memMsg)).toEqual({
      blocked: true,
      reason: "blocked_source",
    });
  });

  test("blocks internal agent handoff and IDE state files by default", () => {
    const pipeline = new RedactionPipeline();
    const blockedPaths = [
      "T3-CONTEXT.md",
      "handoffs/note.md",
      ".t3/userdata/x.png",
      "CLAUDE.local.md",
      "antigravity-acp/state.json",
      String.raw`C:\Users\carol\repo\.t3\userdata\x.png`,
    ];

    for (const filePath of blockedPaths) {
      expect(pipeline.project({
        id: "blocked",
        ts: 1,
        kind: "file_change",
        filePath,
        changeType: "modify",
      }, 1)).toEqual({ status: "dropped", reason: "blocked_path" });
    }
  });
});

describe("Stage 2: Synthetic dummy .env literal masker", () => {
  test("extracts and masks dummy .env secrets from a temporary workspace without touching common flags", () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-env-test-"));
    try {
      const dummySecret = "DUMMY_SUPER_SECRET_VALUE_987654";
      const dummyDbUrl = "postgres://demo_user:demo_pass_xyz@db.example.invalid:5432/demo";
      const dummyEnv = [
        "# synthetic test env",
        "NODE_ENV=development",
        "DEBUG=true",
        `MY_APP_SECRET="${dummySecret}"`,
        `export DATABASE_URL='${dummyDbUrl}'`,
        "SHORT_KEY=ab12",
      ].join("\n");

      writeFileSync(join(tempDir, ".env"), dummyEnv, "utf8");
      writeFileSync(join(tempDir, ".env.example"), "MY_APP_SECRET=EXAMPLE_PLACEHOLDER_NOT_REAL\n", "utf8");

      const literals = loadEnvLiteralsFromDirectory(tempDir);
      expect(literals).toContain(dummySecret);
      expect(literals).toContain(dummyDbUrl);
      expect(literals).toContain("ab12");
      expect(literals).not.toContain("development");
      expect(literals).not.toContain("true");
      expect(literals).not.toContain("EXAMPLE_PLACEHOLDER_NOT_REAL");

      const masker = new EnvLiteralMasker(literals);
      const masked = masker.mask(
        `Connecting with ${dummyDbUrl} and key ${dummySecret} in development mode`,
      );

      expect(masked.count).toBe(2);
      expect(masked.text).not.toContain(dummySecret);
      expect(masked.text).not.toContain(dummyDbUrl);
      expect(masked.text).toContain("[REDACTED:ENV]");
      expect(masked.text).toContain("development mode");
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("parseEnvLiterals handles inline comments and quoted values", () => {
    const parsed = parseEnvLiterals('API_TOKEN="dummy_token_abc123" # comment\nPORT=3000\n');
    expect(parsed).toEqual(["dummy_token_abc123"]);
  });

  test("parseEnvLiterals handles unquoted inline #comments across dotenv, python-dotenv, and shell semantics", () => {
    const parsed = parseEnvLiterals(
      [
        "TOKEN=dummy-value#comment",
        "QUOTED=\"dummy-value#kept\"",
        "SINGLE='dummy-value#kept'",
        "BACKTICK=`dummy-back#kept`",
        "SPACED_TOKEN = dummy-spaced   # trailing comment",
        "export EXPORTED_SECRET=dummy-exported#c",
        "export   PADDED_KEY=dummy-padded",
        "LEADING_HASH_TOKEN=#dummy-leading-hash # trailing comment",
        "EMPTY_TOKEN= #only-a-comment",
        "WS_TOKEN=\"        \"",
        "# FULL_LINE_TOKEN=dummy-commented-out",
        "   # INDENTED_TOKEN=dummy-indented-comment",
      ].join("\n"),
    );

    expect(parsed).toContain("dummy-value");
    expect(parsed).toContain("dummy-value#comment");
    expect(parsed).toContain("dummy-value#kept");
    expect(parsed).toContain("dummy-back#kept");
    expect(parsed).toContain("dummy-spaced");
    expect(parsed).toContain("dummy-exported");
    expect(parsed).toContain("dummy-exported#c");
    expect(parsed).toContain("dummy-padded");
    expect(parsed).toContain("#dummy-leading-hash");
    expect(parsed).not.toContain("only-a-comment");
    expect(parsed).not.toContain("#only-a-comment");
    expect(parsed.some((v) => v.includes("trailing comment"))).toBe(false);
    expect(parsed.some((v) => v.trim() === "")).toBe(false);
    expect(parsed.some((v) => v.includes("commented-out") || v.includes("indented-comment"))).toBe(false);

    // Matches Node's own parser for the shared cases.
    const nodeUtil = require("node:util") as { parseEnv?: (s: string) => Record<string, string> };
    if (typeof nodeUtil.parseEnv === "function") {
      const env = nodeUtil.parseEnv("TOKEN=dummy-value#comment\nQUOTED=\"dummy-value#kept\"\nSINGLE='dummy-value#kept'\n");
      expect(env.TOKEN).toBe("dummy-value");
      expect(env.QUOTED).toBe("dummy-value#kept");
      expect(env.SINGLE).toBe("dummy-value#kept");
    }

    // The masker catches strict-comment, python-dotenv embedded-#, and POSIX shell leading-# readings.
    const masker = new EnvLiteralMasker(parsed);
    const masked = masker.mask("app booted with token=dummy-value and quoted=dummy-value#kept");
    expect(masked.text).not.toContain("dummy-value");
    expect(masked.count).toBe(2);
    const maskedEmbedded = masker.mask("python-dotenv token=dummy-value#comment");
    expect(maskedEmbedded.text).toBe("python-dotenv token=[REDACTED:ENV]");
    expect(maskedEmbedded.count).toBe(1);
    const maskedLeading = masker.mask("shell token=#dummy-leading-hash");
    expect(maskedLeading.text).toBe("shell token=[REDACTED:ENV]");
    expect(maskedLeading.count).toBe(1);
  });

  test("parseEnvLiterals handles CRLF, multiline quotes, escapes and unclosed quotes", () => {
    const parsed = parseEnvLiterals(
      [
        "CRLF_TOKEN=dummy-crlf#c",
        "MULTI_KEY=\"-----BEGIN DUMMY KEY-----",
        "dummybody#notacomment",
        "-----END DUMMY KEY-----\"",
        "NEWLINE_SECRET=\"dummy-line1\\ndummy-line2\"",
        "RAW_SECRET='dummy-raw\\nstays'",
        "ESCAPED_SECRET=\"dummy-esc\\\"aped\" # c",
        "UNCLOSED_SECRET=\"dummy-unclosed#x",
        "AFTER_TOKEN=dummy-after",
      ].join("\r\n"),
    );

    expect(parsed).toContain("dummy-crlf");
    expect(parsed).toContain("-----BEGIN DUMMY KEY-----\ndummybody#notacomment\n-----END DUMMY KEY-----");
    // Both the on-disk form and the expanded form of a double-quoted \\n are masked.
    expect(parsed).toContain("dummy-line1\\ndummy-line2");
    expect(parsed).toContain("dummy-line1\ndummy-line2");
    // Single quotes do not expand escapes.
    expect(parsed).toContain("dummy-raw\\nstays");
    expect(parsed).not.toContain("dummy-raw\nstays");
    // Runtimes disagree on \" escapes (Node stops at the first quote; Bun/dotenv honour it): keep both readings.
    expect(parsed).toContain("dummy-esc\\");
    expect(parsed).toContain("dummy-esc\\\"aped");
    // Unclosed quote: rest of the line verbatim; the next assignment still parses.
    expect(parsed).toContain("\"dummy-unclosed#x");
    expect(parsed).toContain("dummy-after");
  });

  test("parseEnvLiterals does not let a malformed key swallow the next valid assignment", () => {
    const content = 'SOME BAD KEY="\nTOKEN=dummy-private-value\n# "\n';
    const parsed = parseEnvLiterals(content);
    // Bun / dotenv ignore the malformed line and load TOKEN; mask what they expose.
    expect(parsed).toContain("dummy-private-value");
    // Node's util.parseEnv keeps the multiline reading under the odd key: still masked too.
    expect(parsed).toContain("\nTOKEN=dummy-private-value\n# ");

    const masker = new EnvLiteralMasker(parsed);
    const masked = masker.mask("loaded token dummy-private-value from env");
    expect(masked.text).not.toContain("dummy-private-value");
    expect(masked.count).toBe(1);

    // Runtime parity check: whichever runtime runs the tests, its value is in the masked set.
    const nodeUtil = require("node:util") as { parseEnv?: (s: string) => Record<string, string> };
    if (typeof nodeUtil.parseEnv === "function") {
      for (const value of Object.values(nodeUtil.parseEnv(content))) {
        expect(parsed).toContain(value);
      }
    }

    // Other non-identifier keys behave the same way; valid keys still consume multiline values.
    const more = parseEnvLiterals(
      [
        'MY-PRIVATE-KEY="dummy-head',
        "API_SECRET=dummy-inner-secret",
        'dummy-tail"',
        'VALID_KEY="dummy-multi-a',
        "NOT_A_KEY=dummy-multi-b",
        '"',
      ].join("\n"),
    );
    expect(more).toContain("dummy-head\nAPI_SECRET=dummy-inner-secret\ndummy-tail");
    expect(more).toContain("dummy-inner-secret");
    expect(more).toContain("dummy-multi-a\nNOT_A_KEY=dummy-multi-b\n");
    expect(more).not.toContain("dummy-multi-b");
  });

  test("loadEnvLiteralsFromDirectory masks unquoted values with inline #comments", () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-env-comment-test-"));
    try {
      writeFileSync(
        join(tempDir, ".env"),
        "TOKEN=dummy-value#comment\nQUOTED=\"dummy-value#kept\"\nSINGLE='dummy-value#kept'\n",
        "utf8",
      );
      const literals = loadEnvLiteralsFromDirectory(tempDir);
      expect(literals).toEqual(["dummy-value#comment", "dummy-value#kept", "dummy-value"]);
      const masker = new EnvLiteralMasker(literals);
      const masked = masker.mask("process.env.TOKEN === 'dummy-value'");
      expect(masked.text).toBe("process.env.TOKEN === '[REDACTED:ENV]'");
      const maskedEmbedded = masker.mask("os.environ['TOKEN'] == 'dummy-value#comment'");
      expect(maskedEmbedded.text).toBe("os.environ['TOKEN'] == '[REDACTED:ENV]'");
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});

describe("Stage 3: Secret & PII pattern / entropy scrubber", () => {
  test("scrubs Bearer tokens, API keys, JWTs, connection strings, private keys, and JSON password fields", () => {
    const syntheticJwt =
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJkdW1teS11c2VyIn0.dummysignature1234567890";
    const syntheticApiKey = "sk-proj-DummyOpenAiKey1234567890abcd";
    const syntheticGhToken = "ghp_DummyGitHubToken1234567890abcdef";
    const syntheticGoogleKey = "AIzaSyDummyGoogleApiKey1234567890abcd";
    const syntheticBearer = "DummyBearerToken_xyz987654321";
    const syntheticHighEntropy = "k9QmX7vP2nL8rT4wZ6bY1cH5jF3dS0aE9uV";

    const sample = [
      `Authorization: Bearer ${syntheticBearer}`,
      `openai=${syntheticApiKey} github=${syntheticGhToken} gcp=${syntheticGoogleKey}`,
      `jwt=${syntheticJwt}`,
      `db=postgres://alice:DummyDbPass123@db.internal:5432/app`,
      `{"username": "alice", "password": "DummyJsonPassword!99", "refresh_token": "DummyRefresh999"}`,
      `-----BEGIN RSA PRIVATE KEY-----\nDUMMY_KEY_MATERIAL\n-----END RSA PRIVATE KEY-----`,
      `raw_blob=${syntheticHighEntropy}`,
    ].join("\n");

    const result = scrubSecretsAndPii(sample, { redactPii: true });

    expect(result.text).not.toContain(syntheticBearer);
    expect(result.text).not.toContain(syntheticApiKey);
    expect(result.text).not.toContain(syntheticGhToken);
    expect(result.text).not.toContain(syntheticGoogleKey);
    expect(result.text).not.toContain(syntheticJwt);
    expect(result.text).not.toContain("DummyDbPass123");
    expect(result.text).not.toContain("DummyJsonPassword!99");
    expect(result.text).not.toContain("DummyRefresh999");
    expect(result.text).not.toContain("DUMMY_KEY_MATERIAL");
    expect(result.text).not.toContain(syntheticHighEntropy);

    expect(result.text).toContain('"username": "alice"');
    expect(result.text).toContain('"password": "[REDACTED:SECRET]"');
    expect(result.text).toContain("Bearer [REDACTED:BEARER]");
    expect(result.categories).toContain("bearer_token");
    expect(result.categories).toContain("api_key");
    expect(result.categories).toContain("jwt");
    expect(result.categories).toContain("connection_string");
    expect(result.categories).toContain("secret_field");
    expect(result.categories).toContain("private_key");
    expect(result.categories).toContain("high_entropy");
  });

  test("scrubs PII when enabled without false-positiving ISO dates, UUIDs, or file paths", () => {
    const input =
      "Contact test.user@example.com or 090-1234-5678 on 2026-12-06 about src/security/scrubber.ts (id 550e8400-e29b-41d4-a716-446655440000)";

    const withPii = scrubSecretsAndPii(input, { redactPii: true });
    expect(withPii.text).not.toContain("test.user@example.com");
    expect(withPii.text).not.toContain("090-1234-5678");
    expect(withPii.text).toContain("[REDACTED:EMAIL]");
    expect(withPii.text).toContain("[REDACTED:PHONE]");
    expect(withPii.text).toContain("2026-12-06");
    expect(withPii.text).toContain("src/security/scrubber.ts");
    expect(withPii.text).toContain("550e8400-e29b-41d4-a716-446655440000");

    const withoutPii = scrubSecretsAndPii(input, { redactPii: false });
    expect(withoutPii.text).toContain("test.user@example.com");
    expect(withoutPii.text).toContain("090-1234-5678");
  });

  test.each([
    ["/home/alice/src/app/index.ts", "[REDACTED:HOME]/src/app/index.ts"],
    ["/Users/bob/project/a.ts", "[REDACTED:HOME]/project/a.ts"],
    [String.raw`C:\Users\carol\repo\b.ts`, "[REDACTED:HOME]/repo/b.ts"],
    ["C:/Users/carol/repo/b.ts", "[REDACTED:HOME]/repo/b.ts"],
    [String.raw`"C:\Users\Carol Smith\repo\b.ts"`, '"[REDACTED:HOME]/repo/b.ts"'],
    ["/home/alice", "[REDACTED:HOME]"],
    ["/Users/bob", "[REDACTED:HOME]"],
    [String.raw`C:\Users\carol`, "[REDACTED:HOME]"],
    ["[source](file:///home/alice/src/a.ts:3)", "[source]([REDACTED:HOME]/src/a.ts:3)"],
  ])("redacts a local home path in %s", (input, expected) => {
    expect(scrubSecretsAndPii(input, { redactPii: false })).toEqual({
      text: expected,
      count: 1,
      categories: ["local_path"],
    });
  });

  test("makes repeated workspace paths relative before masking other home paths", () => {
    const workspaceRoot = "/home/alice/repo.v2/";
    const input = "Read /home/alice/repo.v2/src/a.ts and /home/alice/repo.v2/tests/a.ts. " +
      "Compare /home/alice/repo.v20/src/a.ts with src/home/alice/src/a.ts.";
    expect(scrubSecretsAndPii(input, { workspaceRoot })).toEqual({
      text: "Read src/a.ts and tests/a.ts. " +
        "Compare [REDACTED:HOME]/repo.v20/src/a.ts with src/home/alice/src/a.ts.",
      count: 3,
      categories: ["local_path"],
    });
  });

  test("matches workspace roots with either separator and treats regex punctuation literally", () => {
    expect(scrubSecretsAndPii(
      String.raw`C:/Users/carol/repo.v2\src\a.ts C:/Users/carol/repoXv2/src/b.ts`,
      { workspaceRoot: String.raw`C:\Users\carol\repo.v2` },
    )).toEqual({
      text: "src/a.ts [REDACTED:HOME]/repoXv2/src/b.ts",
      count: 2,
      categories: ["local_path"],
    });
  });

  test("can disable local-path redaction, including workspace conversion", () => {
    const input = "/home/alice/repo/src/a.ts /Users/bob/src/b.ts src/security/scrubber.ts";
    expect(scrubSecretsAndPii(input, {
      workspaceRoot: "/home/alice/repo",
      redactLocalPaths: false,
    })).toEqual({ text: input, count: 0, categories: [] });
  });

  test("preserves home masking when the workspace contains home directories", () => {
    expect(scrubSecretsAndPii("/home/alice/src/a.ts", { workspaceRoot: "/home" })).toEqual({
      text: "[REDACTED:HOME]/src/a.ts",
      count: 1,
      categories: ["local_path"],
    });
  });

  test("sanitizes projected tool and file change paths and workspace paths in text", () => {
    const pipeline = new RedactionPipeline({ workspaceRoot: "/home/alice/repo" });
    const tool = pipeline.project({
      id: "tool",
      ts: 1,
      kind: "tool_call",
      toolName: "Read",
      summary: "Read /home/alice/repo/src/a.ts",
      filePath: "/Users/bob/project/a.ts",
    }, 1);
    const change = pipeline.project({
      id: "change",
      ts: 2,
      kind: "file_change",
      filePath: "/home/alice/repo/src/a.ts",
      changeType: "modify",
    }, 2);

    expect(tool).toMatchObject({
      status: "emitted",
      event: {
        kind: "activity",
        payload: { filePath: "[REDACTED:HOME]/project/a.ts", summary: "Read src/a.ts" },
        redactions: { count: 2, categories: ["local_path"] },
      },
    });
    expect(change).toMatchObject({
      status: "emitted",
      event: {
        kind: "file_change",
        payload: { filePath: "src/a.ts" },
        redactions: { count: 1, categories: ["local_path"] },
      },
    });
  });

  test("sanitizes clean subagent touched file paths and drops subagent events touching internal artifacts", () => {
    const pipeline = new RedactionPipeline({ workspaceRoot: "/home/alice/repo" });
    const cleanResult = pipeline.project({
      id: "subagent-clean",
      ts: 1,
      kind: "subagent_event",
      parentEventId: "tool",
      childId: "child",
      title: "Checked source files",
      status: "done",
      touchedFiles: [
        "/home/alice/repo/src/a.ts",
        String.raw`C:\Users\carol\repo\b.ts`,
        "src/c.ts",
      ],
    }, 1);

    expect(cleanResult).toMatchObject({
      status: "emitted",
      event: {
        kind: "subagent_summary",
        payload: { touchedFiles: ["src/a.ts", "[REDACTED:HOME]/repo/b.ts", "src/c.ts"] },
        redactions: { count: 2, categories: ["local_path"] },
      },
    });

    const blockedResult = pipeline.project({
      id: "subagent-blocked",
      ts: 2,
      kind: "subagent_event",
      parentEventId: "tool",
      childId: "child-2",
      title: "Checked handoff artifact",
      status: "done",
      touchedFiles: [
        "/home/alice/repo/src/a.ts",
        "/home/alice/repo/handoffs/note.md",
      ],
      rawToolLog: "synthetic internal handoff content",
    }, 2, { ...DEFAULT_DISCLOSURE_CONFIG, includeSubagentLogs: true });

    expect(blockedResult).toEqual({
      status: "dropped",
      reason: "blocked_path",
    });
  });

  test("runs full redaction pipeline synchronously well under 5ms per event", () => {
    const pipeline = new RedactionPipeline({
      envLiterals: ["DUMMY_ENV_LITERAL_SECRET_12345"],
      workspaceRoot: "/home/alice/repo",
    });
    const event: RawAgentEvent = {
      id: "perf-1",
      ts: 1_000,
      kind: "message",
      role: "assistant",
      text: "Updated /home/alice/repo/src/config.ts with DUMMY_ENV_LITERAL_SECRET_12345 " +
        "and Bearer DummyToken1234567890. Compared with /Users/bob/src/config.ts.",
    };

    const iterations = 100;
    const start = performance.now();
    for (let i = 0; i < iterations; i += 1) {
      const res = pipeline.project(event, i + 1);
      expect(res.status).toBe("emitted");
    }
    const avgMs = (performance.now() - start) / iterations;
    expect(avgMs).toBeLessThan(5);
  });

  test("enforces denied-directory precedence over env templates, blocks command artifact reads, and redacts secrets in filenames and quoted paths", () => {
    const blocklist = new PathSourceBlocklist({ allowEnvTemplates: true });
    expect(blocklist.isBlockedPath("/repo/.env.example")).toBe(false);
    expect(blocklist.isBlockedPath("/repo/handoffs/.env.example")).toBe(true);
    expect(blocklist.isBlockedPath("/repo/.t3/.env.example")).toBe(true);

    const cmdCheck = blocklist.checkEvent({
      id: "cmd-block",
      ts: 1,
      kind: "tool_call",
      toolName: "Bash",
      summary: "Inspect instructions",
      command: "cat CLAUDE.local.md",
    });
    expect(cmdCheck).toEqual({ blocked: true, reason: "blocked_path" });

    // Quoted POSIX home paths with spaces/apostrophes and bare workspace roots
    const quoted = scrubSecretsAndPii(
      `Read "/home/alice smith/repo/a.ts" and '/Users/o'neil/b.ts' in /srv/work/project`,
      { workspaceRoot: "/srv/work/project" },
    );
    expect(quoted.text).not.toContain("alice smith");
    expect(quoted.text).not.toContain("o'neil");
    expect(quoted.text).not.toContain("/srv/work/project");
    expect(quoted.text).toContain("[REDACTED:HOME]/repo/a.ts");

    // Secrets / env literals inside accepted filenames get fully redacted
    const pipeline = new RedactionPipeline({
      envLiterals: ["DUMMY_FILE_SECRET_77"],
    });
    const res = pipeline.project(
      {
        id: "f-secret",
        ts: 2,
        kind: "file_change",
        filePath: "reports/DUMMY_FILE_SECRET_77-owner@example.com.md",
        changeType: "create",
      },
      1,
    );
    expect(res.status).toBe("emitted");
    if (res.status === "emitted" && res.event.kind === "file_change") {
      expect(res.event.payload.filePath).not.toContain("DUMMY_FILE_SECRET_77");
      expect(res.event.payload.filePath).not.toContain("owner@example.com");
      expect(res.event.payload.filePath).toContain("[REDACTED:ENV]");
      expect(res.event.payload.filePath).toContain("[REDACTED:EMAIL]");
    }
  });

  test("allows project files under .t3/worktrees while still blocking internal .t3 metadata, traversal, and secrets", () => {
    const blocklist = new PathSourceBlocklist();
    expect(blocklist.isBlockedPath("/home/alice/.t3/worktrees/myrepo/feat-demo/src/app.ts")).toBe(false);
    expect(blocklist.isBlockedPath("/home/alice/.t3/userdata/providers/auth.json")).toBe(true);
    expect(blocklist.isBlockedPath("/home/alice/.t3/worktrees/myrepo/feat-demo/.env")).toBe(true);
    expect(blocklist.isBlockedPath("/home/alice/.t3/worktrees/myrepo/feat-demo/T3-CONTEXT.md")).toBe(true);
    expect(blocklist.isBlockedPath("/home/alice/.t3/worktrees/../userdata/providers/state.json")).toBe(true);
    expect(blocklist.isBlockedPath(".peekfeed/host.json")).toBe(true);
    expect(blocklist.isBlockedPath("/home/alice/repo/.peekfeed/host.json")).toBe(true);
  });

  test("redacts unterminated quoted secret values through end of line without leaking trailing words", () => {
    for (const input of [
      'password="alpha beta gamma',
      "password='alpha beta gamma",
      'db_password: "alpha beta gamma\nnext_key: visible',
    ]) {
      const res = scrubSecretsAndPii(input, { redactHighEntropy: false });
      expect(res.text).toContain("[REDACTED:SECRET]");
      for (const word of ["alpha", "beta", "gamma"]) {
        expect(res.text).not.toContain(word);
      }
    }
    // A following line is never consumed by the unterminated-quote branch.
    const multi = scrubSecretsAndPii('db_password: "alpha beta gamma\nnext_key: visible', {
      redactHighEntropy: false,
    });
    expect(multi.text).toBe('db_password: "[REDACTED:SECRET]\nnext_key: visible');
    // Properly closed quotes still keep surrounding text intact.
    const closed = scrubSecretsAndPii('password="alpha beta" mode=fast', { redactHighEntropy: false });
    expect(closed.text).toBe('password="[REDACTED:SECRET]" mode=fast');
  });

  test("redacts multiline quoted JSON secret values completely while still handling unterminated single-line truncation", () => {
    const twoLineLf = '{"username": "alice", "password": "synthetic-line-one\nsynthetic-line-two", "role": "guest"}';
    const resLf = scrubSecretsAndPii(twoLineLf, { redactHighEntropy: false });
    expect(resLf.text).toBe('{"username": "alice", "password": "[REDACTED:SECRET]", "role": "guest"}');
    expect(resLf.text).not.toContain("synthetic-line-one");
    expect(resLf.text).not.toContain("synthetic-line-two");
    expect(resLf.categories).toContain("secret_field");

    const twoLineCrlf = '{"api_key": "line-one-secret\r\nline-two-secret"}';
    const resCrlf = scrubSecretsAndPii(twoLineCrlf, { redactHighEntropy: false });
    expect(resCrlf.text).toBe('{"api_key": "[REDACTED:SECRET]"}');
    expect(resCrlf.text).not.toContain("line-one-secret");
    expect(resCrlf.text).not.toContain("line-two-secret");

    const escapedMultiline = '{"client_secret": "part \\"quoted\\"\\\npart-two-secret"}';
    const resEscaped = scrubSecretsAndPii(escapedMultiline, { redactHighEntropy: false });
    expect(resEscaped.text).toBe('{"client_secret": "[REDACTED:SECRET]"}');
    expect(resEscaped.text).not.toContain("part-two-secret");

    // Unterminated truncated single-line JSON secret still redacts cleanly without leaking.
    const truncated = scrubSecretsAndPii('{"token":"synthetic-truncated-secret', { redactHighEntropy: false });
    expect(truncated.text).toBe('{"token":"[REDACTED:SECRET]');
    expect(truncated.text).not.toContain("synthetic-truncated-secret");

    // Unterminated JSON secret reaching EOF fails closed across trailing lines so truncated
    // multiline secret values never expose subsequent lines to guests.
    const truncatedFollowed = scrubSecretsAndPii(
      '{"token":"synthetic-truncated-secret\nnext_key: visible',
      { redactHighEntropy: false },
    );
    expect(truncatedFollowed.text).toBe('{"token":"[REDACTED:SECRET]');
    expect(truncatedFollowed.text).not.toContain("synthetic-truncated-secret");
    expect(truncatedFollowed.text).not.toContain("next_key: visible");

    // Truncated multiline JSON secrets without a closing quote redact through EOF (LF, CRLF,
    // empty first line, escaped newlines/quotes, and stray quotes) and stay idempotent.
    const truncatedMultilineCases = [
      '{"password": "synthetic-line1-secret\nsynthetic-line2-secret\nsynthetic-line3-secret',
      '{"api_key": "synthetic-crlf-one\r\nsynthetic-crlf-two\r\nsynthetic-crlf-three',
      '{"password": "\nsynthetic-empty-first-line2\nsynthetic-empty-first-line3',
      '{"client_secret": "line1 \\"inner\\"\\\nsynthetic-escaped-line2\nsynthetic-escaped-line3',
      '{"password": "line1-stray\nline2 "quoted" tail\nsynthetic-stray-line3',
    ];
    for (const input of truncatedMultilineCases) {
      const scrubbed = scrubSecretsAndPii(input, { redactHighEntropy: false });
      expect(scrubbed.text).toMatch(/^\{".+?": "\[REDACTED:SECRET\]$/);
      expect(scrubbed.text).not.toContain("synthetic-");
      expect(scrubbed.count).toBe(1);
      expect(scrubSecretsAndPii(scrubbed.text, { redactHighEntropy: false })).toEqual({
        text: scrubbed.text,
        count: 0,
        categories: [],
      });
    }

    // Truncated multi-line secret followed by a new JSON object, JSON key, or KV secret line
    // redacts ALL preceding secret lines while still scanning/preserving the next field boundary.
    const multiLineBeforeJsonObj = scrubSecretsAndPii(
      '{"password": "ml-secret-1\nml-secret-2\n{"token": "ml-secret-3"}',
      { redactHighEntropy: false },
    );
    expect(multiLineBeforeJsonObj.text).toBe(
      '{"password": "[REDACTED:SECRET]\n{"token": "[REDACTED:SECRET]"}',
    );
    expect(multiLineBeforeJsonObj.text).not.toContain("ml-secret-");
    expect(multiLineBeforeJsonObj.count).toBe(2);

    const multiLineBeforeVisibleKey = scrubSecretsAndPii(
      '{"password": "ml-secret-1\nml-secret-2\n  "username": "alice"}',
      { redactHighEntropy: false },
    );
    expect(multiLineBeforeVisibleKey.text).toBe(
      '{"password": "[REDACTED:SECRET]\n  "username": "alice"}',
    );
    expect(multiLineBeforeVisibleKey.text).not.toContain("ml-secret-");

    const multiLineWithInlinePrefixBeforeKey = scrubSecretsAndPii(
      '{"password": "ml-secret-1\nml-secret-2 "token": "ml-secret-3"}',
      { redactHighEntropy: false },
    );
    expect(multiLineWithInlinePrefixBeforeKey.text).not.toContain("ml-secret-1");
    expect(multiLineWithInlinePrefixBeforeKey.text).not.toContain("ml-secret-2");
    expect(multiLineWithInlinePrefixBeforeKey.text).not.toContain("ml-secret-3");

    const multiLineBeforeKvSecret = scrubSecretsAndPii(
      '{"password": "ml-secret-1\nml-secret-2\ntoken="ml-kv-secret"',
      { redactHighEntropy: false },
    );
    expect(multiLineBeforeKvSecret.text).toBe(
      '{"password": "[REDACTED:SECRET]\ntoken="[REDACTED:SECRET]"',
    );
    expect(multiLineBeforeKvSecret.text).not.toContain("ml-secret-");
    expect(multiLineBeforeKvSecret.text).not.toContain("ml-kv-secret");

    // Unterminated JSON password on line 1 followed by a separate JSON object with token on line 2
    // must redact BOTH secrets without consuming the opening quote of `"token"`.
    const truncatedBeforeJsonObj = scrubSecretsAndPii(
      '{"password": "truncated-pass\n{"token": "synthetic-secret-val"}',
      { redactHighEntropy: false },
    );
    expect(truncatedBeforeJsonObj.text).toBe(
      '{"password": "[REDACTED:SECRET]\n{"token": "[REDACTED:SECRET]"}',
    );
    expect(truncatedBeforeJsonObj.text).not.toContain("truncated-pass");
    expect(truncatedBeforeJsonObj.text).not.toContain("synthetic-secret-val");
    expect(truncatedBeforeJsonObj.count).toBe(2);
    expect(scrubSecretsAndPii(truncatedBeforeJsonObj.text, { redactHighEntropy: false })).toEqual({
      text: truncatedBeforeJsonObj.text,
      count: 0,
      categories: [],
    });

    // Unterminated `"password": "part1` on line 1 followed by `"token": "part2"` on line 2 (LF and CRLF).
    const truncatedBeforeJsonKey = scrubSecretsAndPii(
      '"password": "part1\n"token": "part2"',
      { redactHighEntropy: false },
    );
    expect(truncatedBeforeJsonKey.text).toBe('"password": "[REDACTED:SECRET]\n"token": "[REDACTED:SECRET]"');
    expect(truncatedBeforeJsonKey.text).not.toContain("part1");
    expect(truncatedBeforeJsonKey.text).not.toContain("part2");

    const truncatedBeforeJsonKeyCrlf = scrubSecretsAndPii(
      '{"password": "truncated-crlf\r\n  "token": "synthetic-crlf-val"}',
      { redactHighEntropy: false },
    );
    expect(truncatedBeforeJsonKeyCrlf.text).toBe(
      '{"password": "[REDACTED:SECRET]\r\n  "token": "[REDACTED:SECRET]"}',
    );
    expect(truncatedBeforeJsonKeyCrlf.text).not.toContain("truncated-crlf");
    expect(truncatedBeforeJsonKeyCrlf.text).not.toContain("synthetic-crlf-val");

    // Unterminated JSON secret on line 1 followed by a quoted KV secret on line 2 must redact both.
    const truncatedBeforeKv = scrubSecretsAndPii(
      '{"password": "truncated-pass\ntoken="synthetic-kv-val"',
      { redactHighEntropy: false },
    );
    expect(truncatedBeforeKv.text).toBe('{"password": "[REDACTED:SECRET]\ntoken="[REDACTED:SECRET]"');
    expect(truncatedBeforeKv.text).not.toContain("truncated-pass");
    expect(truncatedBeforeKv.text).not.toContain("synthetic-kv-val");

    // Single-line truncated JSON secret before another JSON key on the same line redacts both,
    // even when the second field uses single quotes (handled by scrubKvSecretFields).
    const truncatedSameLine = scrubSecretsAndPii(
      '{"password": "truncated-same, "token": "same-line-secret"}',
      { redactHighEntropy: false },
    );
    expect(truncatedSameLine.text).not.toContain("truncated-same");
    expect(truncatedSameLine.text).not.toContain("same-line-secret");

    const truncatedSameLineMixedQuote = scrubSecretsAndPii(
      `{"password": "truncated-same, "token": 'single-quoted-secret'}`,
      { redactHighEntropy: false },
    );
    expect(truncatedSameLineMixedQuote.text).not.toContain("truncated-same");
    expect(truncatedSameLineMixedQuote.text).not.toContain("single-quoted-secret");
    expect(truncatedSameLineMixedQuote.count).toBe(2);

    // Indented quoted YAML/JSON keys and comma-prefixed KV values after an unterminated quoted
    // secret must never have their opening quote consumed by YAML multiline continuation scanning.
    const yamlSingleBeforeIndentedKey = scrubSecretsAndPii(
      "password: 'unclosed_secret\n  'token': 'indented-single-secret'",
      { redactHighEntropy: false },
    );
    expect(yamlSingleBeforeIndentedKey.text).toBe(
      "password: '[REDACTED:SECRET]\n  'token': '[REDACTED:SECRET]'",
    );
    expect(yamlSingleBeforeIndentedKey.count).toBe(2);
    expect(scrubSecretsAndPii(yamlSingleBeforeIndentedKey.text, { redactHighEntropy: false }).count).toBe(0);

    const truncatedBeforeCommaKv = scrubSecretsAndPii(
      '{"password": "ml-secret-1\ntoken=",ml-comma-secret"',
      { redactHighEntropy: false },
    );
    expect(truncatedBeforeCommaKv.text).toBe(
      '{"password": "[REDACTED:SECRET]\ntoken="[REDACTED:SECRET]"',
    );
    expect(truncatedBeforeCommaKv.text).not.toContain("ml-secret-1");
    expect(truncatedBeforeCommaKv.text).not.toContain("ml-comma-secret");
    expect(truncatedBeforeCommaKv.count).toBe(2);
    expect(scrubSecretsAndPii(truncatedBeforeCommaKv.text, { redactHighEntropy: false }).count).toBe(0);

    // Multiline double-quoted secret with a trailing YAML comment on the closing line preserves the next key.
    const multilineWithComment = scrubSecretsAndPii(
      '"password": "line-one-secret\n  line-two-secret" # comment\nnext_key: visible',
      { redactHighEntropy: false },
    );
    expect(multilineWithComment.text).toBe('"password": "[REDACTED:SECRET]" # comment\nnext_key: visible');
    expect(multilineWithComment.count).toBe(1);

    // Multiline single- and double-quoted YAML secrets whose closing quote is followed by whitespace
    // and another log field (`mode=live`) must redact ALL continuation lines without leaking tail text.
    const multilineDoubleWithLogField = scrubSecretsAndPii(
      'password: "dummy-first\n  dummy-last" mode=live',
      { redactHighEntropy: false },
    );
    expect(multilineDoubleWithLogField.text).toBe('password: "[REDACTED:SECRET]" mode=live');
    expect(multilineDoubleWithLogField.text).not.toContain("dummy-first");
    expect(multilineDoubleWithLogField.text).not.toContain("dummy-last");
    expect(multilineDoubleWithLogField.count).toBe(1);
    expect(
      scrubSecretsAndPii(multilineDoubleWithLogField.text, { redactHighEntropy: false }).count,
    ).toBe(0);

    const multilineSingleWithLogField = scrubSecretsAndPii(
      "password: 'dummy-first\n  dummy-last' mode=live",
      { redactHighEntropy: false },
    );
    expect(multilineSingleWithLogField.text).toBe("password: '[REDACTED:SECRET]' mode=live");
    expect(multilineSingleWithLogField.text).not.toContain("dummy-first");
    expect(multilineSingleWithLogField.text).not.toContain("dummy-last");
    expect(multilineSingleWithLogField.count).toBe(1);
    expect(
      scrubSecretsAndPii(multilineSingleWithLogField.text, { redactHighEntropy: false }).count,
    ).toBe(0);

    // Closing quote followed by another secret log field redacts both secrets.
    const multilineFollowedBySecretField = scrubSecretsAndPii(
      'password: "dummy-first\n  dummy-last" token="dummy-second"',
      { redactHighEntropy: false },
    );
    expect(multilineFollowedBySecretField.text).toBe(
      'password: "[REDACTED:SECRET]" token="[REDACTED:SECRET]"',
    );
    expect(multilineFollowedBySecretField.count).toBe(2);

    // Indented next-field KV opener (`mode="live"` or `token="secret"`) after an unclosed secret
    // must still be distinguished from a closing quote.
    const unclosedBeforeIndentedKvSecret = scrubSecretsAndPii(
      'password: "dummy-first\n  token="dummy-second"',
      { redactHighEntropy: false },
    );
    expect(unclosedBeforeIndentedKvSecret.text).toBe(
      'password: "[REDACTED:SECRET]\n  token="[REDACTED:SECRET]"',
    );
    expect(unclosedBeforeIndentedKvSecret.count).toBe(2);

    // Linear-time guard on large adversarial unterminated inputs (many escapes, stray quotes, and repeated truncated lines).
    const largeUnterminated = '{"password": "' + "\\a".repeat(25_000);
    const start = performance.now();
    const resLarge = scrubSecretsAndPii(largeUnterminated, { redactHighEntropy: false });
    expect(performance.now() - start).toBeLessThan(200);
    expect(resLarge.text).toBe('{"password": "[REDACTED:SECRET]');

    const manyStrayQuotes = '{"password": "line1\n' + 'x"'.repeat(25_000) + "tail";
    const startStray = performance.now();
    const resStray = scrubSecretsAndPii(manyStrayQuotes, { redactHighEntropy: false });
    expect(performance.now() - startStray).toBeLessThan(200);
    expect(resStray.text).toBe('{"password": "[REDACTED:SECRET]');

    const repeatedTruncated = '{"password": "truncated-pass\n'.repeat(10_000) + '{"token": "final-secret"}';
    const startRepeated = performance.now();
    const resRepeated = scrubSecretsAndPii(repeatedTruncated, { redactHighEntropy: false });
    expect(performance.now() - startRepeated).toBeLessThan(500);
    expect(resRepeated.text).not.toContain("truncated-pass");
    expect(resRepeated.text).not.toContain("final-secret");
    expect(resRepeated.count).toBe(10_001);
  });

  test("redacts every credential URL in comma- and semicolon-separated lists", () => {
    const input =
      "https://user:dummy-pass-1@a.example,redis://default:dummy-secret-2@b.example;postgres://svc:dummy-pass-3@c.example:5432/db";
    const res = scrubSecretsAndPii(input, { redactHighEntropy: false });
    expect(res.text).not.toContain("dummy-pass-1");
    expect(res.text).not.toContain("dummy-secret-2");
    expect(res.text).not.toContain("dummy-pass-3");
    expect(res.text).toBe(
      "https://[REDACTED:CREDENTIALS]@a.example,redis://[REDACTED:CREDENTIALS]@b.example;postgres://[REDACTED:CREDENTIALS]@c.example:5432/db",
    );
    expect(res.categories).toContain("connection_string");
  });

  test("redacts YAML-style indented secret values on the next line without swallowing the next key", () => {
    const yaml = scrubSecretsAndPii("password:\n  dummy-yaml-secret\nuser: alice", {
      redactHighEntropy: false,
    });
    expect(yaml.text).toBe("password:\n  [REDACTED:SECRET]\nuser: alice");

    const crlf = scrubSecretsAndPii("api_key:\r\n    dummy-yaml-key\r\n", { redactHighEntropy: false });
    expect(crlf.text).not.toContain("dummy-yaml-key");

    const unindented = scrubSecretsAndPii("password:\nnormal_key: ok", { redactHighEntropy: false });
    expect(unindented.text).toBe("password:\nnormal_key: ok");

    const blankLine = scrubSecretsAndPii("password:\n\n  later_key: ok", { redactHighEntropy: false });
    expect(blankLine.text).toBe("password:\n\n  later_key: ok");

    const multiWord = scrubSecretsAndPii("password:\n  dummy alpha beta\nnext_key: visible", {
      redactHighEntropy: false,
    });
    expect(multiWord.text).not.toContain("dummy");
    expect(multiWord.text).not.toContain("alpha");
    expect(multiWord.text).not.toContain("beta");
    expect(multiWord.text).toContain("[REDACTED:SECRET]");
    expect(multiWord.text).toContain("next_key: visible");
  });

  test("scrubs PGP private key blocks and 4-dash SSH2 encrypted private keys without false-positiving signatures", () => {
    const sample = [
      "-----BEGIN PGP PRIVATE KEY BLOCK-----\nSYNTHETIC_PGP_BODY\n-----END PGP PRIVATE KEY BLOCK-----",
      "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nSYNTHETIC_SSH2_BODY\n---- END SSH2 ENCRYPTED PRIVATE KEY ----",
      "-----BEGIN PGP SIGNATURE-----\nVISIBLE_SIGNATURE_LINE\n-----END PGP SIGNATURE-----",
    ].join("\n");

    const res = scrubSecretsAndPii(sample, { redactHighEntropy: false });
    expect(res.text).not.toContain("SYNTHETIC_PGP_BODY");
    expect(res.text).not.toContain("SYNTHETIC_SSH2_BODY");
    expect(res.text).toContain("[REDACTED:PRIVATE_KEY]");
    expect(res.text).toContain("VISIBLE_SIGNATURE_LINE");
    expect(res.categories).toContain("private_key");
  });

  test("redacts explicit YAML mapping keys (? key / : value) across block, flow, quoted, indented, and multiline forms", () => {
    const cases: Array<{ label: string; input: string; preserve?: string[] }> = [
      {
        label: "basic explicit mapping",
        input: "? password\n: dummy marker",
      },
      {
        label: "CRLF explicit mapping with sibling key",
        input: "? password\r\n: dummy marker\r\nnext_key: visible",
        preserve: ["next_key: visible"],
      },
      {
        label: "indented explicit mapping",
        input: "config:\n  ? password\n  : dummy marker\n  user: alice",
        preserve: ["user: alice"],
      },
      {
        label: "sequence-prefixed explicit mapping",
        input: "items:\n  - ? password\n    : dummy marker\n  - ? user\n    : alice",
        preserve: ["alice"],
      },
      {
        label: "double-quoted explicit key with extra spacing",
        input: '?   "password"\n:   dummy marker',
      },
      {
        label: "single-quoted explicit key with comments and blank lines",
        input: "? 'password' # key comment\n# middle comment\n\n: dummy marker",
      },
      {
        label: "next-line indented key after ?",
        input: "?\n  # key comment\n  password\n: dummy marker",
      },
      {
        label: "extra spaces before colon",
        input: "? password\n  : dummy marker",
      },
      {
        label: "node properties on explicit key and value",
        input: "? &k !!str\n  password\n: &v !!str\n  dummy marker",
      },
      {
        label: "block scalar explicit key",
        input: "? |-\n  password\n: dummy marker",
      },
      {
        label: "folded double-quoted explicit key",
        input: '? "pass\\\n  word"\n: dummy marker',
      },
      {
        label: "block scalar value (literal)",
        input: "? password\n: |\n  dummy\n  marker\nnext_key: visible",
        preserve: ["next_key: visible"],
      },
      {
        label: "block scalar value (folded strip with explicit indent)",
        input: "? password\n: >2-\n    dummy\n\n    marker\nnext_key: visible",
        preserve: ["next_key: visible"],
      },
      {
        label: "next-line block scalar value",
        input: "? password\n:\n  |\n    dummy\n    marker\nnext_key: visible",
        preserve: ["next_key: visible"],
      },
      {
        label: "multiline double-quoted value",
        input: '? password\n: "dummy\n  marker"\nnext_key: visible',
        preserve: ["next_key: visible"],
      },
      {
        label: "multiline single-quoted value",
        input: "? password\n: 'dummy\n  marker'\nnext_key: visible",
        preserve: ["next_key: visible"],
      },
      {
        label: "multiline plain scalar value",
        input: "? password\n: dummy\n  marker\nnext_key: visible",
        preserve: ["next_key: visible"],
      },
      {
        label: "next-line indented value after colon and comment",
        input: "? password\n: # value comment\n  dummy marker\nnext_key: visible",
        preserve: ["next_key: visible"],
      },
      {
        label: "flow mapping explicit key across newline",
        input: "{\n  ? password\n  : dummy marker,\n  user: alice\n}",
        preserve: ["user: alice"],
      },
      {
        label: "flow sequence single-pair explicit mapping",
        input: "[? \"password\"\n: dummy marker]",
      },
      {
        label: "single-line block explicit key with spaces",
        input: "? password : dummy marker",
      },
      {
        label: "other sensitive field names",
        input: [
          "? secret\n: dummy marker",
          "? token\n: dummy marker",
          "? api_key\n: dummy marker",
          "? private_key\n: dummy marker",
          "? client_secret\n: dummy marker",
          "? access_token\n: dummy marker",
        ].join("\n"),
      },
    ];

    for (const c of cases) {
      const res = scrubSecretsAndPii(c.input, { redactHighEntropy: false });
      expect(res.text, c.label).not.toContain("dummy");
      expect(res.text, c.label).not.toContain("marker");
      expect(res.text, c.label).toContain("[REDACTED:SECRET]");
      expect(res.count, c.label).toBeGreaterThan(0);
      expect(res.categories, c.label).toContain("secret_field");
      for (const keep of c.preserve ?? []) {
        expect(res.text, `${c.label} preserve ${keep}`).toContain(keep);
      }
      // Idempotency check
      const res2 = scrubSecretsAndPii(res.text, { redactHighEntropy: false });
      expect(res2.count, `${c.label} idempotent`).toBe(0);
      expect(res2.text, `${c.label} idempotent text`).toBe(res.text);
    }

    // Non-sensitive explicit YAML keys, empty explicit keys, bare tags, and prose stay intact.
    const benign = [
      "? user\n: alice",
      "? password\n? user\n: alice",
      "? password\n: !!str",
      "? password\n: # empty\nnext_key: visible",
      "Did you check your password?\n: yes indeed",
    ];
    for (const input of benign) {
      const res = scrubSecretsAndPii(input, { redactHighEntropy: false });
      expect(res.text).toBe(input);
      expect(res.count).toBe(0);
    }

    // Linear-time guard on adversarial comment/question-mark floods.
    const flood = "? password\n" + "# ? comment\n".repeat(25_000) + "next_key: visible";
    const start = performance.now();
    const floodRes = scrubSecretsAndPii(flood, { redactHighEntropy: false });
    expect(performance.now() - start).toBeLessThan(200);
    expect(floodRes.count).toBe(0);
  });

  test("redacts credentials in YAML inline/intervening comments and 8-digit \\U Unicode escapes in quoted keys", () => {
    const commentCases: Array<{ label: string; input: string; forbidden: string[]; preserve?: string[] }> = [
      {
        label: "explicit key inline comment credential",
        input: "? password # token=dummycomment\n: dummy marker\nnext_key: visible",
        forbidden: ["dummycomment", "dummy", "marker"],
        preserve: ["next_key: visible", "# token=[REDACTED:SECRET]", ": [REDACTED:SECRET]"],
      },
      {
        label: "explicit key intervening comment line credential",
        input: "? password\n# api_key=dummycomment\n: dummy marker\nnext_key: visible",
        forbidden: ["dummycomment", "dummy", "marker"],
        preserve: ["next_key: visible", "# api_key=[REDACTED:SECRET]", ": [REDACTED:SECRET]"],
      },
      {
        label: "explicit key with comments before key, on key, between key and colon, and on block scalar header",
        input: [
          "? # secret=dummycomment1",
          "  password # token=dummycomment2",
          "# api_key=dummycomment3",
          ": | # pwd=dummycomment4",
          "  dummy marker body",
          "next_key: visible",
        ].join("\n"),
        forbidden: [
          "dummycomment1",
          "dummycomment2",
          "dummycomment3",
          "dummycomment4",
          "dummy",
          "marker",
        ],
        preserve: [
          "# secret=[REDACTED:SECRET]",
          "# token=[REDACTED:SECRET]",
          "# api_key=[REDACTED:SECRET]",
          ": | # pwd=[REDACTED:SECRET]",
          "next_key: visible",
        ],
      },
      {
        label: "regular key inline and intervening comment credentials before indented value",
        input: "password: # token=dummycomment1\n  # api_key=dummycomment2\n  dummy marker\nnext_key: visible",
        forbidden: ["dummycomment1", "dummycomment2", "dummy", "marker"],
        preserve: [
          "# token=[REDACTED:SECRET]",
          "# api_key=[REDACTED:SECRET]",
          "next_key: visible",
        ],
      },
      {
        label: "regular block scalar header inline comment credential",
        input: "password: | # token=dummycomment\n  dummy marker\nnext_key: visible",
        forbidden: ["dummycomment", "dummy", "marker"],
        preserve: ["password: | # token=[REDACTED:SECRET]", "next_key: visible"],
      },
      {
        label: "explicit key inline header comment credential beginning with brace",
        input: "? password # api_key={DUMMY}\n: dummyvalue\nnext_key: visible",
        forbidden: ["{DUMMY}", "DUMMY", "dummyvalue"],
        preserve: ["# api_key=[REDACTED:SECRET]", ": [REDACTED:SECRET]", "next_key: visible"],
      },
      {
        label: "header comment credentials with brace, bracket, and paren tokens",
        input: [
          "? password # api_key={DUMMY VAL} safe_after=1",
          "# token={DUMMY_A,DUMMY_B}, keep_note",
          "# secret={DUMMY_UNCLOSED keep_tail",
          "# auth_token=pre{DUMMY_MID}post [ok]",
          "# {passwd: DUMMY_INSIDE_BRACE}",
          "# client_secret=[DUMMY_BRACKET] access_token=(DUMMY_PAREN)",
          ": dummyvalue",
          "next_key: visible",
        ].join("\n"),
        forbidden: [
          "DUMMY VAL",
          "DUMMY_A",
          "DUMMY_B",
          "DUMMY_UNCLOSED",
          "DUMMY_MID",
          "DUMMY_INSIDE_BRACE",
          "DUMMY_BRACKET",
          "DUMMY_PAREN",
          "dummyvalue",
        ],
        preserve: [
          "# api_key=[REDACTED:SECRET] safe_after=1",
          "# token=[REDACTED:SECRET], keep_note",
          "# secret=[REDACTED:SECRET] keep_tail",
          "# auth_token=[REDACTED:SECRET] [ok]",
          "# {passwd: [REDACTED:SECRET]}",
          "# client_secret=[REDACTED:SECRET] access_token=[REDACTED:SECRET]",
          ": [REDACTED:SECRET]",
          "next_key: visible",
        ],
      },
      {
        label: "standalone header line with brace-delimited comment credential scrubbed in isolation",
        input: "? password # api_key={DUMMY}",
        forbidden: ["{DUMMY}", "DUMMY"],
        preserve: ["? password # api_key=[REDACTED:SECRET]"],
      },
      {
        label: "single-line comment with brace-delimited credential",
        input: "# api_key={DUMMY} safe_after=1",
        forbidden: ["{DUMMY}", "DUMMY"],
        preserve: ["# api_key=[REDACTED:SECRET] safe_after=1"],
      },
    ];

    for (const c of commentCases) {
      const res = scrubSecretsAndPii(c.input, { redactHighEntropy: false });
      for (const bad of c.forbidden) {
        expect(res.text, `${c.label} forbid ${bad}`).not.toContain(bad);
      }
      for (const keep of c.preserve ?? []) {
        expect(res.text, `${c.label} preserve ${keep}`).toContain(keep);
      }
      const res2 = scrubSecretsAndPii(res.text, { redactHighEntropy: false });
      expect(res2.count, `${c.label} idempotent`).toBe(0);
      expect(res2.text, `${c.label} idempotent text`).toBe(res.text);
    }

    const unicodeKeyCases: Array<{ label: string; input: string; preserve?: string[] }> = [
      {
        label: "explicit double-quoted key with \\UXXXXXXXX escape",
        input: '? "pass\\U00000077ord"\n: dummy marker\nnext_key: visible',
        preserve: ["next_key: visible"],
      },
      {
        label: "explicit double-quoted key with \\UXXXXXXXX escape and block scalar value",
        input: '? "pass\\U00000077ord"\n: |\n  dummy marker\nnext_key: visible',
        preserve: ["next_key: visible"],
      },
      {
        label: "regular double-quoted key with \\UXXXXXXXX escape",
        input: '"pass\\U00000077ord": dummy marker\nnext_key: visible',
        preserve: ["next_key: visible"],
      },
      {
        label: "regular double-quoted key with \\UXXXXXXXX escape and block scalar value",
        input: '"pass\\U00000077ord": |\n  dummy marker\nnext_key: visible',
        preserve: ["next_key: visible"],
      },
      {
        label: "flow explicit and regular double-quoted keys with \\UXXXXXXXX escape",
        input: '{? "pass\\U00000077ord" : dummy marker, "api_\\U0000006bey": "dummy2", ok: safe}',
        preserve: ["ok: safe"],
      },
    ];

    for (const c of unicodeKeyCases) {
      const res = scrubSecretsAndPii(c.input, { redactHighEntropy: false });
      expect(res.text, c.label).not.toContain("dummy");
      expect(res.text, c.label).not.toContain("marker");
      expect(res.text, c.label).toContain("[REDACTED:SECRET]");
      for (const keep of c.preserve ?? []) {
        expect(res.text, `${c.label} preserve ${keep}`).toContain(keep);
      }
      const res2 = scrubSecretsAndPii(res.text, { redactHighEntropy: false });
      expect(res2.count, `${c.label} idempotent`).toBe(0);
      expect(res2.text, `${c.label} idempotent text`).toBe(res.text);
    }

    // Invalid Unicode scalar escapes (surrogates 0xD800..0xDFFF and > 0x10FFFF) are rejected safely.
    const invalidEscapes = [
      '? "pass\\U0000D800ord"\n: keep_value',
      '? "pass\\U00110000ord"\n: keep_value',
      '"pass\\U0000DFFFord": keep_value',
      '"pass\\U00110000ord": keep_value',
    ];
    for (const input of invalidEscapes) {
      const res = scrubSecretsAndPii(input, { redactHighEntropy: false });
      expect(res.text).toBe(input);
      expect(res.count).toBe(0);
    }
  });

  test("redacts same-indent and indented YAML block sequences under secret keys without swallowing sibling keys", () => {
    const seqCases: Array<{
      label: string;
      input: string;
      forbidden: string[];
      preserve: string[];
    }> = [
      {
        label: "explicit YAML key with same-indent sequence value",
        input: "? password\n:\n- dummy marker\nnext_key: visible",
        forbidden: ["dummy marker", "dummy", "marker"],
        preserve: ["? password", "next_key: visible", "[REDACTED:SECRET]"],
      },
      {
        label: "explicit YAML key with multiple same-indent sequence items",
        input: "? password\n:\n- dummy marker\n- second secret\n  continuation secret\nnext_key: visible",
        forbidden: ["dummy marker", "second secret", "continuation secret"],
        preserve: ["? password", "next_key: visible", "[REDACTED:SECRET]"],
      },
      {
        label: "regular YAML key with same-indent sequence value",
        input: "password:\n- dummy marker\n- second secret\nsafe: visible",
        forbidden: ["dummy marker", "second secret"],
        preserve: ["password:", "safe: visible", "[REDACTED:SECRET]"],
      },
      {
        label: "nested mapping with same-indent sequence under explicit key",
        input: "config:\n  ? password\n  :\n  - dummy marker\n  - second secret\n  safe: visible",
        forbidden: ["dummy marker", "second secret"],
        preserve: ["config:", "safe: visible", "[REDACTED:SECRET]"],
      },
      {
        label: "sequence-nested secret key redacts child sequence without swallowing outer sibling item",
        input: "items:\n- password:\n  - dummy marker\n- safe: visible",
        forbidden: ["dummy marker"],
        preserve: ["items:", "- safe: visible", "[REDACTED:SECRET]"],
      },
      {
        label: "same-indent sequence containing block scalar item under explicit secret key",
        input: "? password\n:\n- dummy marker\n- |\n  block item secret\nnext_key: visible",
        forbidden: ["dummy marker", "block item secret"],
        preserve: ["next_key: visible", "[REDACTED:SECRET]"],
      },
      {
        label: "secret sequence containing nested block scalar (token: |) followed by same-indent item",
        input: "password:\n- token: |\n    inner\n- DUMMY\nnext_key: visible",
        forbidden: ["inner", "DUMMY"],
        preserve: ["next_key: visible", "[REDACTED:SECRET]"],
      },
      {
        label: "indented secret sequence containing nested block scalar followed by same-indent item",
        input: "password:\n  - token: |\n      inner\n  - DUMMY\nnext_key: visible",
        forbidden: ["inner", "DUMMY"],
        preserve: ["next_key: visible", "[REDACTED:SECRET]"],
      },
      {
        label: "explicit secret key sequence containing nested block scalar followed by same-indent item",
        input: "? password\n:\n-\n  token: |\n    inner\n- DUMMY\nnext_key: visible",
        forbidden: ["inner", "DUMMY"],
        preserve: ["next_key: visible", "[REDACTED:SECRET]"],
      },
    ];

    for (const c of seqCases) {
      const res = scrubSecretsAndPii(c.input, { redactHighEntropy: false });
      for (const bad of c.forbidden) {
        expect(res.text, `${c.label} forbid ${bad}`).not.toContain(bad);
      }
      for (const keep of c.preserve) {
        expect(res.text, `${c.label} preserve ${keep}`).toContain(keep);
      }
      const res2 = scrubSecretsAndPii(res.text, { redactHighEntropy: false });
      expect(res2.count, `${c.label} idempotent`).toBe(0);
      expect(res2.text, `${c.label} idempotent text`).toBe(res.text);
    }
  });

  test("redacts YAML flow sequences under secret keys while preserving sibling keys and nested flow mappings", () => {
    const flowSeqCases: Array<{
      label: string;
      input: string;
      expected: string;
      count: number;
      forbidden: string[];
    }> = [
      {
        label: "basic flow sequence inside flow mapping",
        input: "{password: [one, two], ok: keep}",
        expected: "{password: [REDACTED:SECRET], ok: keep}",
        count: 1,
        forbidden: ["one", "two"],
      },
      {
        label: "nested flow sequences inside flow mapping",
        input: "{password: [one, [two, [three, four]], five], ok: keep}",
        expected: "{password: [REDACTED:SECRET], ok: keep}",
        count: 1,
        forbidden: ["one", "two", "three", "four", "five"],
      },
      {
        label: "quoted commas, brackets, escaped quotes, and doubled apostrophes inside flow sequence",
        input: `{password: ["a, b", "c]d", "e\\"f]g", "trail\\\\", 'h'' ] i', 'trail\\'], ok: keep}`,
        expected: "{password: [REDACTED:SECRET], ok: keep}",
        count: 1,
        forbidden: ["a, b", "c]d", "trail"],
      },
      {
        label: "plain scalar with apostrophe inside flow sequence",
        input: "{password: [it's secret, two], ok: keep}",
        expected: "{password: [REDACTED:SECRET], ok: keep}",
        count: 1,
        forbidden: ["it's", "secret", "two"],
      },
      {
        label: "flow mappings nested inside secret flow sequence",
        input: '{password: [{a: secret1}, {b: "val]2"}], ok: keep}',
        expected: "{password: [REDACTED:SECRET], ok: keep}",
        count: 1,
        forbidden: ["secret1", "val]2"],
      },
      {
        label: "multiple flow sequence secrets in one flow mapping",
        input: "{password: [one, two], api_key: [three, four], ok: keep}",
        expected: "{password: [REDACTED:SECRET], api_key: [REDACTED:SECRET], ok: keep}",
        count: 2,
        forbidden: ["one", "two", "three", "four"],
      },
      {
        label: "JSON array value under secret key",
        input: '{"password": ["one", "two"], "ok": "keep"}',
        expected: '{"password": [REDACTED:SECRET], "ok": "keep"}',
        count: 1,
        forbidden: ["one", "two"],
      },
      {
        label: "block mapping with inline flow sequence",
        input: "password: [one, two]\nok: keep",
        expected: "password: [REDACTED:SECRET]\nok: keep",
        count: 1,
        forbidden: ["one", "two"],
      },
      {
        label: "block mapping with multiline flow sequence",
        input: "password: [\n  one,\n  two\n]\nok: keep",
        expected: "password: [REDACTED:SECRET]\nok: keep",
        count: 1,
        forbidden: ["one", "two"],
      },
      {
        label: "block mapping with next-line indented flow sequence",
        input: "password:\n  [one, two]\nok: keep",
        expected: "password:\n  [REDACTED:SECRET]\nok: keep",
        count: 1,
        forbidden: ["one", "two"],
      },
      {
        label: "flow mapping with zero-indent next-line flow sequence",
        input: "{\npassword:\n[one, two],\nok: keep\n}",
        expected: "{\npassword:\n[REDACTED:SECRET],\nok: keep\n}",
        count: 1,
        forbidden: ["one", "two"],
      },
      {
        label: "tagged flow sequence inside flow mapping",
        input: "{password: !!seq [one, two], ok: keep}",
        expected: "{password: !!seq [REDACTED:SECRET], ok: keep}",
        count: 1,
        forbidden: ["one", "two"],
      },
      {
        label: "explicit YAML key with flow sequence inside flow mapping",
        input: "{? password : [one, two], ok: keep}",
        expected: "{? password : [REDACTED:SECRET], ok: keep}",
        count: 1,
        forbidden: ["one", "two"],
      },
      {
        label: "multiline flow sequence with inline comment containing closing bracket",
        input: "{password: [one, # comment with ]\n  two], ok: keep}",
        expected: "{password: [REDACTED:SECRET], ok: keep}",
        count: 1,
        forbidden: ["one", "two"],
      },
      {
        label: "flow sequence containing verbatim tag with closing bracket",
        input: "{password: [!<tag:example.org:a]b> secretval], ok: keep}",
        expected: "{password: [REDACTED:SECRET], ok: keep}",
        count: 1,
        forbidden: ["secretval"],
      },
      {
        label: "flow mapping nested under secret key preserves non-secret sibling while redacting nested secret flow sequence",
        input: "{password: {api_key: [one, two], host: app.example}, ok: keep}",
        expected: "{password: {api_key: [REDACTED:SECRET], host: app.example}, ok: keep}",
        count: 1,
        forbidden: ["one", "two"],
      },
      {
        label: "anchored flow mapping under block secret key still recurses into nested secret keys",
        input: "password: &a {api_key: dummy value, host: app.example}",
        expected: "password: &a {api_key: [REDACTED:SECRET], host: app.example}",
        count: 1,
        forbidden: ["dummy", "value"],
      },
      {
        label: "unclosed flow sequence inside flow mapping fails closed without swallowing outer closing brace",
        input: "{password: [one, two}",
        expected: "{password: [REDACTED:SECRET]}",
        count: 1,
        forbidden: ["one", "two"],
      },
      {
        label: "empty flow sequence stays unredacted",
        input: "{password: [], ok: keep}",
        expected: "{password: [], ok: keep}",
        count: 0,
        forbidden: [],
      },
      {
        label: "whitespace-only flow sequence stays unredacted",
        input: "{password: [   ], ok: keep}",
        expected: "{password: [   ], ok: keep}",
        count: 0,
        forbidden: [],
      },
    ];

    for (const c of flowSeqCases) {
      const res = scrubSecretsAndPii(c.input, { redactHighEntropy: false });
      expect(res.text, c.label).toBe(c.expected);
      expect(res.count, `${c.label} count`).toBe(c.count);
      for (const bad of c.forbidden) {
        expect(res.text, `${c.label} forbid ${bad}`).not.toContain(bad);
      }
      // Verify idempotency on second pass
      const again = scrubSecretsAndPii(res.text, { redactHighEntropy: false });
      expect(again.text, `${c.label} idempotent text`).toBe(res.text);
      expect(again.count, `${c.label} idempotent count`).toBe(0);
    }

    // Adversarial O(n) check on repeated unclosed flow sequences
    const repeatedUnclosed = "password: [".repeat(10_000);
    const t0 = performance.now();
    const advRes = scrubSecretsAndPii(repeatedUnclosed, {
      redactPii: false,
      redactHighEntropy: false,
      redactLocalPaths: false,
    });
    expect(performance.now() - t0).toBeLessThan(250);
    expect(advRes.text).toBe("password: [REDACTED:SECRET]");
    expect(advRes.count).toBe(1);

    // Depth-boundary regression: >1,024 nested flow brackets under a secret key must fail closed
    // and never terminate early to expose trailing secret values.
    const deepOverflow = `password: [${"[".repeat(1_030)}inner_dummy_val${"]".repeat(1_030)}, trailing_dummy_secret_value]`;
    const deepOverflowRes = scrubSecretsAndPii(deepOverflow, {
      redactPii: false,
      redactHighEntropy: false,
      redactLocalPaths: false,
    });
    expect(deepOverflowRes.text).toBe("password: [REDACTED:SECRET]");
    expect(deepOverflowRes.text).not.toContain("inner_dummy_val");
    expect(deepOverflowRes.text).not.toContain("trailing_dummy_secret_value");
    expect(deepOverflowRes.count).toBe(1);

    // Also verify deeply nested flow sequence inside an outer flow mapping fails closed
    const deepInFlowMap = `{password: [${"[".repeat(1_030)}nested_dummy${"]".repeat(1_030)}, trailing_dummy_secret_value], ok: keep}`;
    const deepInFlowMapRes = scrubSecretsAndPii(deepInFlowMap, {
      redactPii: false,
      redactHighEntropy: false,
      redactLocalPaths: false,
    });
    expect(deepInFlowMapRes.text).not.toContain("nested_dummy");
    expect(deepInFlowMapRes.text).not.toContain("trailing_dummy_secret_value");
    expect(deepInFlowMapRes.count).toBe(1);

    // Exact 1,024 depth (1 outer + 1,023 inner) still closes cleanly and preserves sibling keys
    const exactBound = `{password: [${"[".repeat(1_023)}bound_dummy${"]".repeat(1_023)}, trailing_dummy_secret_value], ok: keep}`;
    const exactBoundRes = scrubSecretsAndPii(exactBound, {
      redactPii: false,
      redactHighEntropy: false,
      redactLocalPaths: false,
    });
    expect(exactBoundRes.text).toBe("{password: [REDACTED:SECRET], ok: keep}");
    expect(exactBoundRes.text).not.toContain("bound_dummy");
    expect(exactBoundRes.text).not.toContain("trailing_dummy_secret_value");
    expect(exactBoundRes.count).toBe(1);
  });

  test("scans many uncommented YAML secret block-scalar headers in linear time (no O(N^2) # lookup)", () => {
    const regularMany = "password: |\n  dummy_val\n".repeat(10_000);
    const t0 = performance.now();
    const regularRes = scrubSecretsAndPii(regularMany, { redactHighEntropy: false });
    const regularElapsedMs = performance.now() - t0;
    expect(regularElapsedMs).toBeLessThan(1_000);
    expect(regularRes.text).not.toContain("dummy_val");
    expect(regularRes.count).toBeGreaterThanOrEqual(10_000);

    const explicitMany = "? |\n  password\n: dummy_val\n".repeat(10_000);
    const t1 = performance.now();
    const explicitRes = scrubSecretsAndPii(explicitMany, { redactHighEntropy: false });
    const explicitElapsedMs = performance.now() - t1;
    expect(explicitElapsedMs).toBeLessThan(1_000);
    expect(explicitRes.text).not.toContain("dummy_val");
    expect(explicitRes.count).toBeGreaterThanOrEqual(10_000);

    const explicitNonSecretMany = "? |\n  notsecret\n".repeat(15_000);
    const t2 = performance.now();
    const nonSecretRes = scrubSecretsAndPii(explicitNonSecretMany, { redactHighEntropy: false });
    const nonSecretElapsedMs = performance.now() - t2;
    expect(nonSecretElapsedMs).toBeLessThan(1_000);
    expect(nonSecretRes.count).toBe(0);
  });
});
