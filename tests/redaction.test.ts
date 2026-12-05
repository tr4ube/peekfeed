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
import type { RawAgentEvent } from "../src/core/model.ts";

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

  test("runs full redaction pipeline synchronously well under 5ms per event", () => {
    const pipeline = new RedactionPipeline({
      envLiterals: ["DUMMY_ENV_LITERAL_SECRET_12345"],
    });
    const event: RawAgentEvent = {
      id: "perf-1",
      ts: 1_000,
      kind: "message",
      role: "assistant",
      text: "Updated config with DUMMY_ENV_LITERAL_SECRET_12345 and Bearer DummyToken1234567890",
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
});
