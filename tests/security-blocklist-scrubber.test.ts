import { describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PathSourceBlocklist } from "../src/security/blocklist.ts";
import { scrubPii, scrubSecretsAndPii } from "../src/security/scrubber.ts";

describe("Security regression: blocklist bare denied directories", () => {
  const blocklist = new PathSourceBlocklist({
    extraDenyPatterns: ["**/private-notes/**"],
  });

  test("blocks bare denied directories without a trailing slash", () => {
    const blockedDirs = [
      "~/.ssh",
      "/home/alice/.ssh",
      "/home/alice/.ssh/",
      ".ssh",
      "/home/alice/.ssh/id_rsa",
      String.raw`C:\Users\alice\.ssh`,
      "~/.claude",
      "/home/alice/.claude",
      "~/.codex",
      "/home/alice/.codex",
      "~/.gemini",
      "/home/alice/.gemini",
      "/repo/.t3",
      "/home/alice/.t3",
      "/home/alice/.t3/worktrees",
      "/home/alice/.t3/worktrees/myrepo/feat-demo/.t3",
      "/repo/.peekfeed",
      ".peekfeed",
      "/repo/memory",
      "/repo/handoffs",
      "/repo/private-notes",
      "/repo/private-notes/a.md",
    ];

    for (const candidate of blockedDirs) {
      expect(blocklist.isBlockedPath(candidate)).toBe(true);
    }
  });

  test("blocks command references targeting bare denied directories", () => {
    const blockedCommands = [
      "ls -la ~/.ssh",
      "rg key ~/.claude",
      "rg token ~/.claude",
      "tar czf out.tgz ~/.codex",
      "find /home/alice/.gemini -maxdepth 2",
      "ls /repo/.peekfeed",
      "ls /repo/private-notes",
      "SSH_DIR=~/.ssh env",
    ];

    for (const command of blockedCommands) {
      expect(blocklist.containsBlockedPathReference(command)).toBe(true);
      expect(
        blocklist.checkEvent({
          id: "cmd-dir-check",
          ts: 1,
          kind: "tool_call",
          toolName: "Bash",
          summary: "Run shell command",
          command,
        }),
      ).toEqual({ blocked: true, reason: "blocked_path" });
    }
  });

  test("does not over-block sibling prefixes, normal source files, or T3 worktree project files", () => {
    const allowedPaths = [
      "/home/alice/.ssh-public/readme.md",
      "/repo/src/memory.ts",
      "/repo/src/memory-cache/index.ts",
      "/home/alice/.t3/worktrees/myrepo/feat-demo/src/app.ts",
      "/repo/private-notes-public/a.md",
      "/repo/src/handoffs-helper.ts",
    ];

    for (const candidate of allowedPaths) {
      expect(blocklist.isBlockedPath(candidate)).toBe(false);
    }
  });

  test("resolves symlink command operands and assignment values against working directories while allowing non-existent safe operands", () => {
    if (process.platform === "win32") {
      return;
    }
    const rootDir = mkdtempSync(join(tmpdir(), "peekfeed-blocklist-cmd-symlink-"));
    try {
      const wsDir = join(rootDir, "ws");
      const subDir = join(wsDir, "sub");
      const kubeDir = join(wsDir, ".kube");
      const spacedDir = join(subDir, "my configs");
      mkdirSync(subDir, { recursive: true });
      mkdirSync(kubeDir, { recursive: true });
      mkdirSync(spacedDir, { recursive: true });
      writeFileSync(join(kubeDir, "config"), "apiVersion: v1\n", "utf8");
      writeFileSync(join(subDir, "safe.txt"), "ok\n", "utf8");
      symlinkSync(join(kubeDir, "config"), join(subDir, "ordinary-link"));
      symlinkSync(join(kubeDir, "config"), join(spacedDir, "spaced link"));
      symlinkSync(join(subDir, "safe.txt"), join(subDir, "safe-link"));

      const bl = new PathSourceBlocklist();

      // Relative symlink operand, assignment RHS, absolute symlink, and quoted space path -> all blocked.
      for (const command of [
        "cat ordinary-link",
        "KUBECONFIG=ordinary-link kubectl get pods",
        "--kubeconfig=ordinary-link",
        `cat ${join(subDir, "ordinary-link")}`,
        'cat "my configs/spaced link"',
      ]) {
        expect(bl.containsBlockedPathReference(command, { baseDirs: [subDir] })).toBe(true);
        expect(
          bl.checkEvent(
            {
              id: "cmd-sym-block",
              ts: 1,
              kind: "tool_call",
              toolName: "shell",
              summary: "shell",
              command,
              context: { repoPath: subDir },
            },
            { workspaceRoot: wsDir },
          ),
        ).toEqual({ blocked: true, reason: "blocked_path" });
      }

      // Safe regular file, safe symlink, and non-existent safe operands remain allowed.
      for (const command of [
        "cat safe.txt",
        "cat safe-link",
        "cat does-not-exist.txt",
        "CONFIG=does-not-exist.txt app --run",
      ]) {
        expect(bl.containsBlockedPathReference(command, { baseDirs: [subDir] })).toBe(false);
        expect(
          bl.checkEvent(
            {
              id: "cmd-sym-allow",
              ts: 2,
              kind: "tool_call",
              toolName: "shell",
              summary: "shell",
              command,
              context: { repoPath: subDir },
            },
            { workspaceRoot: wsDir },
          ),
        ).toEqual({ blocked: false });
      }
    } finally {
      rmSync(rootDir, { recursive: true, force: true });
    }
  });
});

describe("Security regression: scrubber connection strings, quoted KV values, and prefixed keys", () => {
  test("scrubs password-only Redis/AMQP and HTTP(S) credential URLs with redactPii both true and false", () => {
    const cases = [
      {
        input: "redis://:SyntheticPass99@localhost:6379",
        expected: "redis://[REDACTED:CREDENTIALS]@localhost:6379",
        secret: "SyntheticPass99",
      },
      {
        input: "rediss://:SyntheticPass99@redis.internal:6380",
        expected: "rediss://[REDACTED:CREDENTIALS]@redis.internal:6380",
        secret: "SyntheticPass99",
      },
      {
        input: "amqp://:SyntheticPass99@broker.internal:5672/vhost",
        expected: "amqp://[REDACTED:CREDENTIALS]@broker.internal:5672/vhost",
        secret: "SyntheticPass99",
      },
      {
        input: "https://alice:SyntheticToken99@git.example.invalid/repo.git",
        expected: "https://[REDACTED:CREDENTIALS]@git.example.invalid/repo.git",
        secret: "SyntheticToken99",
      },
      {
        input: "https://:SyntheticToken99@git.example.invalid/repo.git",
        expected: "https://[REDACTED:CREDENTIALS]@git.example.invalid/repo.git",
        secret: "SyntheticToken99",
      },
      {
        input: "http://bob:SyntheticPass99@localhost:8080/api",
        expected: "http://[REDACTED:CREDENTIALS]@localhost:8080/api",
        secret: "SyntheticPass99",
      },
    ];

    for (const redactPii of [true, false]) {
      for (const { input, expected, secret } of cases) {
        const result = scrubSecretsAndPii(input, { redactPii });
        expect(result.text).toBe(expected);
        expect(result.text).not.toContain(secret);
        expect(result.categories).toContain("connection_string");
        expect(result.categories).not.toContain("pii_email");
        expect(result.count).toBe(1);

        // Idempotent on already-redacted credential URLs
        const secondPass = scrubSecretsAndPii(result.text, { redactPii });
        expect(secondPass.text).toBe(expected);
        expect(secondPass.count).toBe(0);
      }
    }
  });

  test("leaves normal HTTP(S) URLs containing @ in paths untouched", () => {
    const untouched = [
      "https://example.com/@user",
      "https://example.com:8443/@user",
      "https://git.example.invalid/org/repo.git",
    ];

    for (const url of untouched) {
      const result = scrubSecretsAndPii(url, { redactPii: true });
      expect(result.text).toBe(url);
      expect(result.count).toBe(0);
    }

    const pathWithEmail = "http://localhost:3000/users/alice@example.com";
    const noPii = scrubSecretsAndPii(pathWithEmail, { redactPii: false });
    expect(noPii.text).toBe(pathWithEmail);
    expect(noPii.count).toBe(0);

    const withPii = scrubSecretsAndPii(pathWithEmail, { redactPii: true });
    expect(withPii.text).toBe("http://localhost:3000/users/[REDACTED:EMAIL]");
    expect(withPii.categories).toEqual(["pii_email"]);
  });

  test("scrubs quoted KV secret values containing spaces and escaped quotes completely", () => {
    const doubleQuoted = scrubSecretsAndPii('password="synthetic multi word secret"');
    expect(doubleQuoted.text).toBe('password="[REDACTED:SECRET]"');
    expect(doubleQuoted.text).not.toContain("synthetic");
    expect(doubleQuoted.text).not.toContain("multi");
    expect(doubleQuoted.text).not.toContain("multi word");
    expect(doubleQuoted.text).not.toContain("secret");
    expect(doubleQuoted.categories).toContain("secret_field");

    const escapedDouble = scrubSecretsAndPii('password="part \\"one\\" part two" public=ok');
    expect(escapedDouble.text).toBe('password="[REDACTED:SECRET]" public=ok');
    expect(escapedDouble.text).not.toContain("part");

    const singleQuoted = scrubSecretsAndPii("token='alpha beta gamma'");
    expect(singleQuoted.text).toBe("token='[REDACTED:SECRET]'");
    expect(singleQuoted.text).not.toContain("alpha");
    expect(singleQuoted.text).not.toContain("gamma");

    const escapedSingle = scrubSecretsAndPii("token='it\\'s a secret phrase' flag=1");
    expect(escapedSingle.text).toBe("token='[REDACTED:SECRET]' flag=1");
    expect(escapedSingle.text).not.toContain("phrase");

    const colonQuoted = scrubSecretsAndPii('api_key: "part one part two"');
    expect(colonQuoted.text).toBe('api_key: "[REDACTED:SECRET]"');
    expect(colonQuoted.text).not.toContain("part one");

    // Empty quoted values stay intact
    expect(scrubSecretsAndPii('password="" token=\'\'')).toEqual({
      text: 'password="" token=\'\'',
      count: 0,
      categories: [],
    });

    // Unclosed quote does not swallow subsequent lines
    const unclosed = scrubSecretsAndPii('password="unclosed_secret\nother="public_value"');
    expect(unclosed.text).toBe('password="[REDACTED:SECRET]\nother="public_value"');
    expect(unclosed.text).toContain('other="public_value"');
  });

  test("scrubs prefixed secret keys in KV and JSON without false positives", () => {
    const kvInput = [
      "DB_PASSWORD=SyntheticPass123",
      "GITHUB_TOKEN=SyntheticVal123",
      "OPENAI_API_KEY=SyntheticVal123",
      'SERVICE_AUTH_SECRET="synthetic phrase secret"',
      "X-Auth-Token: SyntheticHeaderTok123",
      '--db-password="synthetic cli secret"',
    ].join("\n");

    const kvResult = scrubSecretsAndPii(kvInput);
    expect(kvResult.text).toBe(
      [
        "DB_PASSWORD=[REDACTED:SECRET]",
        "GITHUB_TOKEN=[REDACTED:SECRET]",
        "OPENAI_API_KEY=[REDACTED:SECRET]",
        'SERVICE_AUTH_SECRET="[REDACTED:SECRET]"',
        "X-Auth-Token: [REDACTED:SECRET]",
        '--db-password="[REDACTED:SECRET]"',
      ].join("\n"),
    );
    expect(kvResult.text).not.toContain("Synthetic");
    expect(kvResult.text).not.toContain("phrase");
    expect(kvResult.categories).toEqual(["secret_field"]);
    expect(kvResult.count).toBe(6);

    const jsonInput =
      '{"username": "alice", "db_password": "SyntheticPass123", "service_auth_token": "SyntheticTok123", "auth_secret": "SyntheticSec123", "max_tokens": 4096}';
    const jsonResult = scrubSecretsAndPii(jsonInput);
    expect(jsonResult.text).toBe(
      '{"username": "alice", "db_password": "[REDACTED:SECRET]", "service_auth_token": "[REDACTED:SECRET]", "auth_secret": "[REDACTED:SECRET]", "max_tokens": 4096}',
    );
    expect(jsonResult.categories).toEqual(["secret_field"]);
    expect(jsonResult.count).toBe(3);

    // Negative cases: benign fields must remain completely untouched
    const safeInputs = [
      '{"username": "alice", "max_tokens": 4096, "token_count": "5", "password_min_length": "12"}',
      "max_tokens=4096 token_count=5 password_min_length=12 prompt_tokens=100 secret_name=demo",
    ];
    for (const safe of safeInputs) {
      expect(scrubSecretsAndPii(safe)).toEqual({
        text: safe,
        count: 0,
        categories: [],
      });
    }
  });

  test("scrubPii handles email boundaries equivalently and runs in linear time on long dotted identifiers", () => {
    const referenceEmailRe = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
    const edgeCases = [
      "Contact synthetic.user+tag@sub.example.test today.",
      ".leading.dot@example.test",
      "-leading-hyphen@example.test",
      "a@b.com.c@d.com",
      "a@b.com,c@d.com;e@f.org",
      "trailing.dot@example.com.",
      "trailing.dash@example.com-foo",
      "invalid.tld@example.com1",
      "invalid.underscore@example.co_m",
      "empty.label@.com",
      "double.dot@..com",
      "dots.only...@example.com",
      "alpha@beta.co.uk and call +1-555-010-2000",
      "plain.dotted.identifier.without.at.sign",
      "foo@bar",
      "@@@",
      "x@a.b",
      "x@a.bc",
    ];
    for (const sample of edgeCases) {
      const expectedEmailOnly = sample.replace(referenceEmailRe, "[REDACTED:EMAIL]");
      const res = scrubPii(sample);
      if (!sample.includes("+1-555-010-2000")) {
        expect(res.text).toBe(expectedEmailOnly);
      } else {
        expect(res.text).toContain("[REDACTED:EMAIL]");
        expect(res.text).toContain("[REDACTED:PHONE]");
        expect(res.categories.sort()).toEqual(["pii_email", "pii_phone"]);
      }
    }

    // Long dotted identifier without `@` (previously O(n^2) via `\b` backtracking) must complete fast.
    const longDotted = `${"a.".repeat(100_000)}z`;
    const t0 = performance.now();
    const resNoAt = scrubPii(longDotted);
    const elapsedNoAtMs = performance.now() - t0;
    expect(resNoAt).toEqual({ text: longDotted, count: 0, categories: [] });
    expect(elapsedNoAtMs).toBeLessThan(250);

    // Long dotted identifier followed by a real synthetic email must also run in linear time.
    const longDottedWithEmail = `${"a.".repeat(100_000)} synthetic.user@example.test`;
    const t1 = performance.now();
    const resWithEmail = scrubPii(longDottedWithEmail);
    const elapsedWithEmailMs = performance.now() - t1;
    expect(resWithEmail.count).toBe(1);
    expect(resWithEmail.categories).toEqual(["pii_email"]);
    expect(resWithEmail.text.endsWith(" [REDACTED:EMAIL]")).toBe(true);
    expect(elapsedWithEmailMs).toBeLessThan(250);

    // Adversarial `@` cases: long dotted local part with invalid domain, long dotted invalid domain, many `@`s.
    const adversarialInputs = [
      `${"a.".repeat(100_000)}@invalid`,
      `user@${"a.".repeat(100_000)}`,
      "@".repeat(50_000),
    ];
    for (const input of adversarialInputs) {
      const start = performance.now();
      const res = scrubPii(input);
      const elapsedMs = performance.now() - start;
      expect(res).toEqual({ text: input, count: 0, categories: [] });
      expect(elapsedMs).toBeLessThan(250);
    }
  });
});
