import { describe, expect, test } from "bun:test";
import { EnvLiteralMasker, parseEnvLiterals } from "../src/security/env-masker.ts";
import { scrubSecretsAndPii, shannonEntropy } from "../src/security/scrubber.ts";

describe("Scrubber regression: CONNECTION_STRING_RE multiple credential URLs", () => {
  test("redacts every credential URL regardless of intervening separators", () => {
    const cases = [
      {
        input: "(postgres://u1:DummyPass1@h1/d1)+(postgres://u2:DummyPass2@h2/d2)",
        expected: "(postgres://[REDACTED:CREDENTIALS]@h1/d1)+(postgres://[REDACTED:CREDENTIALS]@h2/d2)",
        leaks: ["DummyPass1", "DummyPass2"],
      },
      {
        input: "https://u1:DummyPass1@a.example|https://u2:DummyPass2@b.example",
        expected: "https://[REDACTED:CREDENTIALS]@a.example|https://[REDACTED:CREDENTIALS]@b.example",
        leaks: ["DummyPass1", "DummyPass2"],
      },
      {
        input: "https://u1:DummyPass1@a.example?next=https://u2:DummyPass2@b.example",
        expected: "https://[REDACTED:CREDENTIALS]@a.example?next=https://[REDACTED:CREDENTIALS]@b.example",
        leaks: ["DummyPass1", "DummyPass2"],
      },
    ];

    for (const { input, expected, leaks } of cases) {
      const res = scrubSecretsAndPii(input, { redactPii: false, redactHighEntropy: false });
      expect(res.text).toBe(expected);
      expect(res.count).toBe(2);
      expect(res.categories).toEqual(["connection_string"]);
      for (const secret of leaks) {
        expect(res.text).not.toContain(secret);
      }

      // Idempotent on second pass
      const again = scrubSecretsAndPii(res.text, { redactPii: false, redactHighEntropy: false });
      expect(again.text).toBe(expected);
      expect(again.count).toBe(0);
    }
  });

  test("preserves non-credential URLs containing @ in paths", () => {
    for (const url of ["https://example.com/@user", "https://example.com:8443/@user"]) {
      const res = scrubSecretsAndPii(url, { redactPii: true });
      expect(res.text).toBe(url);
      expect(res.count).toBe(0);
      expect(res.categories).toEqual([]);
    }
  });
});

describe("Scrubber regression: apostrophe home paths and Windows user prose boundary", () => {
  test("redacts quoted and unquoted home paths with apostrophe usernames completely", () => {
    const cases = [
      {
        input: '"/Users/O\'Brien/project/src/index.ts"',
        expected: '"[REDACTED:HOME]/project/src/index.ts"',
        leaks: ["O'Brien", "'Brien", "Brien"],
      },
      {
        input: String.raw`"C:\Users\O'Brien\project\src\index.ts"`,
        expected: '"[REDACTED:HOME]/project/src/index.ts"',
        leaks: ["O'Brien", "'Brien", "Brien"],
      },
      {
        input: "`/home/o'neil/repo/a.ts`",
        expected: "`[REDACTED:HOME]/repo/a.ts`",
        leaks: ["o'neil", "'neil", "neil"],
      },
      {
        input: String.raw`'/Users/o\'neil/b.ts'`,
        expected: "'[REDACTED:HOME]/b.ts'",
        leaks: ["o\\'neil", "'neil", "neil"],
      },
      {
        input: "'/Users/o'neil/b.ts'",
        expected: "'[REDACTED:HOME]/b.ts'",
        leaks: ["o'neil", "'neil", "neil"],
      },
      {
        input: "/Users/O'Brien/project/src/index.ts",
        expected: "[REDACTED:HOME]/project/src/index.ts",
        leaks: ["O'Brien", "'Brien", "Brien"],
      },
      {
        input: String.raw`C:\Users\O'Brien\project\src\index.ts`,
        expected: "[REDACTED:HOME]/project/src/index.ts",
        leaks: ["O'Brien", "'Brien", "Brien"],
      },
      {
        input: "/home/o'neil/repo/a.ts",
        expected: "[REDACTED:HOME]/repo/a.ts",
        leaks: ["o'neil", "'neil", "neil"],
      },
      {
        input: String.raw`C:\Users\Mary O'Brien\repo\b.ts`,
        expected: "[REDACTED:HOME]/repo/b.ts",
        leaks: ["Mary", "O'Brien", "Brien"],
      },
      {
        input: "C:/Users/Mary O'Brien/repo/b.ts",
        expected: "[REDACTED:HOME]/repo/b.ts",
        leaks: ["Mary", "O'Brien", "Brien"],
      },
    ];

    for (const { input, expected, leaks } of cases) {
      const res = scrubSecretsAndPii(input, { redactPii: false, redactHighEntropy: false });
      expect(res.text).toBe(expected);
      expect(res.count).toBe(1);
      expect(res.categories).toEqual(["local_path"]);
      for (const leak of leaks) {
        expect(res.text).not.toContain(leak);
      }
    }
  });

  test("preserves prose after bare Windows home paths while still masking multi-word Windows paths", () => {
    const bareInProse = scrubSecretsAndPii(
      String.raw`Home dir is C:\Users\alice and exited with code 0`,
      { redactPii: false, redactHighEntropy: false },
    );
    expect(bareInProse.text).toBe("Home dir is [REDACTED:HOME] and exited with code 0");
    expect(bareInProse.count).toBe(1);

    const quotedProse = scrubSecretsAndPii(
      String.raw`"Home dir is C:\Users\alice and exited with code 0"`,
      { redactPii: false, redactHighEntropy: false },
    );
    expect(quotedProse.text).toBe('"Home dir is [REDACTED:HOME] and exited with code 0"');
    expect(quotedProse.count).toBe(1);

    const unquotedMultiWord = scrubSecretsAndPii(
      String.raw`Read C:\Users\Carol Smith\repo\b.ts now`,
      { redactPii: false, redactHighEntropy: false },
    );
    expect(unquotedMultiWord.text).toBe("Read [REDACTED:HOME]/repo/b.ts now");
    expect(unquotedMultiWord.text).not.toContain("Carol");
    expect(unquotedMultiWord.text).not.toContain("Smith");
    expect(unquotedMultiWord.count).toBe(1);

    const forwardSlashMultiWord = scrubSecretsAndPii(
      "C:/Users/Carol Smith/repo/file.ts",
      { redactPii: false, redactHighEntropy: false },
    );
    expect(forwardSlashMultiWord.text).toBe("[REDACTED:HOME]/repo/file.ts");
    expect(forwardSlashMultiWord.text).not.toContain("Carol");
    expect(forwardSlashMultiWord.text).not.toContain("Smith");
    expect(forwardSlashMultiWord.count).toBe(1);

    const forwardSlashInProse = scrubSecretsAndPii(
      "Read C:/Users/Carol Smith/repo/file.ts now",
      { redactPii: false, redactHighEntropy: false },
    );
    expect(forwardSlashInProse.text).toBe("Read [REDACTED:HOME]/repo/file.ts now");
    expect(forwardSlashInProse.text).not.toContain("Carol");
    expect(forwardSlashInProse.text).not.toContain("Smith");
    expect(forwardSlashInProse.count).toBe(1);

    const bareForwardSlashInProse = scrubSecretsAndPii(
      "Home dir is C:/Users/alice and exited with code 0",
      { redactPii: false, redactHighEntropy: false },
    );
    expect(bareForwardSlashInProse.text).toBe("Home dir is [REDACTED:HOME] and exited with code 0");
    expect(bareForwardSlashInProse.count).toBe(1);

    const twoSingleQuoted = scrubSecretsAndPii(
      String.raw`Compare 'C:\Users\alice\' and 'C:\Users\bob'`,
      { redactPii: false, redactHighEntropy: false },
    );
    expect(twoSingleQuoted.text).toBe("Compare '[REDACTED:HOME]/' and '[REDACTED:HOME]'");
    expect(twoSingleQuoted.count).toBe(2);

    // Bare multi-word Windows home paths (both `/` and `\`) redact the entire username.
    const bareMultiWordCases = [
      { input: "C:/Users/Carol Smith", expected: "[REDACTED:HOME]" },
      { input: String.raw`C:\Users\Carol Smith`, expected: "[REDACTED:HOME]" },
      { input: "C:/Users/Carol SMITH", expected: "[REDACTED:HOME]" },
      { input: String.raw`C:\Users\Carol SMITH`, expected: "[REDACTED:HOME]" },
      { input: String.raw`C:\Users\CAROL SMITH`, expected: "[REDACTED:HOME]" },
      { input: String.raw`C:\Users\Carol O'BRIEN`, expected: "[REDACTED:HOME]" },
      { input: String.raw`C:\Users\Carol SMITH-JONES`, expected: "[REDACTED:HOME]" },
      { input: String.raw`C:\Users\Carol ANDERSON`, expected: "[REDACTED:HOME]" },
      { input: String.raw`C:\Users\Mary O'Brien`, expected: "[REDACTED:HOME]" },
      { input: "C:/Users/Carol Smith\nnext line", expected: "[REDACTED:HOME]\nnext line" },
      { input: String.raw`Path (C:\Users\Carol Smith) exists`, expected: "Path ([REDACTED:HOME]) exists" },
      { input: String.raw`"Home dir is C:\Users\Carol Smith"`, expected: '"Home dir is [REDACTED:HOME]"' },
      { input: String.raw`C:\Users\Carol Smith wrote code`, expected: "[REDACTED:HOME] wrote code" },
    ];
    for (const { input, expected } of bareMultiWordCases) {
      const res = scrubSecretsAndPii(input, { redactPii: false, redactHighEntropy: false });
      expect(res.text).toBe(expected);
      expect(res.text).not.toContain("Carol");
      expect(res.text).not.toContain("CAROL");
      expect(res.text).not.toContain("Smith");
      expect(res.text).not.toContain("SMITH");
      expect(res.text).not.toContain("JONES");
      expect(res.text).not.toContain("ANDERSON");
      expect(res.text).not.toContain("Mary");
      expect(res.text).not.toContain("O'Brien");
      expect(res.text).not.toContain("O'BRIEN");
      expect(res.count).toBe(1);
    }

    // Trailing lowercase prose, uppercase connectors, and adjacent paths after bare Windows usernames stay intact.
    const proseCases = [
      { input: String.raw`C:\Users\Alice wrote code`, expected: "[REDACTED:HOME] wrote code", count: 1 },
      { input: String.raw`C:\Users\Alice is ready`, expected: "[REDACTED:HOME] is ready", count: 1 },
      { input: "C:/Users/Alice wrote code", expected: "[REDACTED:HOME] wrote code", count: 1 },
      { input: String.raw`C:\Users\Alice AND C:\Users\Bob`, expected: "[REDACTED:HOME] AND [REDACTED:HOME]", count: 2 },
      { input: String.raw`C:\Users\Alice OR C:\Users\Bob`, expected: "[REDACTED:HOME] OR [REDACTED:HOME]", count: 2 },
      { input: String.raw`C:\Users\Carol SMITH AND C:\Users\Bob JONES`, expected: "[REDACTED:HOME] AND [REDACTED:HOME]", count: 2 },
      { input: String.raw`C:\Users\Alice C:\Users\Bob`, expected: "[REDACTED:HOME] [REDACTED:HOME]", count: 2 },
    ];
    for (const { input, expected, count } of proseCases) {
      const res = scrubSecretsAndPii(input, { redactPii: false, redactHighEntropy: false });
      expect(res.text).toBe(expected);
      expect(res.count).toBe(count);
    }
  });
});

describe("Scrubber regression: high-entropy webhook URL segments and Base64 tokens with slashes", () => {
  test("redacts high-entropy webhook path segments while keeping URL structure", () => {
    const discordSecret = "Ab9xK2mPqR7sT4vW8yZ1nB5cD0fG3hJ6kL";
    const discordUrl = `https://discord.com/api/webhooks/123456789012345678/${discordSecret}`;
    const discordRes = scrubSecretsAndPii(discordUrl, { redactPii: false });
    expect(discordRes.text).toBe("https://discord.com/api/webhooks/123456789012345678/[REDACTED:HIGH_ENTROPY]");
    expect(discordRes.text).not.toContain(discordSecret);
    expect(discordRes.categories).toEqual(["high_entropy"]);
    expect(discordRes.count).toBe(1);

    const slackSecret = "X9aB2cD4eF6gH8iJ0kL2mN4oP6qR";
    const slackUrl = `https://hooks.slack.com/services/T00000000/B00000000/${slackSecret}`;
    const slackRes = scrubSecretsAndPii(slackUrl, { redactPii: false });
    expect(slackRes.text).toBe("https://hooks.slack.com/services/T00000000/B00000000/[REDACTED:HIGH_ENTROPY]");
    expect(slackRes.text).not.toContain(slackSecret);
    expect(slackRes.count).toBe(1);

    const relativeWebhook = `/api/webhooks/123456789012345678/${discordSecret}`;
    const relRes = scrubSecretsAndPii(relativeWebhook, { redactPii: false });
    expect(relRes.text).toBe("/api/webhooks/123456789012345678/[REDACTED:HIGH_ENTROPY]");
    expect(relRes.count).toBe(1);

    // Idempotent on second pass
    const second = scrubSecretsAndPii(discordRes.text, { redactPii: false });
    expect(second.text).toBe(discordRes.text);
    expect(second.count).toBe(0);
  });

  test("redacts standard Base64 secrets containing >= 2 slashes", () => {
    const b64WithPadding = "aB3/dE5fG7hI9/jK1lM3nO5pQ7rS9tU1vW2xY4z=";
    const res1 = scrubSecretsAndPii(`blob=${b64WithPadding}`, { redactPii: false });
    expect(res1.text).toBe("blob=[REDACTED:HIGH_ENTROPY]");
    expect(res1.text).not.toContain(b64WithPadding);
    expect(res1.categories).toEqual(["high_entropy"]);
    expect(res1.count).toBe(1);

    const b64WithPlus = "aB3/dE5fG7+hI9/jK1lM3nO5pQ7rS9tU1vW2xY4z";
    const res2 = scrubSecretsAndPii(`blob=${b64WithPlus}`, { redactPii: false });
    expect(res2.text).toBe("blob=[REDACTED:HIGH_ENTROPY]");
    expect(res2.text).not.toContain(b64WithPlus);
    expect(res2.count).toBe(1);

    // Unpadded Base64 secrets with >= 2 slashes, NO `+`, NO `=`, and every segment < 28 chars,
    // including 32-char digit-free high-entropy tokens (~4.94 bits/char) and tokens whose leading
    // segments look like short path components before a random Base64 tail.
    const digitFree32 = "AbCdEfGhIj/KlMnOpQrStUv/WxYzBDFa";
    expect(digitFree32.length).toBe(32);
    expect(/\d/.test(digitFree32)).toBe(false);
    expect(shannonEntropy(digitFree32)).toBeGreaterThan(4.9);

    const shortPrefixDigitFree32 = "abc/def/GhIjKlMnOpQrStUvWxYzABCD";
    expect(shortPrefixDigitFree32.length).toBe(32);
    expect(/\d/.test(shortPrefixDigitFree32)).toBe(false);
    expect(shannonEntropy(shortPrefixDigitFree32)).toBeGreaterThan(4.9);

    const unpaddedSlashSecrets = [
      "aB3cD5eF7gH9/jK1lM3nO5pQ7/rS9tU1vW2xY4z6",
      "8xK2mP9qR4/vW7yZ1nB5c/D0fG3hJ6kL8m",
      digitFree32,
      shortPrefixDigitFree32,
      "abc/def/aB3cD5eF7gH9jK1lM3nO",
      "abc/GhIjKlMnOpQrStUvWxYzABCD/def",
      "abc/def/GhIjKlMnOpQr/StUvWxYzABCD",
      "AbCdEfGhIjKl/MnOpQrStUvWx/YzAbCdEf",
      "CVaSohjqyeUCFCYz/MQGeZZgnjrkwhI/",
    ];
    for (const secret of unpaddedSlashSecrets) {
      expect(secret.includes("+")).toBe(false);
      expect(secret.includes("=")).toBe(false);
      expect(secret.split("/").length).toBeGreaterThanOrEqual(3);
      for (const seg of secret.split("/")) {
        expect(seg.length).toBeLessThan(28);
      }

      const res = scrubSecretsAndPii(`blob=${secret}`, { redactPii: false });
      expect(res.text).toBe("blob=[REDACTED:HIGH_ENTROPY]");
      expect(res.text).not.toContain(secret);
      for (const seg of secret.split("/").filter(Boolean)) {
        expect(res.text).not.toContain(seg);
      }
      expect(res.categories).toEqual(["high_entropy"]);
      expect(res.count).toBe(1);
    }
  });

  test("does not false-positive normal source file paths or benign URLs", () => {
    const safeInputs = [
      "a/b/c",
      "src/components/Button.tsx",
      "src/security/scrubber.ts",
      "src/components/SomethingLong/index.ts",
      "src/c++/v2/MyComponent123/index.ts",
      "packages/web/src/components/DashboardHeaderPanel/index.tsx",
      "app/v2/Users/ProfileView123/Overview",
      "clientV2/BuildOutput2026/ReleaseCandidate3",
      "frontendV2/UserProfileCard/RenderHelper3",
      "apiClientV2/AuthServiceImpl/TokenCache2026",
      "clientV2/BuildOutputReleaseCandidate3",
      "components/DashboardHeaderPanel",
      "firstVariableName+secondVariableName",
      "https://example.com/api/v2/projects/my-project/settings.json",
      "https://example.com/api/v2/MyProject123/DashboardPanel",
    ];
    for (const safe of safeInputs) {
      const res = scrubSecretsAndPii(safe, { redactPii: false });
      expect(res.text).toBe(safe);
      expect(res.count).toBe(0);
      expect(res.categories).toEqual([]);
    }
  });
});

describe("Scrubber regression: backtick values and single/double-quoted KV keys", () => {
  test("redacts backtick-quoted values including escaped and unterminated backticks", () => {
    const tpl = scrubSecretsAndPii("const api_key = `DummyTemplateSecret99`", {
      redactHighEntropy: false,
    });
    expect(tpl.text).toBe("const api_key = `[REDACTED:SECRET]`");
    expect(tpl.count).toBe(1);
    expect(tpl.categories).toEqual(["secret_field"]);

    const assign = scrubSecretsAndPii("password=`DummyBacktickSecret99`", {
      redactHighEntropy: false,
    });
    expect(assign.text).toBe("password=`[REDACTED:SECRET]`");
    expect(assign.count).toBe(1);

    const escaped = scrubSecretsAndPii("token=`part \\`one\\` part two` flag=1", {
      redactHighEntropy: false,
    });
    expect(escaped.text).toBe("token=`[REDACTED:SECRET]` flag=1");
    expect(escaped.text).not.toContain("part");
    expect(escaped.count).toBe(1);

    const unterminated = scrubSecretsAndPii("db_password: `alpha beta gamma\nnext_key: visible", {
      redactHighEntropy: false,
    });
    expect(unterminated.text).toBe("db_password: `[REDACTED:SECRET]\nnext_key: visible");
    expect(unterminated.count).toBe(1);

    // Empty backtick value stays untouched
    const empty = scrubSecretsAndPii("password=``", { redactHighEntropy: false });
    expect(empty.text).toBe("password=``");
    expect(empty.count).toBe(0);
  });

  test("redacts single-quoted and double-quoted keys with quoted or unquoted values", () => {
    const pyDict = scrubSecretsAndPii("{'password': 'DummyPySecret99', 'api_key': 'DummyPyKey99'}", {
      redactHighEntropy: false,
    });
    expect(pyDict.text).toBe("{'password': '[REDACTED:SECRET]', 'api_key': '[REDACTED:SECRET]'}");
    expect(pyDict.text).not.toContain("DummyPySecret99");
    expect(pyDict.text).not.toContain("DummyPyKey99");
    expect(pyDict.count).toBe(2);

    const yamlUnquoted = scrubSecretsAndPii('"password": DummyYamlUnquoted99', {
      redactHighEntropy: false,
    });
    expect(yamlUnquoted.text).toBe('"password": [REDACTED:SECRET]');
    expect(yamlUnquoted.count).toBe(1);

    const mixed = scrubSecretsAndPii(
      `'secret': "DummyMixed1", "token": \`DummyMixed2\`, 'client_secret': DummyMixed3`,
      { redactHighEntropy: false },
    );
    expect(mixed.text).toBe(
      `'secret': "[REDACTED:SECRET]", "token": \`[REDACTED:SECRET]\`, 'client_secret': [REDACTED:SECRET]`,
    );
    expect(mixed.count).toBe(3);

    // Idempotent and does not double-count JSON secret fields
    const json = scrubSecretsAndPii('{"password": "DummyJsonSecret99"}', {
      redactHighEntropy: false,
    });
    expect(json.text).toBe('{"password": "[REDACTED:SECRET]"}');
    expect(json.count).toBe(1);
    expect(scrubSecretsAndPii(json.text, { redactHighEntropy: false }).count).toBe(0);
    expect(scrubSecretsAndPii(pyDict.text, { redactHighEntropy: false }).count).toBe(0);

    // Benign quoted keys remain untouched
    const safe = "{'username': 'alice', 'max_tokens': 4096, 'token_count': '5'}";
    expect(scrubSecretsAndPii(safe, { redactHighEntropy: false })).toEqual({
      text: safe,
      count: 0,
      categories: [],
    });
  });
});

describe("Env masker regression: escaped double quotes, continuation worklist, and single-pass masking", () => {
  test("extracts raw, newline-expanded, and unescaped forms for double-quoted values with \\\" and \\\\", () => {
    const content = 'ESCAPED_SECRET="dummy-esc\\"aped\\\\dir\\nline2"\n';
    const parsed = parseEnvLiterals(content);

    const rawEsc = 'dummy-esc\\"aped\\\\dir\\nline2';
    const nlExpanded = 'dummy-esc\\"aped\\\\dir\nline2';
    const unescapedRaw = 'dummy-esc"aped\\dir\\nline2';
    const unescapedExpanded = 'dummy-esc"aped\\dir\nline2';

    expect(parsed).toContain(rawEsc);
    expect(parsed).toContain(nlExpanded);
    expect(parsed).toContain(unescapedRaw);
    expect(parsed).toContain(unescapedExpanded);

    const masker = new EnvLiteralMasker(parsed);
    for (const variant of [rawEsc, nlExpanded, unescapedRaw, unescapedExpanded]) {
      const res = masker.mask(`leaked=${variant}`);
      expect(res.text).toBe("leaked=[REDACTED:ENV]");
      expect(res.count).toBe(1);
    }
  });

  test("does not skip subsequent secrets when close and escapeAwareClose land on different lines", () => {
    const content = [
      'A="foo\\"',
      'B="',
      "REAL_SECRET=DummySecretAfterEscClose99",
      '# "',
    ].join("\n");

    const parsed = parseEnvLiterals(content);
    expect(parsed).toContain("DummySecretAfterEscClose99");

    const masker = new EnvLiteralMasker(parsed);
    const masked = masker.mask("token=DummySecretAfterEscClose99");
    expect(masked.text).toBe("token=[REDACTED:ENV]");
    expect(masked.count).toBe(1);
  });

  test("handles many escaped-quote lines in linear time without quadratic blowup", () => {
    const lines: string[] = [];
    for (let i = 0; i < 200; i += 1) {
      lines.push(`K_${i}="val_${i}\\"`);
    }
    lines.push("FINAL_SECRET=DummyFinalSecretValue99");
    const start = performance.now();
    const parsed = parseEnvLiterals(lines.join("\n"));
    const elapsedMs = performance.now() - start;

    expect(parsed).toContain("DummyFinalSecretValue99");
    expect(elapsedMs).toBeLessThan(200);
  });

  test("EnvLiteralMasker.mask performs a single non-overlapping pass and never self-corrupts [REDACTED:ENV]", () => {
    const masker = new EnvLiteralMasker([
      "SUPER_SECRET_1234",
      "REDACTED",
      "ENV]",
      "[REDACTED:ENV]",
    ]);

    const res = masker.mask("a=SUPER_SECRET_1234 b=REDACTED c=ENV] d=[REDACTED:ENV]");
    expect(res.text).toBe("a=[REDACTED:ENV] b=[REDACTED:ENV] c=[REDACTED:ENV] d=[REDACTED:ENV]");
    expect(res.count).toBe(4);

    // Special regex metacharacters in env literals are matched literally
    const metaMasker = new EnvLiteralMasker(["s$cr(e)t+[a-z]*?"]);
    const metaRes = metaMasker.mask("val=s$cr(e)t+[a-z]*? ok");
    expect(metaRes.text).toBe("val=[REDACTED:ENV] ok");
    expect(metaRes.count).toBe(1);
  });

  test("EnvLiteralMasker.mask merges overlapping literals starting at different positions without leaking suffixes", () => {
    const overlapMasker = new EnvLiteralMasker(["ABCD", "CDdummyCredential"]);

    const direct = overlapMasker.mask("ABCDdummyCredential");
    expect(direct.text).toBe("[REDACTED:ENV]");
    expect(direct.count).toBe(1);
    expect(direct.text).not.toContain("ABCD");
    expect(direct.text).not.toContain("CDdummyCredential");
    expect(direct.text).not.toContain("dummyCredential");

    const embedded = overlapMasker.mask("auth=ABCDdummyCredential ok");
    expect(embedded.text).toBe("auth=[REDACTED:ENV] ok");
    expect(embedded.count).toBe(1);
    expect(embedded.text).not.toContain("dummyCredential");

    // Chained overlaps across three literals merge into one covered span
    const chainMasker = new EnvLiteralMasker(["ABCD", "CDEF", "EFGH"]);
    const chain = chainMasker.mask("val=ABCDEFGH!");
    expect(chain.text).toBe("val=[REDACTED:ENV]!");
    expect(chain.count).toBe(1);

    // Enclosing super-match merges multiple earlier non-overlapping spans
    const enclosingMasker = new EnvLiteralMasker(["ABCD", "EFGH", "BCDEFGHI"]);
    const enclosing = enclosingMasker.mask("ABCDEFGHI");
    expect(enclosing.text).toBe("[REDACTED:ENV]");
    expect(enclosing.count).toBe(1);

    // Self-overlapping literal does not leave a trailing fragment exposed
    const selfOverlap = new EnvLiteralMasker(["ABAB"]);
    const selfRes = selfOverlap.mask("ABABAB");
    expect(selfRes.text).toBe("[REDACTED:ENV]");
    expect(selfRes.count).toBe(1);
    expect(selfRes.text).not.toContain("AB");

    // Adjacent non-overlapping occurrences count independently and leave nothing exposed
    const adjacent = new EnvLiteralMasker(["ABCD"]);
    const adjRes = adjacent.mask("ABCDABCD");
    expect(adjRes.text).toBe("[REDACTED:ENV][REDACTED:ENV]");
    expect(adjRes.count).toBe(2);
  });
});
