import { describe, expect, test } from "bun:test";
import { EnvLiteralMasker, parseEnvLiterals } from "../src/security/env-masker.ts";
import { RedactionPipeline } from "../src/security/projection.ts";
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

  test("redacts connection strings with apostrophes in userinfo while preserving surrounding quotes", () => {
    const cases = [
      {
        input: "postgres://user:demo',pass@localhost/db",
        expected: "postgres://[REDACTED:CREDENTIALS]@localhost/db",
        leaks: ["demo',pass", "demo", "pass"],
      },
      {
        input: "'postgres://user:demo',pass@localhost/db'",
        expected: "'postgres://[REDACTED:CREDENTIALS]@localhost/db'",
        leaks: ["demo',pass", "demo", "pass"],
      },
      {
        input: "'postgres://user:demo';more@localhost/db'",
        expected: "'postgres://[REDACTED:CREDENTIALS]@localhost/db'",
        leaks: ["demo';more", "demo", "more"],
      },
      {
        input: "'postgres://user:demo';more@localhost'",
        expected: "'postgres://[REDACTED:CREDENTIALS]@localhost'",
        leaks: ["demo';more", "demo", "more"],
      },
      {
        input: "postgres://user:demo';more@localhost/db",
        expected: "postgres://[REDACTED:CREDENTIALS]@localhost/db",
        leaks: ["demo';more", "demo", "more"],
      },
      {
        input: "'postgres://user:demo';pass=123@localhost:5432/db'",
        expected: "'postgres://[REDACTED:CREDENTIALS]@localhost:5432/db'",
        leaks: ["demo';pass=123", "demo", "pass=123"],
      },
      {
        input: "'postgres://user:demo')more@localhost/db'",
        expected: "'postgres://[REDACTED:CREDENTIALS]@localhost/db'",
        leaks: ["demo')more", "demo", "more"],
      },
      {
        input: "postgres://u:demo,'abc@localhost/db",
        expected: "postgres://[REDACTED:CREDENTIALS]@localhost/db",
        leaks: ["demo,'abc", "demo", "abc"],
      },
      {
        input: "postgres://u:demo;'abc@localhost/db",
        expected: "postgres://[REDACTED:CREDENTIALS]@localhost/db",
        leaks: ["demo;'abc", "demo", "abc"],
      },
      {
        input: "'postgres://u:demo,'abc@localhost/db'",
        expected: "'postgres://[REDACTED:CREDENTIALS]@localhost/db'",
        leaks: ["demo,'abc", "demo", "abc"],
      },
      {
        input: "'postgres://u:demo;'abc@localhost/db'",
        expected: "'postgres://[REDACTED:CREDENTIALS]@localhost/db'",
        leaks: ["demo;'abc", "demo", "abc"],
      },
      {
        input: "'postgres://u:demo,'abc@localhost'",
        expected: "'postgres://[REDACTED:CREDENTIALS]@localhost'",
        leaks: ["demo,'abc", "demo", "abc"],
      },
      {
        input: "postgres://u:demo,'abc'@localhost/db",
        expected: "postgres://[REDACTED:CREDENTIALS]@localhost/db",
        leaks: ["demo,'abc'", "demo", "abc"],
      },
      {
        input: "postgres://u:demo,'abc',def@localhost/db",
        expected: "postgres://[REDACTED:CREDENTIALS]@localhost/db",
        leaks: ["demo,'abc',def", "demo", "abc", "def"],
      },
      {
        input: "postgres://user:p@ss,word@localhost/db",
        expected: "postgres://[REDACTED:CREDENTIALS]@localhost/db",
        leaks: ["p@ss,word", "word"],
      },
      {
        input: "postgres://user:demo'pass@localhost/db",
        expected: "postgres://[REDACTED:CREDENTIALS]@localhost/db",
        leaks: ["demo'pass", "demo", "pass"],
      },
      {
        input: "'postgres://user:demo'pass@localhost/db'",
        expected: "'postgres://[REDACTED:CREDENTIALS]@localhost/db'",
        leaks: ["demo'pass", "demo", "pass"],
      },
      {
        input: String.raw`'postgres://user:demo\'pass@localhost/db'`,
        expected: "'postgres://[REDACTED:CREDENTIALS]@localhost/db'",
        leaks: ["demo", "pass"],
      },
      {
        input: "'postgres://user:pass@localhost/db'",
        expected: "'postgres://[REDACTED:CREDENTIALS]@localhost/db'",
        leaks: ["user:pass", "pass"],
      },
      {
        input: `"postgres://user:demo'pass@localhost/db"`,
        expected: '"postgres://[REDACTED:CREDENTIALS]@localhost/db"',
        leaks: ["demo'pass", "demo", "pass"],
      },
      {
        input: "postgres://o'neil:demo'pass@localhost/db",
        expected: "postgres://[REDACTED:CREDENTIALS]@localhost/db",
        leaks: ["o'neil", "demo'pass"],
      },
      {
        input: "redis://:demo'pass@localhost:6379",
        expected: "redis://[REDACTED:CREDENTIALS]@localhost:6379",
        leaks: ["demo'pass"],
      },
      {
        input: "mongodb+srv://user:demo'pass@cluster.example.invalid/db",
        expected: "mongodb+srv://[REDACTED:CREDENTIALS]@cluster.example.invalid/db",
        leaks: ["demo'pass"],
      },
      {
        input: "mysql://user:demo'pass@db.internal:3306/app",
        expected: "mysql://[REDACTED:CREDENTIALS]@db.internal:3306/app",
        leaks: ["demo'pass"],
      },
      {
        input: "https://user:demo'pass@git.example.invalid/repo.git",
        expected: "https://[REDACTED:CREDENTIALS]@git.example.invalid/repo.git",
        leaks: ["demo'pass"],
      },
    ];

    for (const { input, expected, leaks } of cases) {
      // Default scrubber options
      const res = scrubSecretsAndPii(input);
      expect(res.text).toBe(expected);
      expect(res.count).toBe(1);
      expect(res.categories).toEqual(["connection_string"]);
      for (const secret of leaks) {
        expect(res.text).not.toContain(secret);
      }

      // Idempotent on second pass
      const again = scrubSecretsAndPii(res.text);
      expect(again.text).toBe(expected);
      expect(again.count).toBe(0);
    }

    // Multiple single-quoted credential URLs with apostrophes on one line
    const multi = scrubSecretsAndPii(
      "'postgres://u1:d'p1@h1/d1','redis://:d'p2@h2:6379'",
      { redactPii: false, redactHighEntropy: false },
    );
    expect(multi.text).toBe(
      "'postgres://[REDACTED:CREDENTIALS]@h1/d1','redis://[REDACTED:CREDENTIALS]@h2:6379'",
    );
    expect(multi.count).toBe(2);

    // Bounded single-quoted URI followed by another single-quoted token stays strictly bounded
    const bounded = scrubSecretsAndPii("'postgres://u:p@host', 'other'", {
      redactPii: false,
      redactHighEntropy: false,
    });
    expect(bounded.text).toBe("'postgres://[REDACTED:CREDENTIALS]@host', 'other'");
    expect(bounded.count).toBe(1);

    // Unquoted credential URI followed immediately by a single-quoted email token redacts only the URI credentials
    const credBeforeQuotedEmail = scrubSecretsAndPii(
      "postgres://u:DummyPass@host,'alice@example.com'",
      { redactPii: false, redactHighEntropy: false },
    );
    expect(credBeforeQuotedEmail.text).toBe(
      "postgres://[REDACTED:CREDENTIALS]@host,'alice@example.com'",
    );
    expect(credBeforeQuotedEmail.count).toBe(1);

    // Adjacent single-quoted non-credential URLs and emails must never be misclassified as credentials
    const nonCredentialAdjacent = [
      "['https://example.com:8443','alice@example.com']",
      "{'url':'postgres://localhost:5432','email':'bob@example.com'}",
      "{'https://example.com:8443':'alice@example.com'}",
      "'https://example.com:8443'+'alice@example.com'",
      "url=https://example.com:8443,'alice@example.com'",
      "url=https://example.com:8443;'alice@example.com'",
      "url=https://example.com:8443,'alice@example.com',other",
      "url='https://example.com:8443';email='alice@example.com'",
      "url='https://example.com:8443',email='alice@example.com'",
      "'https://example.com:8443';'alice@example.com'",
      "const u = 'https://example.com:8443';",
      "https://localhost:8443?contact=alice@example.invalid",
      "https://localhost:8443#contact=alice@example.invalid",
    ];
    for (const safe of nonCredentialAdjacent) {
      const res = scrubSecretsAndPii(safe, { redactPii: false, redactHighEntropy: false });
      expect(res.text).toBe(safe);
      expect(res.count).toBe(0);
      expect(res.categories).toEqual([]);
    }

    // Query-string emails must never cross `?` into authority credential redaction even with PII enabled
    const queryEmailWithPii = scrubSecretsAndPii(
      "https://localhost:8443?contact=alice@example.invalid",
      { redactPii: true, redactHighEntropy: false },
    );
    expect(queryEmailWithPii.text).toBe("https://localhost:8443?contact=[REDACTED:EMAIL]");
    expect(queryEmailWithPii.categories).toEqual(["pii_email"]);
    expect(queryEmailWithPii.count).toBe(1);

    // Authority credentials before a query-string email redact only userinfo@ and keep host, port, and query intact
    const credAndQuery = scrubSecretsAndPii(
      "postgres://user:demo',pass@localhost:5432?contact=alice@example.invalid",
      { redactPii: false, redactHighEntropy: false },
    );
    expect(credAndQuery.text).toBe(
      "postgres://[REDACTED:CREDENTIALS]@localhost:5432?contact=alice@example.invalid",
    );
    expect(credAndQuery.categories).toEqual(["connection_string"]);
    expect(credAndQuery.count).toBe(1);
  });

  test("redacts credentials containing ^ or | in userinfo while keeping pipe-separated URLs bounded", () => {
    const singleCredCases = [
      {
        input: "https://demo:dummy^value@host/db",
        expected: "https://[REDACTED:CREDENTIALS]@host/db",
        leaks: ["dummy^value", "dummy", "value"],
      },
      {
        input: "https://demo:dummy|value@host/db",
        expected: "https://[REDACTED:CREDENTIALS]@host/db",
        leaks: ["dummy|value", "dummy", "value"],
      },
      {
        input: "https://demo:123|value@host/db",
        expected: "https://[REDACTED:CREDENTIALS]@host/db",
        leaks: ["123|value", "value"],
      },
      {
        input: "https://demo:123|value@example.invalid",
        expected: "https://[REDACTED:CREDENTIALS]@example.invalid",
        leaks: ["123|value", "value"],
      },
      {
        input: "https://alice.smith:443|dummy@db.example",
        expected: "https://[REDACTED:CREDENTIALS]@db.example",
        leaks: ["alice.smith", "443|dummy", "dummy"],
      },
      {
        input: "https://alice.smith:443|secret@db.example/app",
        expected: "https://[REDACTED:CREDENTIALS]@db.example/app",
        leaks: ["443|secret", "secret"],
      },
      {
        input: "https://alice.smith:443|secret@db.example:5432",
        expected: "https://[REDACTED:CREDENTIALS]@db.example:5432",
        leaks: ["443|secret", "secret"],
      },
      {
        input: "https://u1:DummyPass1@example.invalid:443|ops@example.invalid",
        expected: "https://[REDACTED:CREDENTIALS]@example.invalid",
        leaks: ["DummyPass1", "443|ops"],
      },
      {
        input: "https://demo:dummy^val|more@host/db",
        expected: "https://[REDACTED:CREDENTIALS]@host/db",
        leaks: ["dummy^val|more", "dummy", "more"],
      },
      {
        input: "https://user|1:pass^2@host/db",
        expected: "https://[REDACTED:CREDENTIALS]@host/db",
        leaks: ["user|1", "pass^2"],
      },
      {
        input: "https://u:p@ss|word@host/db",
        expected: "https://[REDACTED:CREDENTIALS]@host/db",
        leaks: ["p@ss|word", "word"],
      },
      {
        input: "https://u:p@ss^word@host/db",
        expected: "https://[REDACTED:CREDENTIALS]@host/db",
        leaks: ["p@ss^word", "word"],
      },
      {
        input: "'https://demo:dummy^value@host/db'",
        expected: "'https://[REDACTED:CREDENTIALS]@host/db'",
        leaks: ["dummy^value"],
      },
      {
        input: "'https://demo:dummy|value@host/db'",
        expected: "'https://[REDACTED:CREDENTIALS]@host/db'",
        leaks: ["dummy|value"],
      },
      {
        input: "postgres://demo:dummy^value@localhost:5432/db",
        expected: "postgres://[REDACTED:CREDENTIALS]@localhost:5432/db",
        leaks: ["dummy^value"],
      },
      {
        input: "postgres://demo:dummy|value@localhost:5432/db",
        expected: "postgres://[REDACTED:CREDENTIALS]@localhost:5432/db",
        leaks: ["dummy|value"],
      },
      {
        input: "https://a.example:8443|https://u2:DummyPass2@b.example",
        expected: "https://a.example:8443|https://[REDACTED:CREDENTIALS]@b.example",
        leaks: ["DummyPass2"],
      },
      {
        input: "https://u1:DummyPass1@a.example|'alice@example.com'",
        expected: "https://[REDACTED:CREDENTIALS]@a.example|'alice@example.com'",
        leaks: ["DummyPass1"],
      },
    ];

    for (const { input, expected, leaks } of singleCredCases) {
      const res = scrubSecretsAndPii(input, { redactPii: false, redactHighEntropy: false });
      expect(res.text).toBe(expected);
      expect(res.count).toBe(1);
      expect(res.categories).toEqual(["connection_string"]);
      for (const secret of leaks) {
        expect(res.text).not.toContain(secret);
      }
      const again = scrubSecretsAndPii(res.text, { redactPii: false, redactHighEntropy: false });
      expect(again.text).toBe(expected);
      expect(again.count).toBe(0);
    }

    const multiPipeCases = [
      {
        input: "https://u1:p1@a.example/x|https://u2:p2@b.example/y",
        expected: "https://[REDACTED:CREDENTIALS]@a.example/x|https://[REDACTED:CREDENTIALS]@b.example/y",
        leaks: ["u1:p1", "u2:p2"],
      },
      {
        input: "https://demo:dummy|value@a.example|https://demo2:dummy2^value2@b.example/db",
        expected: "https://[REDACTED:CREDENTIALS]@a.example|https://[REDACTED:CREDENTIALS]@b.example/db",
        leaks: ["dummy|value", "dummy2^value2"],
      },
      {
        input: "https://alice.smith:443|dummy@db.example|https://u2:DummyPass2@b.example/y",
        expected:
          "https://[REDACTED:CREDENTIALS]@db.example|https://[REDACTED:CREDENTIALS]@b.example/y",
        leaks: ["443|dummy", "DummyPass2"],
      },
    ];

    for (const { input, expected, leaks } of multiPipeCases) {
      const res = scrubSecretsAndPii(input, { redactPii: false, redactHighEntropy: false });
      expect(res.text).toBe(expected);
      expect(res.count).toBe(2);
      expect(res.categories).toEqual(["connection_string"]);
      for (const secret of leaks) {
        expect(res.text).not.toContain(secret);
      }
      const again = scrubSecretsAndPii(res.text, { redactPii: false, redactHighEntropy: false });
      expect(again.text).toBe(expected);
      expect(again.count).toBe(0);
    }

    const nonCredentialPipeCases = [
      "https://a.example:443|https://b.example",
      "https://a.example/x|https://b.example/y",
      "https://a.example/x|https://b.example/y contact@example.invalid",
      "https://example.invalid:443 | ops@example.invalid",
      "| https://example.invalid:443 | ops@example.invalid |",
      "url=https://example.com:8443|'alice@example.com'",
      "'https://example.com:8443'|'alice@example.com'",
      'url=https://example.com:8443|"alice@example.com"',
      "url=https://example.com:8443|<alice@example.com>",
    ];

    for (const safe of nonCredentialPipeCases) {
      const res = scrubSecretsAndPii(safe, { redactPii: false, redactHighEntropy: false });
      expect(res.text).toBe(safe);
      expect(res.count).toBe(0);
      expect(res.categories).toEqual([]);
    }

    // With PII enabled, spaced pipe / Markdown table cell redacts only the email
    const spacedPipeEmailWithPii = scrubSecretsAndPii(
      "https://example.invalid:443 | ops@example.invalid",
      {
        redactPii: true,
        redactHighEntropy: false,
      },
    );
    expect(spacedPipeEmailWithPii.text).toBe("https://example.invalid:443 | [REDACTED:EMAIL]");
    expect(spacedPipeEmailWithPii.count).toBe(1);
    expect(spacedPipeEmailWithPii.categories).toEqual(["pii_email"]);

    // With PII enabled, valid WHATWG pipe-password URLs still redact as credentials
    for (const { input, expected } of [
      {
        input: "https://alice.smith:443|dummy@db.example",
        expected: "https://[REDACTED:CREDENTIALS]@db.example",
      },
      {
        input: "https://alice.smith:443|secret@db.example/app",
        expected: "https://[REDACTED:CREDENTIALS]@db.example/app",
      },
      {
        input: "https://alice.smith:443|secret@db.example:5432",
        expected: "https://[REDACTED:CREDENTIALS]@db.example:5432",
      },
    ]) {
      const pipeCredWithPii = scrubSecretsAndPii(input, {
        redactPii: true,
        redactHighEntropy: false,
      });
      expect(pipeCredWithPii.text).toBe(expected);
      expect(pipeCredWithPii.count).toBe(1);
      expect(pipeCredWithPii.categories).toEqual(["connection_string"]);
    }
  });

  test('redacts URL credentials containing ", `, <, or > while preserving non-credential wrapped URLs', () => {
    const specialCharCredCases = [
      {
        input: "https://demo:dummy<tail@host.invalid/path",
        expected: "https://[REDACTED:CREDENTIALS]@host.invalid/path",
        leaks: ["dummy<tail", "dummy", "tail"],
      },
      {
        input: "https://demo:dummy>tail@host.invalid/path",
        expected: "https://[REDACTED:CREDENTIALS]@host.invalid/path",
        leaks: ["dummy>tail", "dummy", "tail"],
      },
      {
        input: 'https://demo:dummy"tail@host.invalid/path',
        expected: "https://[REDACTED:CREDENTIALS]@host.invalid/path",
        leaks: ['dummy"tail', "dummy", "tail"],
      },
      {
        input: "https://demo:dummy`tail@host.invalid/path",
        expected: "https://[REDACTED:CREDENTIALS]@host.invalid/path",
        leaks: ["dummy`tail", "dummy", "tail"],
      },
      {
        input: 'https://demo:dummy"<`>tail@host.invalid/path',
        expected: "https://[REDACTED:CREDENTIALS]@host.invalid/path",
        leaks: ["dummy", "tail"],
      },
      {
        input: "https://demo:dummy<tail@host.invalid",
        expected: "https://[REDACTED:CREDENTIALS]@host.invalid",
        leaks: ["dummy<tail", "dummy", "tail"],
      },
      {
        input: "https://demo:dummy>tail@host.invalid",
        expected: "https://[REDACTED:CREDENTIALS]@host.invalid",
        leaks: ["dummy>tail", "dummy", "tail"],
      },
      {
        input: 'https://demo:dummy"tail@host.invalid',
        expected: "https://[REDACTED:CREDENTIALS]@host.invalid",
        leaks: ['dummy"tail', "dummy", "tail"],
      },
      {
        input: "https://demo:dummy`tail@host.invalid",
        expected: "https://[REDACTED:CREDENTIALS]@host.invalid",
        leaks: ["dummy`tail", "dummy", "tail"],
      },
      {
        input: "<https://demo:dummy<tail@host.invalid/path>",
        expected: "<https://[REDACTED:CREDENTIALS]@host.invalid/path>",
        leaks: ["dummy<tail", "dummy", "tail"],
      },
      {
        input: "<https://demo:dummy>tail@host.invalid/path>",
        expected: "<https://[REDACTED:CREDENTIALS]@host.invalid/path>",
        leaks: ["dummy>tail", "dummy", "tail"],
      },
      {
        input: "<https://demo:dummy<tail@host.invalid>",
        expected: "<https://[REDACTED:CREDENTIALS]@host.invalid>",
        leaks: ["dummy<tail", "dummy", "tail"],
      },
      {
        input: "<https://demo:dummy>tail@host.invalid>",
        expected: "<https://[REDACTED:CREDENTIALS]@host.invalid>",
        leaks: ["dummy>tail", "dummy", "tail"],
      },
      {
        input: "<https://demo:dummy<tail@host.invalid> trailing text",
        expected: "<https://[REDACTED:CREDENTIALS]@host.invalid> trailing text",
        leaks: ["dummy<tail", "dummy", "tail"],
      },
      {
        input: "<https://demo:dummy<tail@host.invalid>,<ops@b.example>",
        expected: "<https://[REDACTED:CREDENTIALS]@host.invalid>,<ops@b.example>",
        leaks: ["dummy<tail", "dummy", "tail"],
      },
      {
        input: '"https://demo:dummy\\"tail@host.invalid/path"',
        expected: '"https://[REDACTED:CREDENTIALS]@host.invalid/path"',
        leaks: ["dummy", "tail"],
      },
      {
        input: '"https://demo:dummy"tail@host.invalid/path"',
        expected: '"https://[REDACTED:CREDENTIALS]@host.invalid/path"',
        leaks: ["dummy", "tail"],
      },
      {
        input: "`https://demo:dummy`tail@host.invalid/path`",
        expected: "`https://[REDACTED:CREDENTIALS]@host.invalid/path`",
        leaks: ["dummy", "tail"],
      },
      {
        input: "`https://demo:dummy<tail@host.invalid/path`",
        expected: "`https://[REDACTED:CREDENTIALS]@host.invalid/path`",
        leaks: ["dummy", "tail"],
      },
      {
        input: '{"url":"https://demo:dummy\\"tail@host.invalid","email":"ops@b.example"}',
        expected: '{"url":"https://[REDACTED:CREDENTIALS]@host.invalid","email":"ops@b.example"}',
        leaks: ["dummy", "tail"],
      },
      {
        input: '{"url":"https://demo:dummy<tail@host.invalid","email":"ops@b.example"}',
        expected: '{"url":"https://[REDACTED:CREDENTIALS]@host.invalid","email":"ops@b.example"}',
        leaks: ["dummy", "tail"],
      },
      {
        input: "postgres://demo:dummy<tail@localhost:5432/db",
        expected: "postgres://[REDACTED:CREDENTIALS]@localhost:5432/db",
        leaks: ["dummy<tail", "dummy", "tail"],
      },
    ];

    for (const { input, expected, leaks } of specialCharCredCases) {
      const res = scrubSecretsAndPii(input, { redactPii: false, redactHighEntropy: false });
      expect(res.text).toBe(expected);
      expect(res.count).toBe(1);
      expect(res.categories).toEqual(["connection_string"]);
      for (const secret of leaks) {
        expect(res.text).not.toContain(secret);
      }
      const again = scrubSecretsAndPii(res.text, { redactPii: false, redactHighEntropy: false });
      expect(again.text).toBe(expected);
      expect(again.count).toBe(0);
    }

    const nonCredentialWrappedCases = [
      "<https://a.example>",
      "<https://a.example:443>",
      '"https://a.example"',
      '"https://a.example:443"',
      "`https://a.example`",
      "`https://a.example:443`",
      "<https://a.example> ops@b.example",
      '"https://a.example" ops@b.example',
      "`https://a.example` ops@b.example",
      '{"url":"https://a.example:443","email":"ops@b.example"}',
      '["https://example.com:8443","alice@example.com"]',
      '{"https://example.com:8443":"alice@example.com"}',
      '<a href="https://a.example:443">ops@b.example</a>',
      "<https://a.example:443>,<ops@b.example>",
      "<https://a.example:443><ops@b.example>",
      "`https://a.example:443`,`ops@b.example`",
      'url=https://a.example:443,"ops@b.example"',
      "url=https://a.example:443,`ops@b.example`",
      "url=https://a.example:443,<ops@b.example>",
      'url="https://a.example:443",email="ops@b.example"',
    ];

    for (const safe of nonCredentialWrappedCases) {
      const res = scrubSecretsAndPii(safe, { redactPii: false, redactHighEntropy: false });
      expect(res.text).toBe(safe);
      expect(res.count).toBe(0);
      expect(res.categories).toEqual([]);
    }
  });

  test("redacts URL credentials containing { or } while preserving surrounding brace structures", () => {
    const braceCredCases = [
      {
        input: "https://demo:dummy{value}@example.invalid/db",
        expected: "https://[REDACTED:CREDENTIALS]@example.invalid/db",
        leaks: ["dummy{value}", "dummy", "value"],
      },
      {
        input: "https://demo:dummy}value@example.invalid/db",
        expected: "https://[REDACTED:CREDENTIALS]@example.invalid/db",
        leaks: ["dummy}value", "dummy", "value"],
      },
      {
        input: "https://demo:dummy{value@example.invalid/db",
        expected: "https://[REDACTED:CREDENTIALS]@example.invalid/db",
        leaks: ["dummy{value", "dummy", "value"],
      },
      {
        input: "https://u{1}:p}2@example.invalid/db",
        expected: "https://[REDACTED:CREDENTIALS]@example.invalid/db",
        leaks: ["u{1}", "p}2"],
      },
      {
        input: "postgres://demo:dummy{a:b}@localhost:5432/db",
        expected: "postgres://[REDACTED:CREDENTIALS]@localhost:5432/db",
        leaks: ["dummy{a:b}"],
      },
      {
        input: "{url: https://demo:dummy{value}@example.invalid}",
        expected: "{url: https://[REDACTED:CREDENTIALS]@example.invalid}",
        leaks: ["dummy{value}"],
      },
      {
        input: "{url:https://demo:dummy{value}@example.invalid},email:ops@b.example",
        expected: "{url:https://[REDACTED:CREDENTIALS]@example.invalid},email:ops@b.example",
        leaks: ["dummy{value}"],
      },
      {
        input: "{url:https://demo:dummy{value@example.invalid},email:ops@b.example",
        expected: "{url:https://[REDACTED:CREDENTIALS]@example.invalid},email:ops@b.example",
        leaks: ["dummy{value"],
      },
      {
        input: "https://demo:dummy{value}@example.invalid/db?k=v#frag",
        expected: "https://[REDACTED:CREDENTIALS]@example.invalid/db?k=v#frag",
        leaks: ["dummy{value}"],
      },
      {
        input: "https://demo:dummy}value@example.invalid/db?email=ops@b.example#frag",
        expected: "https://[REDACTED:CREDENTIALS]@example.invalid/db?email=ops@b.example#frag",
        leaks: ["dummy}value"],
      },
      {
        input: "https://demo:a{b@c}@example.invalid/db?q=1#top",
        expected: "https://[REDACTED:CREDENTIALS]@example.invalid/db?q=1#top",
        leaks: ["a{b@c}"],
      },
    ];

    for (const { input, expected, leaks } of braceCredCases) {
      const res = scrubSecretsAndPii(input, { redactPii: false, redactHighEntropy: false });
      expect(res.text).toBe(expected);
      expect(res.count).toBe(1);
      expect(res.categories).toEqual(["connection_string"]);
      for (const secret of leaks) {
        expect(res.text).not.toContain(secret);
      }
      const again = scrubSecretsAndPii(res.text, { redactPii: false, redactHighEntropy: false });
      expect(again.text).toBe(expected);
      expect(again.count).toBe(0);
    }

    const nonCredentialBraceCases = [
      "{url: https://a.example}",
      '{"url":"https://a.example"}',
      "{url: https://a.example, email: ops@b.example}",
      "{https://a.example} ops@b.example",
      "{url:https://a.example},email:ops@b.example",
      "{https://a.example:443}{email:ops@b.example}",
    ];

    for (const safe of nonCredentialBraceCases) {
      const res = scrubSecretsAndPii(safe, { redactPii: false, redactHighEntropy: false });
      expect(res.text).toBe(safe);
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
        input: "'/Users/O''Brien/project/src/index.ts'",
        expected: "'[REDACTED:HOME]/project/src/index.ts'",
        leaks: ["O''Brien", "''Brien", "Brien"],
      },
      {
        input: "'/home/o''neil/repo/a.ts'",
        expected: "'[REDACTED:HOME]/repo/a.ts'",
        leaks: ["o''neil", "''neil", "neil"],
      },
      {
        input: String.raw`'C:\Users\Mary O''Brien\repo\b.ts'`,
        expected: "'[REDACTED:HOME]/repo/b.ts'",
        leaks: ["Mary", "O''Brien", "Brien"],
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

    // Bare multi-word Windows home paths (both `/` and `\`, any capitalization when isolated) redact the entire username.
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
      { input: "C:/Users/Carol O\u2019Neil", expected: "[REDACTED:HOME]" },
      { input: String.raw`C:\Users\Carol O` + "\u2019NEIL", expected: "[REDACTED:HOME]" },
      { input: String.raw`C:\Users\carol o` + "\u2019neil", expected: "[REDACTED:HOME]" },
      { input: "C:/Users/Carol O\u2019Neil/repo/a.ts", expected: "[REDACTED:HOME]/repo/a.ts" },
      { input: String.raw`C:\Users\alice smith`, expected: "[REDACTED:HOME]" },
      { input: "C:/Users/alice smith", expected: "[REDACTED:HOME]" },
      { input: String.raw`C:\Users\alice marie smith`, expected: "[REDACTED:HOME]" },
      { input: String.raw`C:\Users\alice o'neil`, expected: "[REDACTED:HOME]" },
      { input: String.raw`C:\Users\alice Smith`, expected: "[REDACTED:HOME]" },
      { input: String.raw`C:\Users\will smith`, expected: "[REDACTED:HOME]" },
      { input: String.raw`C:\Users\alice smith\repo\file.ts`, expected: "[REDACTED:HOME]/repo/file.ts" },
      { input: "C:/Users/alice smith/projects/app", expected: "[REDACTED:HOME]/projects/app" },
      { input: "C:/Users/alice may/docs/readme", expected: "[REDACTED:HOME]/docs/readme" },
      { input: String.raw`C:\Users\alice may\docs\readme`, expected: "[REDACTED:HOME]/docs/readme" },
      { input: "C:/Users/alice will/src/index.ts", expected: "[REDACTED:HOME]/src/index.ts" },
      { input: "C:/Users/alice do/docs/readme", expected: "[REDACTED:HOME]/docs/readme" },
      { input: "C:/Users/alice AS/docs/readme", expected: "[REDACTED:HOME]/docs/readme" },
      { input: "C:/Users/alice marie may/docs/readme", expected: "[REDACTED:HOME]/docs/readme" },
      { input: "C:/Users/Carol Smith\nnext line", expected: "[REDACTED:HOME]\nnext line" },
      { input: String.raw`C:\Users\alice smith` + "\nnext line", expected: "[REDACTED:HOME]\nnext line" },
      { input: String.raw`Path (C:\Users\Carol Smith) exists`, expected: "Path ([REDACTED:HOME]) exists" },
      { input: String.raw`Path (C:\Users\alice smith) exists`, expected: "Path ([REDACTED:HOME]) exists" },
      { input: String.raw`"Home dir is C:\Users\Carol Smith"`, expected: '"Home dir is [REDACTED:HOME]"' },
      { input: String.raw`"Home dir is C:\Users\alice smith"`, expected: '"Home dir is [REDACTED:HOME]"' },
      { input: String.raw`HOME=C:\Users\alice smith`, expected: "HOME=[REDACTED:HOME]" },
      { input: String.raw`C:\Users\Carol Smith wrote code`, expected: "[REDACTED:HOME] wrote code" },
      { input: String.raw`C:\Users\alice smith is ready`, expected: "[REDACTED:HOME] is ready" },
      { input: "C:/Users/alice smith is ready", expected: "[REDACTED:HOME] is ready" },
      { input: String.raw`C:\Users\alice smith was here`, expected: "[REDACTED:HOME] was here" },
      { input: String.raw`C:\Users\alice smith wrote code`, expected: "[REDACTED:HOME] wrote code" },
      { input: String.raw`C:\Users\alice o'neil has finished`, expected: "[REDACTED:HOME] has finished" },
      // Account names ending in a prose/uppercase stopword at end-of-input, newline, delimiter, or punctuation
      { input: String.raw`C:\Users\alice may`, expected: "[REDACTED:HOME]" },
      { input: "C:/Users/alice may", expected: "[REDACTED:HOME]" },
      { input: String.raw`Home dir is C:\Users\alice may`, expected: "Home dir is [REDACTED:HOME]" },
      { input: "Home dir is C:/Users/alice may", expected: "Home dir is [REDACTED:HOME]" },
      { input: String.raw`Home dir is C:\Users\alice will`, expected: "Home dir is [REDACTED:HOME]" },
      { input: String.raw`Home dir is C:\Users\alice do`, expected: "Home dir is [REDACTED:HOME]" },
      { input: String.raw`Home dir is C:\Users\alice AS`, expected: "Home dir is [REDACTED:HOME]" },
      { input: String.raw`Home dir is C:\Users\ALICE AS`, expected: "Home dir is [REDACTED:HOME]" },
      { input: String.raw`Home dir is C:\Users\Alice may`, expected: "Home dir is [REDACTED:HOME]" },
      { input: String.raw`Home dir is C:\Users\Carol Smith may`, expected: "Home dir is [REDACTED:HOME]" },
      { input: String.raw`Home dir is C:\Users\Carol Smith AS`, expected: "Home dir is [REDACTED:HOME]" },
      { input: String.raw`Home dir is C:\Users\alice marie may`, expected: "Home dir is [REDACTED:HOME]" },
      { input: String.raw`Check C:\Users\alice may.`, expected: "Check [REDACTED:HOME]." },
      { input: String.raw`Check C:\Users\alice may, then continue`, expected: "Check [REDACTED:HOME], then continue" },
      { input: String.raw`Path (C:\Users\alice may) exists`, expected: "Path ([REDACTED:HOME]) exists" },
      { input: String.raw`"Home dir is C:\Users\alice may"`, expected: '"Home dir is [REDACTED:HOME]"' },
      { input: String.raw`C:\Users\alice may` + "\nnext line", expected: "[REDACTED:HOME]\nnext line" },
      { input: String.raw`C:\Users\alice may: permission denied`, expected: "[REDACTED:HOME]: permission denied" },
      // Horizontal padding before closing delimiters/punctuation still redacts the full account name
      { input: "Home dir is C:/Users/alice may   )", expected: "Home dir is [REDACTED:HOME]   )" },
      { input: "[C:\\Users\\alice may\t]", expected: "[[REDACTED:HOME]\t]" },
      { input: String.raw`"C:\Users\alice may  "`, expected: '"[REDACTED:HOME]"' },
      { input: String.raw`"Home dir is C:\Users\alice may  "`, expected: '"Home dir is [REDACTED:HOME]  "' },
      { input: String.raw`{C:\Users\alice may  }`, expected: "{[REDACTED:HOME]  }" },
      { input: String.raw`<C:\Users\alice may  >`, expected: "<[REDACTED:HOME]  >" },
      { input: String.raw`| C:\Users\alice may   |`, expected: "| [REDACTED:HOME]   |" },
      { input: String.raw`Home dir is C:\Users\alice may   ,`, expected: "Home dir is [REDACTED:HOME]   ," },
      { input: String.raw`Home dir is C:\Users\alice may   .`, expected: "Home dir is [REDACTED:HOME]   ." },
      { input: "Home dir is C:/Users/alice smith   )", expected: "Home dir is [REDACTED:HOME]   )" },
    ];
    for (const { input, expected } of bareMultiWordCases) {
      const res = scrubSecretsAndPii(input, { redactPii: false, redactHighEntropy: false });
      expect(res.text).toBe(expected);
      expect(res.text).not.toContain("Carol");
      expect(res.text).not.toContain("CAROL");
      expect(res.text).not.toContain("alice");
      expect(res.text).not.toContain("marie");
      expect(res.text).not.toContain("may");
      expect(res.text).not.toContain("will");
      expect(res.text).not.toContain(" do/");
      expect(res.text).not.toContain(" AS/");
      expect(res.text).not.toContain("smith");
      expect(res.text).not.toContain("Smith");
      expect(res.text).not.toContain("SMITH");
      expect(res.text).not.toContain("JONES");
      expect(res.text).not.toContain("ANDERSON");
      expect(res.text).not.toContain("Mary");
      expect(res.text).not.toContain("O'Brien");
      expect(res.text).not.toContain("O'BRIEN");
      expect(res.text).not.toContain("o'neil");
      expect(res.text).not.toContain("O\u2019Neil");
      expect(res.text).not.toContain("O\u2019NEIL");
      expect(res.text).not.toContain("o\u2019neil");
      expect(res.count).toBe(1);
    }

    // Structured path fields mask the entire bare Windows home account component regardless of words/case.
    const pipeline = new RedactionPipeline();
    for (const filePath of [String.raw`C:\Users\alice smith`, String.raw`C:\Users\alice in workspace`]) {
      const projected = pipeline.project(
        {
          id: "win-path",
          ts: 1,
          kind: "file_change",
          filePath,
          changeType: "modify",
        },
        1,
      );
      expect(projected).toMatchObject({
        status: "emitted",
        event: {
          kind: "file_change",
          payload: { filePath: "[REDACTED:HOME]" },
          redactions: { count: 1, categories: ["local_path"] },
        },
      });
    }

    // Trailing lowercase prose, uppercase connectors, and adjacent paths after bare Windows usernames stay intact.
    const proseCases = [
      { input: String.raw`C:\Users\alice in workspace`, expected: "[REDACTED:HOME] in workspace", count: 1 },
      { input: String.raw`C:\Users\Alice and C:\Users\Bob`, expected: "[REDACTED:HOME] and [REDACTED:HOME]", count: 2 },
      { input: String.raw`C:\Users\Alice wrote code`, expected: "[REDACTED:HOME] wrote code", count: 1 },
      { input: String.raw`C:\Users\Alice is ready`, expected: "[REDACTED:HOME] is ready", count: 1 },
      { input: "C:/Users/Alice wrote code", expected: "[REDACTED:HOME] wrote code", count: 1 },
      { input: String.raw`C:\Users\Alice AND C:\Users\Bob`, expected: "[REDACTED:HOME] AND [REDACTED:HOME]", count: 2 },
      { input: String.raw`C:\Users\Alice OR C:\Users\Bob`, expected: "[REDACTED:HOME] OR [REDACTED:HOME]", count: 2 },
      { input: String.raw`C:\Users\Carol SMITH AND C:\Users\Bob JONES`, expected: "[REDACTED:HOME] AND [REDACTED:HOME]", count: 2 },
      { input: String.raw`C:\Users\alice smith and C:\Users\bob jones are ready`, expected: "[REDACTED:HOME] and [REDACTED:HOME] are ready", count: 2 },
      { input: String.raw`C:\Users\Alice C:\Users\Bob`, expected: "[REDACTED:HOME] [REDACTED:HOME]", count: 2 },
      { input: "C:/Users/Carol Smith and docs/readme", expected: "[REDACTED:HOME] and docs/readme", count: 1 },
      { input: "C:/Users/Carol Smith or docs/readme", expected: "[REDACTED:HOME] or docs/readme", count: 1 },
      { input: "C:/Users/Carol Smith in docs/readme", expected: "[REDACTED:HOME] in docs/readme", count: 1 },
      { input: "C:/Users/Carol Smith with docs/readme", expected: "[REDACTED:HOME] with docs/readme", count: 1 },
      { input: "C:/Users/Carol Smith from docs/readme", expected: "[REDACTED:HOME] from docs/readme", count: 1 },
      { input: "C:/Users/Carol Smith to docs/readme", expected: "[REDACTED:HOME] to docs/readme", count: 1 },
      { input: "C:/Users/Carol Smith for docs/readme", expected: "[REDACTED:HOME] for docs/readme", count: 1 },
      { input: "C:/Users/Carol Smith at docs/readme", expected: "[REDACTED:HOME] at docs/readme", count: 1 },
      { input: "C:/Users/Carol Smith on docs/readme", expected: "[REDACTED:HOME] on docs/readme", count: 1 },
      { input: "C:/Users/Carol Smith of docs/readme", expected: "[REDACTED:HOME] of docs/readme", count: 1 },
      { input: "C:/Users/Carol Smith is in docs/readme", expected: "[REDACTED:HOME] is in docs/readme", count: 1 },
      { input: "C:/Users/Carol Smith the docs/readme", expected: "[REDACTED:HOME] the docs/readme", count: 1 },
      { input: "C:/Users/alice smith and docs/readme", expected: "[REDACTED:HOME] and docs/readme", count: 1 },
      { input: "C:/Users/Alice AND docs/readme", expected: "[REDACTED:HOME] AND docs/readme", count: 1 },
      { input: String.raw`C:\Users\alice may fail`, expected: "[REDACTED:HOME] may fail", count: 1 },
      { input: String.raw`C:\Users\alice may fail to build`, expected: "[REDACTED:HOME] may fail to build", count: 1 },
      { input: String.raw`C:\Users\alice smith may fail to build`, expected: "[REDACTED:HOME] may fail to build", count: 1 },
      { input: String.raw`C:\Users\alice will run tests`, expected: "[REDACTED:HOME] will run tests", count: 1 },
      { input: String.raw`C:\Users\Carol Smith may need updates`, expected: "[REDACTED:HOME] may need updates", count: 1 },
      { input: String.raw`C:\Users\alice is (local)`, expected: "[REDACTED:HOME] is (local)", count: 1 },
      { input: String.raw`C:\Users\alice in [prod]`, expected: "[REDACTED:HOME] in [prod]", count: 1 },
      { input: String.raw`C:\Users\alice wrote "hello"`, expected: '[REDACTED:HOME] wrote "hello"', count: 1 },
      { input: "C:\\Users\\alice ran `ls`", expected: "[REDACTED:HOME] ran `ls`", count: 1 },
      { input: String.raw`C:\Users\alice has 'foo'`, expected: "[REDACTED:HOME] has 'foo'", count: 1 },
      { input: String.raw`C:\Users\alice and {a: 1}`, expected: "[REDACTED:HOME] and {a: 1}", count: 1 },
      { input: String.raw`C:\Users\alice -f`, expected: "[REDACTED:HOME] -f", count: 1 },
    ];
    for (const { input, expected, count } of proseCases) {
      const res = scrubSecretsAndPii(input, { redactPii: false, redactHighEntropy: false });
      expect(res.text).toBe(expected);
      expect(res.count).toBe(count);
    }
  });

  test("redacts bare Windows usernames with many typographic apostrophes in linear time without backtracking", () => {
    // Warm up regex compilation/JIT before timing adversarial inputs.
    scrubSecretsAndPii("C:\\Users\\a\u2019a", { redactPii: false, redactHighEntropy: false });

    const manyLower = "a\u2019".repeat(45) + "a";
    const manyUpper = "A\u2019".repeat(45) + "A";
    const manyLong = "a\u2019".repeat(200) + "a";
    const manyDigitLong = "2\u2019".repeat(200) + "2";
    const cases = [
      {
        input: "/home/team2\u2019Synthetic/docs",
        expected: "[REDACTED:HOME]/docs",
      },
      {
        input: "C:\\Users\\team2\u2019Synthetic\\docs",
        expected: "[REDACTED:HOME]/docs",
      },
      {
        input: "/home/team2'Synthetic/docs",
        expected: "[REDACTED:HOME]/docs",
      },
      {
        input: "C:\\Users\\team2'Synthetic\\docs",
        expected: "[REDACTED:HOME]/docs",
      },
      {
        input: "/home/user\u20192/docs",
        expected: "[REDACTED:HOME]/docs",
      },
      {
        input: "/home/2\u20192/docs",
        expected: "[REDACTED:HOME]/docs",
      },
      {
        input: "'/home/team2'Synthetic/docs'",
        expected: "'[REDACTED:HOME]/docs'",
      },
      {
        input: "'/home/team2''Synthetic/docs'",
        expected: "'[REDACTED:HOME]/docs'",
      },
      {
        input: "\u2018C:\\Users\\team2\u2019",
        expected: "\u2018[REDACTED:HOME]\u2019",
      },
      {
        input: `C:\\Users\\${manyLower}`,
        expected: "[REDACTED:HOME]",
      },
      {
        input: `C:\\Users\\${manyUpper}`,
        expected: "[REDACTED:HOME]",
      },
      {
        input: `C:\\Users\\${manyLower} wrote code`,
        expected: "[REDACTED:HOME] wrote code",
      },
      {
        input: `C:\\Users\\${manyLower}/repo/file.ts`,
        expected: "[REDACTED:HOME]/repo/file.ts",
      },
      {
        input: `C:\\Users\\${manyLower}\\repo\\file.ts`,
        expected: "[REDACTED:HOME]/repo/file.ts",
      },
      {
        input: `C:\\Users\\${manyLower} ${manyLower} wrote code`,
        expected: "[REDACTED:HOME] wrote code",
      },
      {
        input: `C:\\Users\\${manyLower} ${manyLower}/repo/file.ts`,
        expected: "[REDACTED:HOME]/repo/file.ts",
      },
      {
        input: `C:\\Users\\${manyLong}`,
        expected: "[REDACTED:HOME]",
      },
      {
        input: `C:\\Users\\${manyDigitLong}`,
        expected: "[REDACTED:HOME]",
      },
      {
        input: `C:\\Users\\${manyDigitLong} wrote code`,
        expected: "[REDACTED:HOME] wrote code",
      },
      {
        input: `/home/${manyDigitLong}/docs`,
        expected: "[REDACTED:HOME]/docs",
      },
      {
        input: "\u2018C:\\Users\\Carol Smith\u2019",
        expected: "\u2018[REDACTED:HOME]\u2019",
      },
    ];

    const start = performance.now();
    for (const { input, expected } of cases) {
      const res = scrubSecretsAndPii(input, { redactPii: false, redactHighEntropy: false });
      expect(res.text).toBe(expected);
      expect(res.count).toBe(1);
      expect(res.categories).toEqual(["local_path"]);
      expect(res.text).not.toContain("a\u2019a");
      expect(res.text).not.toContain("A\u2019A");
      expect(res.text).not.toContain("2\u20192");
      expect(res.text).not.toContain("team2");
      expect(res.text).not.toContain("Synthetic");
    }
    const elapsedMs = performance.now() - start;
    expect(elapsedMs).toBeLessThan(250);
  });

  test("redacts quoted multi-separator home paths and avoids quadratic backtracking on unterminated quoted separator runs", () => {
    const multiSepQuoted = [
      {
        input: String.raw`"C:\Users\Alice\\\\docs"`,
        expected: '"[REDACTED:HOME]/docs"',
      },
      {
        input: "`C:\\Users\\Alice\\\\\\\\docs`",
        expected: "`[REDACTED:HOME]/docs`",
      },
      {
        input: String.raw`'C:\Users\Alice\\\\docs'`,
        expected: "'[REDACTED:HOME]/docs'",
      },
      {
        input: '"/home/alice///docs"',
        expected: '"[REDACTED:HOME]/docs"',
      },
    ];

    for (const { input, expected } of multiSepQuoted) {
      const res = scrubSecretsAndPii(input, { redactPii: false, redactHighEntropy: false });
      expect(res.text).toBe(expected);
      expect(res.count).toBe(1);
      expect(res.categories).toEqual(["local_path"]);
    }

    const scrubOpts = { redactPii: false, redactHighEntropy: false };
    // Warm up regexes before timing
    scrubSecretsAndPii('"C:\\Users\\Alice\\\\', scrubOpts);
    scrubSecretsAndPii("'/home/alice//", scrubOpts);

    const unterminatedCases = [
      {
        input: '"C:\\Users\\Alice' + "\\".repeat(10_000),
        expected: '"[REDACTED:HOME]/',
      },
      {
        input: '"/home/alice' + "/".repeat(10_000),
        expected: '"[REDACTED:HOME]/',
      },
      {
        input: "`C:\\Users\\Alice" + "\\".repeat(10_000),
        expected: "`[REDACTED:HOME]/",
      },
      {
        input: "`/home/alice" + "/".repeat(10_000),
        expected: "`[REDACTED:HOME]/",
      },
      {
        input: "'C:\\Users\\Alice" + "\\".repeat(10_000),
        expected: "'[REDACTED:HOME]/",
      },
      {
        input: "'/home/alice" + "/".repeat(10_000),
        expected: "'[REDACTED:HOME]/",
      },
    ];

    const start = performance.now();
    for (const { input, expected } of unterminatedCases) {
      const res = scrubSecretsAndPii(input, scrubOpts);
      expect(res.text).toBe(expected);
      expect(res.count).toBe(1);
      expect(res.categories).toEqual(["local_path"]);
    }
    const standaloneInput = "C:\\Users\\Alice" + "\\".repeat(10_000) + "\nnext";
    const standaloneRes = scrubSecretsAndPii(standaloneInput, {
      ...scrubOpts,
      standalonePath: true,
    });
    expect(standaloneRes.text).toBe("[REDACTED:HOME]/\nnext");
    expect(standaloneRes.count).toBe(1);
    const elapsedMs = performance.now() - start;
    expect(elapsedMs).toBeLessThan(250);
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
      "src/def/GhIjKlMnOpQrStUvWxYzABCD",
      "app/xyz/GhIjKlMnOpQr/StUvWxYzABCD",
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
      "src/adapters/jsonl-tailer.ts",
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

  test("classifies long repeated version-token and deep camelCase segments in linear time without stack overflow", () => {
    // Warm up JIT before timing the adversarial inputs.
    scrubSecretsAndPii("foo/ClientV11Abx", { redactPii: false });

    // Previously triggered exponential backtracking in CAMEL_PASCAL_SEGMENT_RE.
    // Use a 50,000+ char adversarial input with a generous non-flaky bound to verify O(n) scaling.
    const repeatedVersionInput = `foo/Client${"V11Ab".repeat(10_000)}x`;
    expect(repeatedVersionInput.length).toBeGreaterThan(50_000);
    const start = performance.now();
    const res = scrubSecretsAndPii(repeatedVersionInput, { redactPii: false });
    const elapsedMs = performance.now() - start;
    expect(elapsedMs).toBeLessThan(250);
    expect(res.text).toBe(repeatedVersionInput);
    expect(res.count).toBe(0);

    // Previously risked RangeError (Maximum call stack size exceeded) from Math.max(...words.map(...)).
    const longCamelInput = `foo/${"Word".repeat(30_000)}`;
    const longStart = performance.now();
    const longRes = scrubSecretsAndPii(longCamelInput, { redactPii: false });
    const longElapsedMs = performance.now() - longStart;
    expect(longRes.text).toBe(longCamelInput);
    expect(longRes.count).toBe(0);
    expect(longElapsedMs).toBeLessThan(250);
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

  test("redacts YAML literal and folded block scalar bodies while preserving sibling keys", () => {
    const cases = [
      {
        name: "literal block scalar (|)",
        input: "password: |\n  super_secret_line1\n  super_secret_line2\nnext_key: safe",
        expected: "password: |\n  [REDACTED:SECRET]\nnext_key: safe",
        leaks: ["super_secret_line1", "super_secret_line2"],
      },
      {
        name: "folded block scalar (>)",
        input: "api_key: >\n  folded_secret_part1\n  folded_secret_part2\nnext_key: safe",
        expected: "api_key: >\n  [REDACTED:SECRET]\nnext_key: safe",
        leaks: ["folded_secret_part1", "folded_secret_part2"],
      },
      {
        name: "strip literal block scalar (|-) with blank lines inside scalar",
        input: "client_secret: |-\n  secret_chunk_one\n\n  secret_chunk_two\n\nnext_key: safe",
        expected: "client_secret: |-\n  [REDACTED:SECRET]\n\nnext_key: safe",
        leaks: ["secret_chunk_one", "secret_chunk_two"],
      },
      {
        name: "keep folded block scalar (>+) with indent indicator and trailing comment",
        input:
          "auth:\n  db_password: >2+ # rotated weekly\n    nested_secret_1\n      deeper_secret_2\n\n    nested_secret_3\n  next_key: safe",
        expected:
          "auth:\n  db_password: >2+ # rotated weekly\n    [REDACTED:SECRET]\n  next_key: safe",
        leaks: ["nested_secret_1", "deeper_secret_2", "nested_secret_3"],
      },
      {
        name: "sequence item mapping with block scalar",
        input: "items:\n  - token: |2-\n      item_secret_1\n      item_secret_2\n    next_key: safe",
        expected: "items:\n  - token: |2-\n      [REDACTED:SECRET]\n    next_key: safe",
        leaks: ["item_secret_1", "item_secret_2"],
      },
      {
        name: "CRLF line endings and quoted YAML key",
        input: '"password": |+\r\n  crlf_secret_1\r\n  crlf_secret_2\r\nnext_key: safe',
        expected: '"password": |+\r\n  [REDACTED:SECRET]\r\nnext_key: safe',
        leaks: ["crlf_secret_1", "crlf_secret_2"],
      },
      {
        name: "YAML node property tag (!!str) before block scalar indicator",
        input: "password: !!str |\n  tagged_secret_1\n  tagged_secret_2\nnext_key: safe",
        expected: "password: !!str |\n  [REDACTED:SECRET]\nnext_key: safe",
        leaks: ["tagged_secret_1", "tagged_secret_2"],
      },
      {
        name: "YAML anchor and verbatim/custom tags before block scalar indicator",
        input: "api_key: &secret_ref !<tag:yaml.org,2002:str> |-\n  anchored_secret\nnext_key: safe",
        expected: "api_key: &secret_ref !<tag:yaml.org,2002:str> |-\n  [REDACTED:SECRET]\nnext_key: safe",
        leaks: ["anchored_secret"],
      },
      {
        name: "next-line indented block scalar indicator",
        input: "password:\n  |\n    next_line_secret_1\n    next_line_secret_2\nnext_key: safe",
        expected: "password:\n  |\n    [REDACTED:SECRET]\nnext_key: safe",
        leaks: ["next_line_secret_1", "next_line_secret_2"],
      },
      {
        name: "next-line indented node property + block scalar indicator",
        input: "auth:\n  password:\n    !!str >-\n      nested_tagged_secret\n  next_key: safe",
        expected: "auth:\n  password:\n    !!str >-\n      [REDACTED:SECRET]\n  next_key: safe",
        leaks: ["nested_tagged_secret"],
      },
      {
        name: "node property on key line with next-line indented block scalar indicator",
        input: "password: !!str\n  |\n    split_prop_secret\nnext_key: safe",
        expected: "password: !!str\n  |\n    [REDACTED:SECRET]\nnext_key: safe",
        leaks: ["split_prop_secret"],
      },
      {
        name: "CR-only line endings with inline and next-line block scalars",
        input: "password: |\r  cr_only_secret_1\r  cr_only_secret_2\rnext_key: safe",
        expected: "password: |\r  [REDACTED:SECRET]\rnext_key: safe",
        leaks: ["cr_only_secret_1", "cr_only_secret_2"],
      },
      {
        name: "CR-only line endings with next-line block scalar indicator",
        input: "password:\r  |\r    cr_next_line_secret\rnext_key: safe",
        expected: "password:\r  |\r    [REDACTED:SECRET]\rnext_key: safe",
        leaks: ["cr_next_line_secret"],
      },
      {
        name: "YAML full-line comment between key and indented block scalar indicator",
        input: "password:\n# rotated weekly\n  |\n    comment_gap_secret_1\n    comment_gap_secret_2\nnext_key: safe",
        expected: "password:\n# rotated weekly\n  |\n    [REDACTED:SECRET]\nnext_key: safe",
        leaks: ["comment_gap_secret_1", "comment_gap_secret_2"],
      },
      {
        name: "indented YAML comment and inline key comment before block scalar indicator",
        input: "auth:\n  password: # inline note\n    # indented note\n    |-\n      nested_comment_secret\n  next_key: safe",
        expected: "auth:\n  password: # inline note\n    # indented note\n    |-\n      [REDACTED:SECRET]\n  next_key: safe",
        leaks: ["nested_comment_secret"],
      },
      {
        name: "YAML anchor and tag split across indented lines before block scalar indicator",
        input: "password:\n  &anchor_ref\n  !!str\n  |\n    split_lines_secret_1\n    split_lines_secret_2\nnext_key: safe",
        expected: "password:\n  &anchor_ref\n  !!str\n  |\n    [REDACTED:SECRET]\nnext_key: safe",
        leaks: ["split_lines_secret_1", "split_lines_secret_2"],
      },
      {
        name: "YAML anchor, comments, and verbatim tag split across lines before folded block indicator",
        input: "api_key: &k\n  # tag on next line\n  !<tag:yaml.org,2002:str>\n  # block indicator below\n  >-\n    split_folded_secret\nnext_key: safe",
        expected: "api_key: &k\n  # tag on next line\n  !<tag:yaml.org,2002:str>\n  # block indicator below\n  >-\n    [REDACTED:SECRET]\nnext_key: safe",
        leaks: ["split_folded_secret"],
      },
    ];

    for (const { input, expected, leaks } of cases) {
      const res = scrubSecretsAndPii(input, { redactHighEntropy: false });
      expect(res.text).toBe(expected);
      expect(res.count).toBe(1);
      expect(res.categories).toEqual(["secret_field"]);
      expect(res.text).toContain("next_key: safe");
      for (const secret of leaks) {
        expect(res.text).not.toContain(secret);
      }

      // Idempotent on second pass
      const again = scrubSecretsAndPii(res.text, { redactHighEntropy: false });
      expect(again.text).toBe(expected);
      expect(again.count).toBe(0);
    }

    // PEM private key inside a YAML block scalar does not double-count and stays idempotent
    const pemYaml =
      "private_key: |\n  -----BEGIN RSA PRIVATE KEY-----\n  DUMMY_KEY_BODY\n  -----END RSA PRIVATE KEY-----\nnext_key: safe";
    const pemRes = scrubSecretsAndPii(pemYaml, { redactHighEntropy: false });
    expect(pemRes.text).toBe("private_key: |\n  [REDACTED:PRIVATE_KEY]\nnext_key: safe");
    expect(pemRes.count).toBe(1);
    expect(pemRes.categories).toEqual(["private_key"]);
    expect(scrubSecretsAndPii(pemRes.text, { redactHighEntropy: false }).count).toBe(0);
  });

  test("redacts YAML single-quoted scalars containing doubled apostrophes ('') without leaking suffixes or over-consuming", () => {
    const cases = [
      {
        input: "api_key: 'sec''ret_tail'",
        expected: "api_key: '[REDACTED:SECRET]'",
        leaks: ["sec", "ret_tail"],
      },
      {
        input: "password: 'a''b''c'",
        expected: "password: '[REDACTED:SECRET]'",
        leaks: ["a''b", "b''c", "c'"],
      },
      {
        input: "password: 'abc''def''ghi'",
        expected: "password: '[REDACTED:SECRET]'",
        leaks: ["abc", "def", "ghi"],
      },
      {
        input: "api_key: 'sec'''",
        expected: "api_key: '[REDACTED:SECRET]'",
        leaks: ["sec"],
      },
      {
        input: "api_key: '''sec'",
        expected: "api_key: '[REDACTED:SECRET]'",
        leaks: ["sec"],
      },
      {
        input: "api_key: ''''",
        expected: "api_key: '[REDACTED:SECRET]'",
        leaks: ["''''"],
      },
      {
        input: "api_key: 'sec''ret_tail",
        expected: "api_key: '[REDACTED:SECRET]",
        leaks: ["sec", "ret_tail"],
      },
      {
        input: String.raw`api_key: 'sec\'ret_tail'`,
        expected: "api_key: '[REDACTED:SECRET]'",
        leaks: ["sec", "ret_tail"],
      },
      {
        input: String.raw`password: 'demo\''tail'`,
        expected: "password: '[REDACTED:SECRET]'",
        leaks: ["demo", "tail"],
      },
      {
        input: String.raw`password: 'demo\'''`,
        expected: "password: '[REDACTED:SECRET]'",
        leaks: ["demo"],
      },
      {
        input: String.raw`password: 'demo\\''tail'`,
        expected: "password: '[REDACTED:SECRET]'",
        leaks: ["demo", "tail"],
      },
      {
        input: "api_key:\n  'sec''ret_tail'",
        expected: "api_key:\n  '[REDACTED:SECRET]'",
        leaks: ["sec", "ret_tail"],
      },
      {
        input: "password: 'first_secret_line\n  second_''escaped''_line\n  third_secret_line'\nnext_key: safe",
        expected: "password: '[REDACTED:SECRET]'\nnext_key: safe",
        leaks: ["first_secret_line", "second_", "escaped", "third_secret_line"],
      },
      {
        input: "auth:\n  password: 'line1_secret\n    line2_\\''tail\n    line3_secret'\n  next_key: safe",
        expected: "auth:\n  password: '[REDACTED:SECRET]'\n  next_key: safe",
        leaks: ["line1_secret", "line2_", "tail", "line3_secret"],
      },
      {
        input: "password: 'part1_secret\n\n  part2_secret'\nnext_key: safe",
        expected: "password: '[REDACTED:SECRET]'\nnext_key: safe",
        leaks: ["part1_secret", "part2_secret"],
      },
      {
        input: "auth:\n  api_key: \"dq_line1\n    dq_line2 \\\"quoted\\\"\n    dq_line3\"\n  next_key: safe",
        expected: "auth:\n  api_key: \"[REDACTED:SECRET]\"\n  next_key: safe",
        leaks: ["dq_line1", "dq_line2", "quoted", "dq_line3"],
      },
    ];

    for (const { input, expected, leaks } of cases) {
      const res = scrubSecretsAndPii(input, { redactHighEntropy: false });
      expect(res.text).toBe(expected);
      expect(res.count).toBe(1);
      expect(res.categories).toEqual(["secret_field"]);
      for (const leak of leaks) {
        expect(res.text).not.toContain(leak);
      }
      // Idempotent on second pass
      expect(scrubSecretsAndPii(res.text, { redactHighEntropy: false }).count).toBe(0);
    }

    // Adjacent comma-separated single-quoted key/values must not over-consume neighboring tokens
    const adjacent = scrubSecretsAndPii("api_key: 'secret1', other: 'public_val'", {
      redactHighEntropy: false,
    });
    expect(adjacent.text).toBe("api_key: '[REDACTED:SECRET]', other: 'public_val'");
    expect(adjacent.count).toBe(1);
    expect(adjacent.text).not.toContain("secret1");
    expect(adjacent.text).toContain("other: 'public_val'");

    const adjacentTwoSecrets = scrubSecretsAndPii(
      "api_key: 'sec''ret1', token: 'tok''en2', other: 'public_val'",
      { redactHighEntropy: false },
    );
    expect(adjacentTwoSecrets.text).toBe(
      "api_key: '[REDACTED:SECRET]', token: '[REDACTED:SECRET]', other: 'public_val'",
    );
    expect(adjacentTwoSecrets.count).toBe(2);

    // Empty single-quoted values stay untouched and do not eat subsequent keys
    const emptyCases = [
      "api_key: ''",
      "api_key: '', other: 'public_val'",
      "api_key: '' other: 'public_val'",
      "api_key: ''\nother: 'public_val'",
    ];
    for (const input of emptyCases) {
      const res = scrubSecretsAndPii(input, { redactHighEntropy: false });
      expect(res.text).toBe(input);
      expect(res.count).toBe(0);
      expect(res.categories).toEqual([]);
    }

    // Unterminated YAML quoted scalars must never swallow unindented or same-indent sibling keys
    const unterminatedSibling = scrubSecretsAndPii(
      "auth:\n  password: 'unclosed_secret\n  next_key: safe",
      { redactHighEntropy: false },
    );
    expect(unterminatedSibling.text).toBe("auth:\n  password: '[REDACTED:SECRET]\n  next_key: safe");
    expect(unterminatedSibling.count).toBe(1);

    const unterminatedAfterBlank = scrubSecretsAndPii(
      "password: 'unclosed_secret\n\nnext_key: safe",
      { redactHighEntropy: false },
    );
    expect(unterminatedAfterBlank.text).toBe("password: '[REDACTED:SECRET]\n\nnext_key: safe");
    expect(unterminatedAfterBlank.count).toBe(1);

    // ReDoS check: long unterminated single-quoted value with repeated '' completes in milliseconds
    scrubSecretsAndPii("api_key: 'a''b'", { redactHighEntropy: false });
    const adversarial = `api_key: '${"''".repeat(20_000)}tail`;
    const start = performance.now();
    const redosRes = scrubSecretsAndPii(adversarial, {
      redactPii: false,
      redactHighEntropy: false,
      redactLocalPaths: false,
    });
    const elapsedMs = performance.now() - start;
    expect(redosRes.text).toBe("api_key: '[REDACTED:SECRET]");
    expect(redosRes.count).toBe(1);
    expect(elapsedMs).toBeLessThan(250);
  });

  test("preserves YAML node properties (tags and anchors) while redacting the actual scalar secret value", () => {
    const cases = [
      {
        input: "password: !!str dummyvalue",
        expected: "password: !!str [REDACTED:SECRET]",
        leaks: ["dummyvalue"],
      },
      {
        input: "password: &a !custom dummyvalue",
        expected: "password: &a !custom [REDACTED:SECRET]",
        leaks: ["dummyvalue"],
      },
      {
        input: "api_key: &k !secret 'myval'",
        expected: "api_key: &k !secret '[REDACTED:SECRET]'",
        leaks: ["myval"],
      },
      {
        input: 'token: !<tag:yaml.org,2002:str> "dummy quoted secret"',
        expected: 'token: !<tag:yaml.org,2002:str> "[REDACTED:SECRET]"',
        leaks: ["dummy quoted secret"],
      },
      {
        input: "password: !!str\n  dummyvalue\nnext_key: safe",
        expected: "password: !!str\n  [REDACTED:SECRET]\nnext_key: safe",
        leaks: ["dummyvalue"],
      },
      {
        input: "password:\n  &a\n  !!str\n  'demo\\''tail'\nnext_key: safe",
        expected: "password:\n  &a\n  !!str\n  '[REDACTED:SECRET]'\nnext_key: safe",
        leaks: ["demo", "tail"],
      },
      // Finding 2: arbitrary blank lines and comment-only lines between key / YAML tag / anchor and value
      {
        input: "password: !!str\n\n  dummyvalue",
        expected: "password: !!str\n\n  [REDACTED:SECRET]",
        leaks: ["dummyvalue"],
      },
      {
        input: "password: !!str\n\n\n  # comment between tag and scalar\n\n  dummyvalue\nnext_key: safe",
        expected: "password: !!str\n\n\n  # comment between tag and scalar\n\n  [REDACTED:SECRET]\nnext_key: safe",
        leaks: ["dummyvalue"],
      },
      {
        input: "password: # comment\n  'dummyvalue'",
        expected: "password: # comment\n  '[REDACTED:SECRET]'",
        leaks: ["dummyvalue"],
      },
      {
        input: "password: # comment\n\n  # second comment\n  \"dummyvalue\"\nnext_key: safe",
        expected: "password: # comment\n\n  # second comment\n  \"[REDACTED:SECRET]\"\nnext_key: safe",
        leaks: ["dummyvalue"],
      },
      {
        input: "password: &a\n\n  # c1\n  !!str # c2\n\n  # c3\n  dummyvalue\nnext_key: safe",
        expected: "password: &a\n\n  # c1\n  !!str # c2\n\n  # c3\n  [REDACTED:SECRET]\nnext_key: safe",
        leaks: ["dummyvalue"],
      },
      {
        input: "password:\n  # comment before scalar\n  'dummyvalue'\nnext_key: safe",
        expected: "password:\n  # comment before scalar\n  '[REDACTED:SECRET]'\nnext_key: safe",
        leaks: ["dummyvalue"],
      },
      {
        input: "password: !!str\r\n\r\n  dummyvalue\r\nnext_key: safe",
        expected: "password: !!str\r\n\r\n  [REDACTED:SECRET]\r\nnext_key: safe",
        leaks: ["dummyvalue"],
      },
      // Finding 3: tagged YAML plain scalars (multi-word and indented multiline continuations)
      {
        input: "password: !!str demo phrase",
        expected: "password: !!str [REDACTED:SECRET]",
        leaks: ["demo", "phrase"],
      },
      {
        input: "password: !!str demo phrase # trailing note",
        expected: "password: !!str [REDACTED:SECRET] # trailing note",
        leaks: ["demo", "phrase"],
      },
      {
        input: "password: !!str demo#notcomment phrase # real comment",
        expected: "password: !!str [REDACTED:SECRET] # real comment",
        leaks: ["demo", "notcomment", "phrase"],
      },
      {
        input: "password: !!str demo phrase\n  indented continuation\n  third line\nnext_key: safe",
        expected: "password: !!str [REDACTED:SECRET]\nnext_key: safe",
        leaks: ["demo", "phrase", "indented", "continuation", "third line"],
      },
      {
        input: "password: !!str demo phrase\n\n  after blank line\n\nnext_key: safe",
        expected: "password: !!str [REDACTED:SECRET]\n\nnext_key: safe",
        leaks: ["demo", "phrase", "after blank line"],
      },
      {
        input: "auth:\n  password: &a !custom demo phrase\n    line two\n    line three\n  next_key: safe",
        expected: "auth:\n  password: &a !custom [REDACTED:SECRET]\n  next_key: safe",
        leaks: ["demo", "phrase", "line two", "line three"],
      },
      {
        input: "password: !!str\n  demo phrase\n  second line\nnext_key: safe",
        expected: "password: !!str\n  [REDACTED:SECRET]\nnext_key: safe",
        leaks: ["demo", "phrase", "second line"],
      },
      {
        input: "{password: !!str demo phrase, other: safe}",
        expected: "{password: !!str [REDACTED:SECRET], other: safe}",
        leaks: ["demo", "phrase"],
      },
      {
        input: "{password: !!str demo\n  phrase, other: safe}",
        expected: "{password: !!str [REDACTED:SECRET], other: safe}",
        leaks: ["demo", "phrase"],
      },
      // Untagged YAML flow-mapping plain scalars (single-tail, mid-mapping, commented, multiline)
      {
        input: '{note: "ok", password: dummy phrase}',
        expected: '{note: "ok", password: [REDACTED:SECRET]}',
        leaks: ["dummy", "phrase"],
      },
      {
        input: '{note: "ok", password: dummy phrase, host: app.example}',
        expected: '{note: "ok", password: [REDACTED:SECRET], host: app.example}',
        leaks: ["dummy", "phrase"],
      },
      {
        input: '{note: "ok", password: dummy phrase # trailing note\n}',
        expected: '{note: "ok", password: [REDACTED:SECRET] # trailing note\n}',
        leaks: ["dummy", "phrase"],
      },
      {
        input: '{note: "ok", password: dummy first\n  dummy second, host: app.example}',
        expected: '{note: "ok", password: [REDACTED:SECRET], host: app.example}',
        leaks: ["dummy", "first", "second"],
      },
      {
        input: 'config: {note: "ok", password: dummy phrase, host: app.example}',
        expected: 'config: {note: "ok", password: [REDACTED:SECRET], host: app.example}',
        leaks: ["dummy", "phrase"],
      },
      {
        input: "{password: {api_key: dummy phrase}, host: app.example}",
        expected: "{password: {api_key: [REDACTED:SECRET]}, host: app.example}",
        leaks: ["dummy", "phrase"],
      },
      // Quoted flow delimiters inside YAML flow collections must never corrupt flow depth
      {
        input: '{label: "}", password: dummy secret words}',
        expected: '{label: "}", password: [REDACTED:SECRET]}',
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{label: '}', password: dummy secret words}",
        expected: "{label: '}', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: '{label: "escaped \\"}\\" brace", password: dummy secret words}',
        expected: '{label: "escaped \\"}\\" brace", password: [REDACTED:SECRET]}',
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{label: 'escaped ''}'' brace', password: dummy secret words}",
        expected: "{label: 'escaped ''}'' brace', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: '{label: "trail\\\\", b: "}", password: dummy secret words}',
        expected: '{label: "trail\\\\", b: "}", password: [REDACTED:SECRET]}',
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{label: 'trail\\', b: '}', password: dummy secret words}",
        expected: "{label: 'trail\\', b: '}', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: '[label: "]", password: dummy secret words]',
        expected: '[label: "]", password: [REDACTED:SECRET]]',
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "[label: ']', password: dummy secret words]",
        expected: "[label: ']', password: [REDACTED:SECRET]]",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: '["]", password: dummy secret words]',
        expected: '["]", password: [REDACTED:SECRET]]',
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "[']', password: dummy secret words]",
        expected: "[']', password: [REDACTED:SECRET]]",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: '{label: "# }", password: dummy secret words}',
        expected: '{label: "# }", password: [REDACTED:SECRET]}',
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: '{label: "line1\n}", password: dummy secret words}',
        expected: '{label: "line1\n}", password: [REDACTED:SECRET]}',
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: '{label: "a } b", password: dummy secret words}',
        expected: '{label: "a } b", password: [REDACTED:SECRET]}',
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{label: 'a } b', password: dummy secret words}",
        expected: "{label: 'a } b', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: '{"label":"a } b", password: dummy secret words}',
        expected: '{"label":"a } b", password: [REDACTED:SECRET]}',
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: '{label: !!str "a } b", password: dummy secret words}',
        expected: '{label: !!str "a } b", password: [REDACTED:SECRET]}',
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{label: &a1 'a } b', password: dummy secret words}",
        expected: "{label: &a1 'a } b', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{label:\n  'a } b', password: dummy secret words}",
        expected: "{label:\n  'a } b', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: '{? "key } 1" : "val } 1", password: dummy secret words}',
        expected: '{? "key } 1" : "val } 1", password: [REDACTED:SECRET]}',
        leaks: ["dummy", "secret", "words"],
      },
      // YAML verbatim tags (`!<...>`) containing flow indicators, colons, quotes, or `#`
      {
        input: "{label: !<tag:example.org,2020:x> 'a } b', password: dummy secret words}",
        expected: "{label: !<tag:example.org,2020:x> 'a } b', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: '{label: !<tag:example.org,2020:x> "a } b", password: dummy secret words}',
        expected: '{label: !<tag:example.org,2020:x> "a } b", password: [REDACTED:SECRET]}',
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{label: !<tag:example.org,2020:a:b[0]{1}> 'a } b', password: dummy secret words}",
        expected: "{label: !<tag:example.org,2020:a:b[0]{1}> 'a } b', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: `{label: !<tag:example.org,2020:a}b]c{d[e,f:g'h"i#j> 'a } b', password: dummy secret words}`,
        expected: `{label: !<tag:example.org,2020:a}b]c{d[e,f:g'h"i#j> 'a } b', password: [REDACTED:SECRET]}`,
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{label: !<tag:example.org,2020:a}b> ok, password: dummy secret words}",
        expected: "{label: !<tag:example.org,2020:a}b> ok, password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{!<tag:example.org,2020:a:b[0]{1}> 'k } 1': 'v } 1', password: dummy secret words}",
        expected: "{!<tag:example.org,2020:a:b[0]{1}> 'k } 1': 'v } 1', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{!<tag:example.org,2020:a:b[0]{1}> password: dummy secret words}",
        expected: "{!<tag:example.org,2020:a:b[0]{1}> password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{!<tag:example.org,2020:a:b[0]{1}> 'password': dummy secret words}",
        expected: "{!<tag:example.org,2020:a:b[0]{1}> 'password': [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input:
          "{? !<tag:example.org,2020:a:b[0]{1}> 'k } 1' : !<tag:example.org,2020:a:b[0]{1}> 'v } 1', password: dummy secret words}",
        expected:
          "{? !<tag:example.org,2020:a:b[0]{1}> 'k } 1' : !<tag:example.org,2020:a:b[0]{1}> 'v } 1', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{!<tag:example.org,2020:a:b[0]{1}>: 'v } 1', password: dummy secret words}",
        expected: "{!<tag:example.org,2020:a:b[0]{1}>: 'v } 1', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{!<tag:example.org,2020:x>:'a } b', password: dummy secret words}",
        expected: "{!<tag:example.org,2020:x>:'a } b', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{label: !<tag:example.org,2020:x>'a } b', password: dummy secret words}",
        expected: "{label: !<tag:example.org,2020:x>'a } b', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{label: !<tag:example.org,2020:x>{a: 'b } c'}, password: dummy secret words}",
        expected: "{label: !<tag:example.org,2020:x>{a: 'b } c'}, password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{password: !<tag:example.org,2020:x>'dummy secret words'}",
        expected: "{password: !<tag:example.org,2020:x>'[REDACTED:SECRET]'}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{password: !<tag:example.org,2020:x>dummy secret words}",
        expected: "{password: !<tag:example.org,2020:x>[REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{label: !<tag:example.org,2020:password:v1> 'a } b', token: dummy secret words}",
        expected: "{label: !<tag:example.org,2020:password:v1> 'a } b', token: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "[!<tag:example.org,2020:a]b[0]{1}> 'a ] b', password: dummy secret words]",
        expected: "[!<tag:example.org,2020:a]b[0]{1}> 'a ] b', password: [REDACTED:SECRET]]",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "[!<tag:example.org,2020:a]b> password: dummy secret words]",
        expected: "[!<tag:example.org,2020:a]b> password: [REDACTED:SECRET]]",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input:
          "{nested: !<tag:example.org,2020:map> {inner: !<tag:example.org,2020:x> 'a } b'}, password: dummy secret words}",
        expected:
          "{nested: !<tag:example.org,2020:map> {inner: !<tag:example.org,2020:x> 'a } b'}, password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{nested: {inner: !<tag:example.org,2020:x>}, password: dummy secret words}",
        expected: "{nested: {inner: !<tag:example.org,2020:x>}, password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input:
          "config: !<tag:example.org,2020:map> {label: !<tag:example.org,2020:x> 'a } b', password: dummy secret words}",
        expected:
          "config: !<tag:example.org,2020:map> {label: !<tag:example.org,2020:x> 'a } b', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input:
          "!<tag:example.org,2020:map> {label: !<tag:example.org,2020:x> 'a } b', password: dummy secret words}",
        expected:
          "!<tag:example.org,2020:map> {label: !<tag:example.org,2020:x> 'a } b', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{label: !<tag:example.org,2020:x>\n  'a } b', password: dummy secret words}",
        expected: "{label: !<tag:example.org,2020:x>\n  'a } b', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input:
          "{label: !<tag:example.org,2020:x> # comment\n  'a } b', password: dummy secret words}",
        expected:
          "{label: !<tag:example.org,2020:x> # comment\n  'a } b', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{label: &a1 !<tag:example.org,2020:x> 'a } b', password: dummy secret words}",
        expected: "{label: &a1 !<tag:example.org,2020:x> 'a } b', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{label: !<tag:example.org,2020:x> &a1 'a } b', password: dummy secret words}",
        expected: "{label: !<tag:example.org,2020:x> &a1 'a } b', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "!<tag:example.org,2020:k> password: dummy secret words\nnext: ok",
        expected: "!<tag:example.org,2020:k> password: [REDACTED:SECRET]\nnext: ok",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "&a !<tag:example.org,2020:k> password: dummy secret words\nnext: ok",
        expected: "&a !<tag:example.org,2020:k> password: [REDACTED:SECRET]\nnext: ok",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "!<tag:example.org,2020:k> &a password: dummy secret words\nnext: ok",
        expected: "!<tag:example.org,2020:k> &a password: [REDACTED:SECRET]\nnext: ok",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "!<tag:example.org,2020:k>&a password: dummy secret words\nnext: ok",
        expected: "!<tag:example.org,2020:k>&a password: [REDACTED:SECRET]\nnext: ok",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "&a !!str password: dummy secret words\nnext: ok",
        expected: "&a !!str password: [REDACTED:SECRET]\nnext: ok",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "!!str &a password: dummy secret words\nnext: ok",
        expected: "!!str &a password: [REDACTED:SECRET]\nnext: ok",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "&a ! password: dummy secret words\nnext: ok",
        expected: "&a ! password: [REDACTED:SECRET]\nnext: ok",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "! &a password: dummy secret words\nnext: ok",
        expected: "! &a password: [REDACTED:SECRET]\nnext: ok",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "&a password: dummy secret words\nnext: ok",
        expected: "&a password: [REDACTED:SECRET]\nnext: ok",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "!!str password: dummy secret words\nnext: ok",
        expected: "!!str password: [REDACTED:SECRET]\nnext: ok",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "! password: dummy secret words\nnext: ok",
        expected: "! password: [REDACTED:SECRET]\nnext: ok",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "  &a !<tag:example.org,2020:k> password: dummy secret words\n    continued line\n  next: ok",
        expected: "  &a !<tag:example.org,2020:k> password: [REDACTED:SECRET]\n  next: ok",
        leaks: ["dummy", "secret", "words", "continued", "line"],
      },
      {
        input: "  !<tag:example.org,2020:k> &a password: dummy secret words\n    continued line\n  next: ok",
        expected: "  !<tag:example.org,2020:k> &a password: [REDACTED:SECRET]\n  next: ok",
        leaks: ["dummy", "secret", "words", "continued", "line"],
      },
      {
        input: "items:\n  - &a !<tag:example.org,2020:k> password: dummy secret words\n      seq continued\n    other: ok",
        expected: "items:\n  - &a !<tag:example.org,2020:k> password: [REDACTED:SECRET]\n    other: ok",
        leaks: ["dummy", "secret", "words", "seq continued"],
      },
      {
        input: "items:\n  - !<tag:example.org,2020:k> &a password: dummy secret words\n      seq continued\n    other: ok",
        expected: "items:\n  - !<tag:example.org,2020:k> &a password: [REDACTED:SECRET]\n    other: ok",
        leaks: ["dummy", "secret", "words", "seq continued"],
      },
      {
        input: "{&a !<tag:example.org,2020:k> password: dummy secret words}",
        expected: "{&a !<tag:example.org,2020:k> password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{!<tag:example.org,2020:k> &a password: dummy secret words}",
        expected: "{!<tag:example.org,2020:k> &a password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "!<tag:example.org,2020:k> password: |-\n  dummy secret words\nnext: ok",
        expected: "!<tag:example.org,2020:k> password: |-\n  [REDACTED:SECRET]\nnext: ok",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "&a !<tag:example.org,2020:k> password: |-\n  dummy secret words\nnext: ok",
        expected: "&a !<tag:example.org,2020:k> password: |-\n  [REDACTED:SECRET]\nnext: ok",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "!<tag:example.org,2020:k> &a password: |-\n  dummy secret words\nnext: ok",
        expected: "!<tag:example.org,2020:k> &a password: |-\n  [REDACTED:SECRET]\nnext: ok",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "&a !!str password: |-\n  dummy secret words\nnext: ok",
        expected: "&a !!str password: |-\n  [REDACTED:SECRET]\nnext: ok",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "!!str &a password: |-\n  dummy secret words\nnext: ok",
        expected: "!!str &a password: |-\n  [REDACTED:SECRET]\nnext: ok",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "&a ! password: |-\n  dummy secret words\nnext: ok",
        expected: "&a ! password: |-\n  [REDACTED:SECRET]\nnext: ok",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "! &a password: |-\n  dummy secret words\nnext: ok",
        expected: "! &a password: |-\n  [REDACTED:SECRET]\nnext: ok",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "&a !<tag:example.org,2020:k> password:\n  |-\n    dummy secret words\nnext: ok",
        expected: "&a !<tag:example.org,2020:k> password:\n  |-\n    [REDACTED:SECRET]\nnext: ok",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "password: !<tag:example.org,2020:x>|-\n  dummy secret words\nnext: ok",
        expected: "password: !<tag:example.org,2020:x>|-\n  [REDACTED:SECRET]\nnext: ok",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "&a hello password: dummy1 expires today",
        expected: "&a hello password: [REDACTED:SECRET] expires today",
        leaks: ["dummy1"],
      },
      {
        input: "!<unclosed password: dummy1 expires today",
        expected: "!<unclosed password: [REDACTED:SECRET] expires today",
        leaks: ["dummy1"],
      },
      // Non-verbatim tags (`!=`, bare `!`), `<` in plain scalars, empty `!<>`, and unclosed `!<...`
      {
        input: "{label: != 'a } b', password: dummy secret words}",
        expected: "{label: != 'a } b', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{label: ! 'a } b', password: dummy secret words}",
        expected: "{label: ! 'a } b', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{expr: a < b, c > d, password: dummy secret words}",
        expected: "{expr: a < b, c > d, password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{expr: a !< b, password: dummy secret words}",
        expected: "{expr: a !< b, password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{label: !<> 'a } b', password: dummy secret words}",
        expected: "{label: !<> 'a } b', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{label: !<unclosed, password: dummy secret words}",
        expected: "{label: !<unclosed, password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{label: !<unclosed,password: dummy secret words}",
        expected: "{label: !<unclosed,password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{label: !<unclosed 'a } b', password: dummy secret words}",
        expected: "{label: !<unclosed 'a } b', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{label: !<unclosed\n  'a } b', password: dummy secret words}",
        expected: "{label: !<unclosed\n  'a } b', password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      // Mid-plain-scalar quotes in YAML flow collections are literal characters, not quote openers
      {
        input: "{label: six ' feet, password: dummy secret words}",
        expected: "{label: six ' feet, password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: '{label: six " inches, password: dummy secret words}',
        expected: '{label: six " inches, password: [REDACTED:SECRET]}',
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{a: it's ok, password: dummy secret words}",
        expected: "{a: it's ok, password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{label: six\n  ' feet, password: dummy secret words}",
        expected: "{label: six\n  ' feet, password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{six ' feet: ok, password: dummy secret words}",
        expected: "{six ' feet: ok, password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{url: https://example.com/'foo, password: dummy secret words}",
        expected: "{url: https://example.com/'foo, password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "{note: why? 'because, password: dummy secret words}",
        expected: "{note: why? 'because, password: [REDACTED:SECRET]}",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "[six ' feet, password: dummy secret words]",
        expected: "[six ' feet, password: [REDACTED:SECRET]]",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: '[six " inches, password: dummy secret words]',
        expected: '[six " inches, password: [REDACTED:SECRET]]',
        leaks: ["dummy", "secret", "words"],
      },
      // Compact mappings inside YAML flow sequences
      {
        input: "[password: dummy secret words]",
        expected: "[password: [REDACTED:SECRET]]",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "[password: dummy secret words, other]",
        expected: "[password: [REDACTED:SECRET], other]",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "[other, password: dummy secret words, more]",
        expected: "[other, password: [REDACTED:SECRET], more]",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "items: [password: dummy secret words, other]",
        expected: "items: [password: [REDACTED:SECRET], other]",
        leaks: ["dummy", "secret", "words"],
      },
      {
        input: "[password: dummy secret words # trailing note\n]",
        expected: "[password: [REDACTED:SECRET] # trailing note\n]",
        leaks: ["dummy", "secret", "words"],
      },
      // Multiline YAML flow plain scalars at indent 0 (not terminated by block indentation)
      {
        input: "{password: first\nsecond word, ok: yes}",
        expected: "{password: [REDACTED:SECRET], ok: yes}",
        leaks: ["first", "second", "second word"],
      },
      {
        input: "[password: first\nsecond word, next]",
        expected: "[password: [REDACTED:SECRET], next]",
        leaks: ["first", "second", "second word"],
      },
      {
        input: "{password: first\n\nsecond word\nthird word, ok: yes}",
        expected: "{password: [REDACTED:SECRET], ok: yes}",
        leaks: ["first", "second", "third", "second word", "third word"],
      },
      {
        input: "{password: first\nsecond word # trailing comment\n, ok: yes}",
        expected: "{password: [REDACTED:SECRET] # trailing comment\n, ok: yes}",
        leaks: ["first", "second", "second word"],
      },
      {
        input: "{password: first\nsecond word\n---\nother: safe}",
        expected: "{password: [REDACTED:SECRET]\n---\nother: safe}",
        leaks: ["first", "second", "second word"],
      },
      {
        input: "{password: first\nsecond word\n...\nother: safe}",
        expected: "{password: [REDACTED:SECRET]\n...\nother: safe}",
        leaks: ["first", "second", "second word"],
      },
      {
        input: "{password:\nfirst\nsecond word, ok: yes}",
        expected: "{password:\n[REDACTED:SECRET], ok: yes}",
        leaks: ["first", "second", "second word"],
      },
      // Finding 4: multiline quoted scalars in YAML flow mappings
      {
        input: "{password: 'dummy first\n  dummy second'}",
        expected: "{password: '[REDACTED:SECRET]'}",
        leaks: ["dummy", "first", "second"],
      },
      {
        input: "{user: alice, password: 'dummy first\n  dummy second'}",
        expected: "{user: alice, password: '[REDACTED:SECRET]'}",
        leaks: ["dummy", "first", "second"],
      },
      {
        input: '{password: "dummy first\n  dummy second"}',
        expected: '{password: "[REDACTED:SECRET]"}',
        leaks: ["dummy", "first", "second"],
      },
      {
        input: '{password: "dummy first\\\n  dummy second"}',
        expected: '{password: "[REDACTED:SECRET]"}',
        leaks: ["dummy", "first", "second"],
      },
      {
        input: "  config: {user: alice, password: 'dummy first\n    dummy second'}",
        expected: "  config: {user: alice, password: '[REDACTED:SECRET]'}",
        leaks: ["dummy", "first", "second"],
      },
      {
        input: "{\n  password: 'dummy first\n  dummy second'\n}",
        expected: "{\n  password: '[REDACTED:SECRET]'\n}",
        leaks: ["dummy", "first", "second"],
      },
      {
        input: "{password: 'dummy first\n\n  dummy second', next: 'ok'}",
        expected: "{password: '[REDACTED:SECRET]', next: 'ok'}",
        leaks: ["dummy", "first", "second"],
      },
      {
        input: "{password: 'dummy first\ndummy second'}",
        expected: "{password: '[REDACTED:SECRET]'}",
        leaks: ["dummy", "first", "second"],
      },
      // Finding 5: mid-line prose with `!` or `&` values must redact the value, not treat it as a YAML tag
      {
        input: "status: ok; password: !DummyValue expires today",
        expected: "status: ok; password: [REDACTED:SECRET] expires today",
        leaks: ["!DummyValue", "DummyValue"],
      },
      {
        input: "status: ok; password: !!DummyValue expires today",
        expected: "status: ok; password: [REDACTED:SECRET] expires today",
        leaks: ["!!DummyValue", "DummyValue"],
      },
      {
        input: "status: ok; api_key: &DummyAnchor expires today",
        expected: "status: ok; api_key: [REDACTED:SECRET] expires today",
        leaks: ["&DummyAnchor", "DummyAnchor"],
      },
      {
        input: "status: ok, password: !DummyValue expires today",
        expected: "status: ok, password: [REDACTED:SECRET] expires today",
        leaks: ["!DummyValue", "DummyValue"],
      },
      {
        input: "password=!DummyValue expires today",
        expected: "password=[REDACTED:SECRET] expires today",
        leaks: ["!DummyValue", "DummyValue"],
      },
      {
        input: "password:#not_a_comment",
        expected: "password:[REDACTED:SECRET]",
        leaks: ["not_a_comment"],
      },
    ];

    for (const { input, expected, leaks } of cases) {
      const res = scrubSecretsAndPii(input, { redactHighEntropy: false });
      expect(res.text).toBe(expected);
      expect(res.count).toBe(1);
      expect(res.categories).toEqual(["secret_field"]);
      for (const secret of leaks) {
        expect(res.text).not.toContain(secret);
      }
      // Idempotent on second pass
      const again = scrubSecretsAndPii(res.text, { redactHighEntropy: false });
      expect(again.text).toBe(expected);
      expect(again.count).toBe(0);
    }

    // YAML node properties / comments with no scalar value produce 0 redactions and stay intact
    const emptyTaggedCases = [
      "password: !!str",
      "password: !!str # comment only",
      "password: &a !!str\nnext_key: safe",
      "password: # comment only\nnext_key: safe",
      "{password: !!str, next: safe}",
      "password: &cfg\n  min_length: 12",
    ];
    for (const input of emptyTaggedCases) {
      const res = scrubSecretsAndPii(input, { redactHighEntropy: false });
      expect(res.text).toBe(input);
      expect(res.count).toBe(0);
      expect(res.categories).toEqual([]);
    }

    // Unterminated quote inside a YAML flow mapping must not swallow unindented sibling keys
    const unterminatedFlow = scrubSecretsAndPii("{password: 'unclosed_secret\nnext_key: safe", {
      redactHighEntropy: false,
    });
    expect(unterminatedFlow.text).toBe("{password: '[REDACTED:SECRET]\nnext_key: safe");
    expect(unterminatedFlow.count).toBe(1);

    // Multiple untagged plain-scalar secret entries in one YAML flow mapping
    const multiFlowPlain = scrubSecretsAndPii(
      '{note: "ok", password: dummy phrase, api_key: second secret phrase, host: app.example}',
      { redactHighEntropy: false },
    );
    expect(multiFlowPlain.text).toBe(
      '{note: "ok", password: [REDACTED:SECRET], api_key: [REDACTED:SECRET], host: app.example}',
    );
    expect(multiFlowPlain.count).toBe(2);
    expect(multiFlowPlain.categories).toEqual(["secret_field"]);

    // Credential `=` query/param values inside YAML verbatim tag URIs remain redacted while the
    // tag stays opaque to YAML delimiter/flow-depth/quote tracking for following entries
    const verbatimUriCases: Array<{
      input: string;
      expected: string;
      count: number;
      leaks: string[];
    }> = [
      {
        input: "!<https://example.org/x?password=dummysecret&ok=1>",
        expected: "!<https://example.org/x?password=[REDACTED:SECRET]&ok=1>",
        count: 1,
        leaks: ["dummysecret"],
      },
      {
        input: "!<https://example.org/a,b?password=dummysecret>",
        expected: "!<https://example.org/a,b?password=[REDACTED:SECRET]>",
        count: 1,
        leaks: ["dummysecret"],
      },
      {
        input: "!<https://example.org/x?password=dummysecret;ok=1>",
        expected: "!<https://example.org/x?password=[REDACTED:SECRET];ok=1>",
        count: 1,
        leaks: ["dummysecret"],
      },
      {
        input: "!<https://example.org/x?password=dummysecret#frag>",
        expected: "!<https://example.org/x?password=[REDACTED:SECRET]#frag>",
        count: 1,
        leaks: ["dummysecret"],
      },
      {
        input: "!<https://example.org/x?password=dummy1&api_key=dummy2&ok=1>",
        expected: "!<https://example.org/x?password=[REDACTED:SECRET]&api_key=[REDACTED:SECRET]&ok=1>",
        count: 2,
        leaks: ["dummy1", "dummy2"],
      },
      {
        input:
          "{label: !<https://example.org/a,b?password=dummysecret> 'a } b', token: dummy secret words}",
        expected:
          "{label: !<https://example.org/a,b?password=[REDACTED:SECRET]> 'a } b', token: [REDACTED:SECRET]}",
        count: 2,
        leaks: ["dummysecret", "dummy", "secret", "words"],
      },
      {
        input:
          "{label: !<https://example.org/a,b?password=dummysecret&ok=1> 'a } b', token: dummy secret words}",
        expected:
          "{label: !<https://example.org/a,b?password=[REDACTED:SECRET]&ok=1> 'a } b', token: [REDACTED:SECRET]}",
        count: 2,
        leaks: ["dummysecret", "dummy", "secret", "words"],
      },
      {
        input:
          "{label: !<tag:example.org,2020:password:v1?api_key=dummysecret&ok=1> 'a } b', token: dummy secret words}",
        expected:
          "{label: !<tag:example.org,2020:password:v1?api_key=[REDACTED:SECRET]&ok=1> 'a } b', token: [REDACTED:SECRET]}",
        count: 2,
        leaks: ["dummysecret", "dummy", "secret", "words"],
      },
      {
        input:
          "!<https://example.org/x?password=dummysecret&ok=1> &a token: dummy secret words\nnext: ok",
        expected:
          "!<https://example.org/x?password=[REDACTED:SECRET]&ok=1> &a token: [REDACTED:SECRET]\nnext: ok",
        count: 2,
        leaks: ["dummysecret", "dummy", "secret", "words"],
      },
      {
        input:
          "&a !<https://example.org/x?password=dummysecret&ok=1> token: dummy secret words\nnext: ok",
        expected:
          "&a !<https://example.org/x?password=[REDACTED:SECRET]&ok=1> token: [REDACTED:SECRET]\nnext: ok",
        count: 2,
        leaks: ["dummysecret", "dummy", "secret", "words"],
      },
      {
        input: "token: !<https://example.org/x?password=dummysecret&ok=1> dummy secret words\nnext: ok",
        expected: "token: !<https://example.org/x?password=[REDACTED:SECRET]&ok=1> [REDACTED:SECRET]\nnext: ok",
        count: 2,
        leaks: ["dummysecret", "dummy", "secret", "words"],
      },
      {
        input: "token: !<https://example.org/x?password=dummysecret&ok=1>",
        expected: "token: !<https://example.org/x?password=[REDACTED:SECRET]&ok=1>",
        count: 1,
        leaks: ["dummysecret"],
      },
      {
        input:
          "token: !<https://example.org/x?password=dummysecret&ok=1> |-\n  dummy secret body\nnext: ok",
        expected:
          "token: !<https://example.org/x?password=[REDACTED:SECRET]&ok=1> |-\n  [REDACTED:SECRET]\nnext: ok",
        count: 2,
        leaks: ["dummysecret", "dummy", "secret", "body"],
      },
      // Shorthand YAML tags and anchors with embedded `=` credentials
      {
        input: "token: !example?password=dummyvalue sample text",
        expected: "token: !example?password=[REDACTED:SECRET] [REDACTED:SECRET]",
        count: 2,
        leaks: ["dummyvalue", "sample", "text"],
      },
      {
        input: "token: !!tag?token=dummy&ok=1 sample text",
        expected: "token: !!tag?token=[REDACTED:SECRET]&ok=1 [REDACTED:SECRET]",
        count: 2,
        leaks: ["dummy", "sample", "text"],
      },
      {
        input: "token: !tag;token=dummy sample text",
        expected: "token: !tag;token=[REDACTED:SECRET] [REDACTED:SECRET]",
        count: 2,
        leaks: ["dummy", "sample", "text"],
      },
      {
        input: "token: !example?password=dummy1&api_key=dummy2 sample text",
        expected: "token: !example?password=[REDACTED:SECRET]&api_key=[REDACTED:SECRET] [REDACTED:SECRET]",
        count: 3,
        leaks: ["dummy1", "dummy2", "sample", "text"],
      },
      {
        input: "token: !example?password=dummyvalue",
        expected: "token: !example?password=[REDACTED:SECRET]",
        count: 1,
        leaks: ["dummyvalue"],
      },
      {
        input:
          "token: !example?password=dummyvalue |-\n  dummy secret body\nnext: ok",
        expected:
          "token: !example?password=[REDACTED:SECRET] |-\n  [REDACTED:SECRET]\nnext: ok",
        count: 2,
        leaks: ["dummyvalue", "dummy", "secret", "body"],
      },
      {
        input: "token: &a?password=dummyvalue sample text",
        expected: "token: &a?password=[REDACTED:SECRET] [REDACTED:SECRET]",
        count: 2,
        leaks: ["dummyvalue", "sample", "text"],
      },
      {
        input: "token: &a?api_key=dummy1 !example?password=dummy2 sample text",
        expected:
          "token: &a?api_key=[REDACTED:SECRET] !example?password=[REDACTED:SECRET] [REDACTED:SECRET]",
        count: 3,
        leaks: ["dummy1", "dummy2", "sample", "text"],
      },
      {
        input: "!example?api_key=dummysecret",
        expected: "!example?api_key=[REDACTED:SECRET]",
        count: 1,
        leaks: ["dummysecret"],
      },
      {
        input: "!!tag?token=dummy1&password=dummy2&ok=1",
        expected: "!!tag?token=[REDACTED:SECRET]&password=[REDACTED:SECRET]&ok=1",
        count: 2,
        leaks: ["dummy1", "dummy2"],
      },
      {
        input: "!tag;token=dummy#frag",
        expected: "!tag;token=[REDACTED:SECRET]#frag",
        count: 1,
        leaks: ["dummy"],
      },
      {
        input: "[!example?api_key=dummysecret]",
        expected: "[!example?api_key=[REDACTED:SECRET]]",
        count: 1,
        leaks: ["dummysecret"],
      },
      {
        input:
          "{label: !example?password=dummysecret&ok=1 'a } b', token: dummy secret words}",
        expected:
          "{label: !example?password=[REDACTED:SECRET]&ok=1 'a } b', token: [REDACTED:SECRET]}",
        count: 2,
        leaks: ["dummysecret", "dummy", "secret", "words"],
      },
      {
        input: "{!example?password=dummysecret token: dummy secret words}",
        expected: "{!example?password=[REDACTED:SECRET] token: [REDACTED:SECRET]}",
        count: 2,
        leaks: ["dummysecret", "dummy", "secret", "words"],
      },
      {
        input:
          "!example?password=dummysecret&ok=1 &a token: dummy secret words\nnext: ok",
        expected:
          "!example?password=[REDACTED:SECRET]&ok=1 &a token: [REDACTED:SECRET]\nnext: ok",
        count: 2,
        leaks: ["dummysecret", "dummy", "secret", "words"],
      },
      {
        input: "{label: !ns:password:v1 'a } b', token: dummy secret words}",
        expected: "{label: !ns:password:v1 'a } b', token: [REDACTED:SECRET]}",
        count: 1,
        leaks: ["dummy", "secret", "words"],
      },
    ];

    for (const { input, expected, count, leaks } of verbatimUriCases) {
      const res = scrubSecretsAndPii(input, { redactHighEntropy: false });
      expect(res.text).toBe(expected);
      expect(res.count).toBe(count);
      expect(res.categories).toEqual(["secret_field"]);
      for (const secret of leaks) {
        expect(res.text).not.toContain(secret);
      }
      // Idempotent on second pass
      const again = scrubSecretsAndPii(res.text, { redactHighEntropy: false });
      expect(again.text).toBe(expected);
      expect(again.count).toBe(0);
    }
  });

  test("redacts untagged inline YAML block-mapping plain scalars and indented continuations while keeping sibling keys and prose safe", () => {
    const cases = [
      {
        input: "passphrase: my secret words\n  continued\nother_key: visible",
        expected: "passphrase: [REDACTED:SECRET]\nother_key: visible",
        leaks: ["my secret words", "secret", "words", "continued"],
      },
      {
        input: "password: alpha beta gamma\n  delta epsilon\n  zeta eta\nnext_key: safe",
        expected: "password: [REDACTED:SECRET]\nnext_key: safe",
        leaks: ["alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta"],
      },
      {
        input: "auth:\n  passphrase: first secret line\n    indented second line\n  other_key: visible",
        expected: "auth:\n  passphrase: [REDACTED:SECRET]\n  other_key: visible",
        leaks: ["first secret line", "indented second line"],
      },
      {
        input: "items:\n  - passphrase: seq secret words\n      seq continued\n    other_key: visible",
        expected: "items:\n  - passphrase: [REDACTED:SECRET]\n    other_key: visible",
        leaks: ["seq secret words", "seq continued"],
      },
      {
        input: "passphrase: my secret words\n\n  continued after blank\n\nother_key: visible",
        expected: "passphrase: [REDACTED:SECRET]\n\nother_key: visible",
        leaks: ["my secret words", "continued after blank"],
      },
      {
        input: "passphrase: my secret words\r\n  continued crlf\r\nother_key: visible",
        expected: "passphrase: [REDACTED:SECRET]\r\nother_key: visible",
        leaks: ["my secret words", "continued crlf"],
      },
      {
        input: "passphrase: my secret words # trailing comment\n  not continued\nother_key: visible",
        expected: "passphrase: [REDACTED:SECRET] # trailing comment\n  not continued\nother_key: visible",
        leaks: ["my secret words"],
      },
      {
        input: "passphrase: my secret words\n  nested_key: visible",
        expected: "passphrase: [REDACTED:SECRET]\n  nested_key: visible",
        leaks: ["my secret words"],
      },
      {
        input: "passphrase: my secret:123 words\n  part2:456\nother_key: visible",
        expected: "passphrase: [REDACTED:SECRET]\nother_key: visible",
        leaks: ["secret:123", "part2:456"],
      },
      {
        input: "passphrase: alpha, beta, gamma\n  delta\nother_key: visible",
        expected: "passphrase: [REDACTED:SECRET]\nother_key: visible",
        leaks: ["alpha", "beta", "gamma", "delta"],
      },
      {
        input: "passphrase: {api_key: dummy value, host: app.example}",
        expected: "passphrase: {api_key: [REDACTED:SECRET], host: app.example}",
        leaks: ["dummy", "value"],
      },
      {
        input: "passphrase: dummy1, other: safe",
        expected: "passphrase: [REDACTED:SECRET], other: safe",
        leaks: ["dummy1"],
      },
      {
        input: "passphrase: dummy1; other: safe",
        expected: "passphrase: [REDACTED:SECRET]; other: safe",
        leaks: ["dummy1"],
      },
      {
        input: "Note: passphrase: dummy1 expires today",
        expected: "Note: passphrase: [REDACTED:SECRET] expires today",
        leaks: ["dummy1"],
      },
      {
        input: "status: ok; passphrase: dummy1 expires today",
        expected: "status: ok; passphrase: [REDACTED:SECRET] expires today",
        leaks: ["dummy1"],
      },
    ];

    for (const { input, expected, leaks } of cases) {
      const res = scrubSecretsAndPii(input, { redactHighEntropy: false });
      expect(res.text).toBe(expected);
      expect(res.count).toBe(1);
      expect(res.categories).toEqual(["secret_field"]);
      for (const secret of leaks) {
        expect(res.text).not.toContain(secret);
      }

      // Idempotent on second pass
      const again = scrubSecretsAndPii(res.text, { redactHighEntropy: false });
      expect(again.text).toBe(expected);
      expect(again.count).toBe(0);
    }

    // Multiple untagged inline block-mapping secrets in one YAML document
    const multiDoc = scrubSecretsAndPii(
      "passphrase: first secret words\n  continued one\nother_key: visible\napi_key: second secret words\n  continued two\nfinal_key: ok",
      { redactHighEntropy: false },
    );
    expect(multiDoc.text).toBe(
      "passphrase: [REDACTED:SECRET]\nother_key: visible\napi_key: [REDACTED:SECRET]\nfinal_key: ok",
    );
    expect(multiDoc.count).toBe(2);
    expect(multiDoc.categories).toEqual(["secret_field"]);

    // Adversarial O(n) check on repeated empty single-quote pairs inside a block plain scalar
    const repeatedSq = "password: x" + " ''".repeat(20_000);
    const start = performance.now();
    const advRes = scrubSecretsAndPii(repeatedSq, {
      redactPii: false,
      redactHighEntropy: false,
      redactLocalPaths: false,
    });
    expect(advRes.text).toBe("password: [REDACTED:SECRET]");
    expect(advRes.count).toBe(1);
    expect(performance.now() - start).toBeLessThan(250);
  });

  test("scales linearly O(n) across tagged YAML headers, property-only headers, and single-line bare assignments", () => {
    const scrubOpts = {
      redactPii: false,
      redactHighEntropy: false,
      redactLocalPaths: false,
    };

    const measureMedianPerCallMs = (fn: () => void, batchSize: number, runs = 5): number => {
      // Warm up JIT before measuring
      fn();
      const samples: number[] = [];
      for (let r = 0; r < runs; r += 1) {
        const start = performance.now();
        for (let b = 0; b < batchSize; b += 1) {
          fn();
        }
        samples.push((performance.now() - start) / batchSize);
      }
      samples.sort((a, b) => a - b);
      return samples[Math.floor(samples.length / 2)]!;
    };

    const smallN = 500;
    const scaleFactor = 10;
    const largeN = smallN * scaleFactor; // 10x input -> ~10x for O(n) vs ~100x for O(n^2)

    const workloads: Array<{
      name: string;
      build: (n: number) => string;
      expectedCount: (n: number) => number;
      verify: (text: string, n: number) => void;
    }> = [
      {
        name: "tagged YAML block scalars",
        build: (n) =>
          Array.from(
            { length: n },
            (_, i) => `svc_${i}_secret: !!str\n  # note ${i}\n  |\n    dummy_body_${i}\n`,
          ).join(""),
        expectedCount: (n) => n,
        verify: (text, n) => {
          expect(text).not.toContain("dummy_body_0");
          expect(text).not.toContain(`dummy_body_${n - 1}`);
          expect(text).toContain("svc_0_secret: !!str\n  # note 0\n  |\n    [REDACTED:SECRET]\n");
        },
      },
      {
        name: "inline tagged YAML plain scalars",
        build: (n) =>
          Array.from(
            { length: n },
            (_, i) => `svc_${i}_api_key: &a${i} !!str dummy val ${i}`,
          ).join("\n"),
        expectedCount: (n) => n,
        verify: (text, n) => {
          expect(text).not.toContain("dummy val 0");
          expect(text).not.toContain(`dummy val ${n - 1}`);
          expect(text).toContain("svc_0_api_key: &a0 !!str [REDACTED:SECRET]");
        },
      },
      {
        name: "property-only YAML headers with no secret values",
        build: (n) => Array.from({ length: n }, (_, i) => `svc_${i}_password: !!str`).join("\n"),
        expectedCount: () => 0,
        verify: (text, n) => {
          expect(text).toContain("svc_0_password: !!str");
          expect(text).toContain(`svc_${n - 1}_password: !!str`);
        },
      },
      {
        name: "single-line bare '=' assignments",
        build: (n) => Array.from({ length: n }, (_, i) => `password=v${i}`).join(" "),
        expectedCount: (n) => n,
        verify: (text, n) => {
          expect(text).not.toContain("=v0");
          expect(text).not.toContain(`=v${n - 1}`);
          expect(text.startsWith("password=[REDACTED:SECRET] ")).toBe(true);
        },
      },
      {
        name: "single-line bare ':' assignments",
        build: (n) => Array.from({ length: n }, (_, i) => `password: v${i}`).join(" "),
        expectedCount: (n) => n,
        verify: (text, n) => {
          expect(text).not.toContain(": v0");
          expect(text).not.toContain(`: v${n - 1}`);
          expect(text.startsWith("password: [REDACTED:SECRET] ")).toBe(true);
        },
      },
      {
        name: "single-line YAML flow mapping entries",
        build: (n) => `{${Array.from({ length: n }, (_, i) => `password: v${i}`).join(", ")}}`,
        expectedCount: (n) => n,
        verify: (text, n) => {
          expect(text).not.toContain(": v0");
          expect(text).not.toContain(`: v${n - 1}`);
          expect(text.startsWith("{password: [REDACTED:SECRET], ")).toBe(true);
        },
      },
      {
        name: "repeated unclosed YAML verbatim tags in flow mapping",
        build: (n) => `{${"!<,".repeat(n)} password: dummy secret words}`,
        expectedCount: () => 1,
        verify: (text) => {
          expect(text).toContain("password: [REDACTED:SECRET]}");
          expect(text).not.toContain("dummy");
          expect(text).not.toContain("secret");
          expect(text).not.toContain("words");
        },
      },
      {
        name: "compact flow secret entries starting with unclosed YAML verbatim tags",
        build: (n) => `{${Array.from({ length: n }, () => "password:!<a").join(",")}}`,
        expectedCount: (n) => n,
        verify: (text) => {
          expect(text.startsWith("{password:[REDACTED:SECRET],")).toBe(true);
          expect(text.endsWith(",password:[REDACTED:SECRET]}")).toBe(true);
          expect(text).not.toContain("!<a");
        },
      },
      {
        name: "long closed YAML verbatim tag with flow indicators",
        build: (n) =>
          `{label: !<tag:example.org,${"a,b:c[0]{1}".repeat(n)}> 'a } b', password: dummy secret words}`,
        expectedCount: () => 1,
        verify: (text) => {
          expect(text).toContain("'a } b', password: [REDACTED:SECRET]}");
          expect(text).not.toContain("dummy");
          expect(text).not.toContain("secret");
          expect(text).not.toContain("words");
        },
      },
    ];

    for (const workload of workloads) {
      const smallDoc = workload.build(smallN);
      const largeDoc = workload.build(largeN);

      const smallRes = scrubSecretsAndPii(smallDoc, scrubOpts);
      const largeRes = scrubSecretsAndPii(largeDoc, scrubOpts);

      expect(smallRes.count).toBe(workload.expectedCount(smallN));
      expect(largeRes.count).toBe(workload.expectedCount(largeN));
      workload.verify(smallRes.text, smallN);
      workload.verify(largeRes.text, largeN);

      const smallMs = measureMedianPerCallMs(() => scrubSecretsAndPii(smallDoc, scrubOpts), 8);
      const largeMs = measureMedianPerCallMs(() => scrubSecretsAndPii(largeDoc, scrubOpts), 2);
      const ratio = largeMs / Math.max(smallMs, 0.05);

      // For 10x input growth, O(n) scales ~10x while O(n^2) scales ~100x.
      expect(ratio).toBeLessThan(35);
      expect(largeMs).toBeLessThan(500);
    }

    // EOF and degenerate unclosed `!<...` inputs terminate immediately without false redactions
    for (const edge of ["{label: !<", "{label: !<unclosed", "!<", "!<>", "{password: !<tag:example.org,2020:x>}"]) {
      const res = scrubSecretsAndPii(edge, scrubOpts);
      expect(res.text).toBe(edge);
      expect(res.count).toBe(0);
    }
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

  test("preserves \\n-only, \\r-only, and \\r+\\n expanded variants when a dotenv value contains both \\n and \\r", () => {
    const content = [
      String.raw`MIXED_TOKEN="dummy\rpart\nline2"`,
      String.raw`MIXED_ESC_TOKEN="dummy\"q\rpart\nline2"`,
    ].join("\n");

    const parsed = parseEnvLiterals(content);
    const masker = new EnvLiteralMasker(parsed);

    const expectedVariants = [
      String.raw`dummy\rpart\nline2`,
      "dummy\\rpart\nline2",
      "dummy\rpart\\nline2",
      "dummy\rpart\nline2",
      'dummy\\"q\\rpart\nline2',
      'dummy"q\\rpart\nline2',
      'dummy"q\rpart\nline2',
    ];

    for (const variant of expectedVariants) {
      expect(parsed).toContain(variant);
      const masked = masker.mask(`val=${variant};`);
      expect(masked.text).toBe("val=[REDACTED:ENV];");
      expect(masked.count).toBe(1);
    }
  });

  test("extracts and masks runtime-decoded \\r, \\r\\n, and \\t escapes in double-quoted dotenv values", () => {
    const content = [
      String.raw`CR_TOKEN="dummy\rsecret"`,
      String.raw`CRLF_TOKEN="dummy\r\nsecret"`,
      String.raw`TAB_TOKEN="dummy\tsecret"`,
      String.raw`COMBO_SECRET="dummy\"quote\\slash\r\nline2"`,
    ].join("\n");

    const parsed = parseEnvLiterals(content);
    const masker = new EnvLiteralMasker(parsed);

    const decodedCases = [
      "dummy\rsecret",
      "dummy\r\nsecret",
      "dummy\tsecret",
      String.raw`dummy\rsecret`,
      String.raw`dummy\r\nsecret`,
      'dummy"quote\\slash\r\nline2',
      'dummy\\"quote\\\\slash\r\nline2',
    ];
    for (const variant of decodedCases) {
      expect(parsed).toContain(variant);
      const masked = masker.mask(`leaked=${variant};`);
      expect(masked.text).toBe("leaked=[REDACTED:ENV];");
      expect(masked.count).toBe(1);
    }

    // Runtime parity check against util.parseEnv when available
    const nodeUtil = require("node:util") as { parseEnv?: (s: string) => Record<string, string> };
    if (typeof nodeUtil.parseEnv === "function") {
      const runtimeEnv = nodeUtil.parseEnv(content);
      for (const runtimeValue of Object.values(runtimeEnv)) {
        expect(parsed).toContain(runtimeValue);
        const masked = masker.mask(`runtime=${runtimeValue}!`);
        expect(masked.text).toBe("runtime=[REDACTED:ENV]!");
        expect(masked.count).toBe(1);
      }
    }
  });

  test("extracts and masks complete python-dotenv double-quoted escapes (\\', \\a, \\b, \\f, \\v) as distinct variants", () => {
    const content = [
      String.raw`PY_SQ_TOKEN="dummy\'secret"`,
      String.raw`PY_BS_TOKEN="dummy\bsecret"`,
      String.raw`PY_FF_TOKEN="dummy\fsecret"`,
      String.raw`PY_VT_TOKEN="dummy\vsecret"`,
      String.raw`PY_BEL_TOKEN="dummy\asecret"`,
      String.raw`PY_FULL_SECRET="dummy\"dq\'sq\\sl\a\b\f\n\r\t\vend"`,
      String.raw`PY_COMBO_SECRET="dummy\"dq\'sq\\sl\b\f\n\r\t\vend"`,
      String.raw`PY_ESC_BS_SECRET="dummy\\b\\f\\v\\'keep"`,
      String.raw`PY_UNKNOWN_SECRET="dummy\'ok\zstay"`,
    ].join("\n");

    const parsed = parseEnvLiterals(content);
    const masker = new EnvLiteralMasker(parsed);

    const decodedCases = [
      // python-dotenv decoded forms
      "dummy'secret",
      "dummy\bsecret",
      "dummy\fsecret",
      "dummy\vsecret",
      "dummy\x07secret",
      'dummy"dq\'sq\\sl\x07\b\f\n\r\t\vend',
      'dummy"dq\'sq\\sl\b\f\n\r\t\vend',
      "dummy\\b\\f\\v\\'keep",
      "dummy'ok\\zstay",
      // Distinct Ruby/common subset variant (keeps \', \b, \f, \v, \a literal while decoding \", \\, \n, \r, \t)
      'dummy"dq\\\'sq\\sl\\a\\b\\f\n\r\t\\vend',
      // Distinct C-style subset without \a (keeps \a literal while decoding \', \b, \f, \v)
      'dummy"dq\'sq\\sl\\a\b\f\n\r\t\vend',
      // Raw on-disk literal still registered
      String.raw`dummy\'secret`,
      String.raw`dummy\bsecret`,
      String.raw`dummy\fsecret`,
      String.raw`dummy\vsecret`,
    ];

    for (const variant of decodedCases) {
      expect(parsed).toContain(variant);
      const masked = masker.mask(`leaked=${variant};`);
      expect(masked.text).toBe("leaked=[REDACTED:ENV];");
      expect(masked.count).toBe(1);
    }
  });

  test("extracts and masks single-quoted dotenv values with escaped apostrophes and backslashes under POSIX and python-dotenv semantics", () => {
    const content = [
      String.raw`SQ_APOS_SECRET='dummy\'secret'`,
      String.raw`SQ_LEAD_APOS_SECRET='\'dummy-lead'`,
      String.raw`SQ_TRAIL_APOS_SECRET='dummy-trail\''`,
      String.raw`SQ_BS_SECRET='dummy\\slash'`,
      String.raw`SQ_COMBO_SECRET='dummy\'part\\dir'`,
      String.raw`SQ_BS_APOS_SECRET='dummy\\\'tail'`,
      String.raw`SQ_EVEN_BS_SECRET='dummy\\'tail'`,
      String.raw`SQ_KEEP_NL_SECRET='dummy\'part\nliteral'`,
      "SQ_MULTI_SECRET='first\\'line\nsecond\\\\line'",
    ].join("\n");

    const parsed = parseEnvLiterals(content);
    const masker = new EnvLiteralMasker(parsed);

    const expectedVariants = [
      // POSIX / dotenv literal readings (up to the first `'`)
      "dummy\\",
      "dummy-trail\\",
      "dummy\\\\slash",
      "dummy\\\\\\",
      "dummy\\\\",
      // Escape-aware raw readings
      String.raw`dummy\'secret`,
      String.raw`\'dummy-lead`,
      String.raw`dummy-trail\'`,
      String.raw`dummy\'part\\dir`,
      String.raw`dummy\\\'tail`,
      String.raw`dummy\\'tail`,
      String.raw`dummy\'part\nliteral`,
      "first\\'line\nsecond\\\\line",
      // Runtime decoded readings (python-dotenv `\'` -> `'` and `\\` -> `\`)
      "dummy'secret",
      "'dummy-lead",
      "dummy-trail'",
      "dummy\\slash",
      "dummy'part\\\\dir",
      "dummy'part\\dir",
      "dummy\\\\'tail",
      "dummy\\'tail",
      String.raw`dummy'part\nliteral`,
      "first'line\nsecond\\\\line",
      "first'line\nsecond\\line",
    ];

    for (const variant of expectedVariants) {
      expect(parsed).toContain(variant);
      const masked = masker.mask(`leaked=${variant};`);
      expect(masked.text).toBe("leaked=[REDACTED:ENV];");
      expect(masked.count).toBe(1);
    }

    // Single quotes still do not expand `\n` into a newline character
    expect(parsed).not.toContain("dummy'part\nliteral");
  });

  test("does not skip subsequent secrets when single-quoted escape closes land on different lines", () => {
    const cases = [
      {
        content: [
          String.raw`A='foo\'`,
          "B='",
          "REAL_SECRET=DummySecretAfterSingleEscClose99",
          "# '",
        ].join("\n"),
        secret: "DummySecretAfterSingleEscClose99",
      },
      {
        content: [
          String.raw`A='foo\\'`,
          "B='",
          "REAL_SECRET=DummySecretAfterSingleNaiveClose99",
          "# '",
        ].join("\n"),
        secret: "DummySecretAfterSingleNaiveClose99",
      },
      {
        content: [
          "A='unclosed",
          String.raw`REAL_SECRET=DummySecretOnUnclosedSingleEsc\'`,
        ].join("\n"),
        secret: String.raw`DummySecretOnUnclosedSingleEsc\'`,
      },
    ];

    for (const { content, secret } of cases) {
      const parsed = parseEnvLiterals(content);
      expect(parsed).toContain(secret);
      const masker = new EnvLiteralMasker(parsed);
      const masked = masker.mask(`token=${secret}`);
      expect(masked.text).toBe("token=[REDACTED:ENV]");
      expect(masked.count).toBe(1);
    }

    // Linear-time scaling on many single-quoted escaped-apostrophe lines
    const lines: string[] = [];
    for (let i = 0; i < 200; i += 1) {
      lines.push(`SK_${i}='val_${i}\\'`);
    }
    lines.push("FINAL_SQ_SECRET=DummyFinalSingleSecretValue99");
    const start = performance.now();
    const parsedMany = parseEnvLiterals(lines.join("\n"));
    const elapsedMs = performance.now() - start;

    expect(parsedMany).toContain("DummyFinalSingleSecretValue99");
    expect(elapsedMs).toBeLessThan(200);
  });

  test("extracts and masks python-dotenv backtracking single- and double-quoted values with trailing escaped quotes at EOF in linear time", () => {
    const cases: Array<{ content: string; expectedDecoded: string[] }> = [
      {
        // Trailing `\'` at EOF: python-dotenv backtracks final `\'` -> `\` + closing `'`
        content: String.raw`SECRET='dummy\'part\'`,
        expectedDecoded: ["dummy'part\\"],
      },
      {
        // Trailing `\'` before newline + EOF
        content: "SECRET='dummy\\'part\\'\n",
        expectedDecoded: ["dummy'part\\"],
      },
      {
        // Trailing `\'` followed by an unquoted line with no further `'`
        content: "SECRET='dummy\\'part\\'\nNEXT_SECRET=DummyAfterBacktrack99",
        expectedDecoded: ["dummy'part\\", "DummyAfterBacktrack99"],
      },
      {
        // Trailing `\'` followed by inline comment with no `'`
        content: String.raw`SECRET='dummy\'part\' # trailing comment`,
        expectedDecoded: ["dummy'part\\"],
      },
      {
        // Odd number of backslashes (3) before trailing `'` at EOF
        content: String.raw`SECRET='dummy\'part\\\'`,
        expectedDecoded: ["dummy'part\\\\\\", "dummy'part\\\\"],
      },
      {
        // Double-quoted python-dotenv backtracking at EOF (`\"` -> `\` + closing `"`)
        content: String.raw`SECRET="dummy\"part\"`,
        expectedDecoded: ['dummy"part\\'],
      },
    ];

    for (const { content, expectedDecoded } of cases) {
      const parsed = parseEnvLiterals(content);
      const masker = new EnvLiteralMasker(parsed);
      for (const secret of expectedDecoded) {
        expect(parsed).toContain(secret);
        const masked = masker.mask(`leaked=${secret};`);
        expect(masked.text).toBe("leaked=[REDACTED:ENV];");
        expect(masked.count).toBe(1);
      }
    }

    // Linear-time verification with many `\'` sequences at EOF (no catastrophic backtracking)
    const repeated = `LONG_SECRET='${"p\\'".repeat(5000)}`;
    const expectedTail = `${"p'".repeat(4999)}p\\`;
    const start = performance.now();
    const parsedLong = parseEnvLiterals(repeated);
    const elapsedMs = performance.now() - start;

    expect(parsedLong).toContain(expectedTail);
    expect(elapsedMs).toBeLessThan(200);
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

  test("EnvLiteralMasker bounds trie memory on huge dotenv values while still masking them accurately", () => {
    // 1,000,000-character synthetic dotenv value must construct quickly without allocating
    // per-character Maps, yet still redact the full secret reliably.
    const hugeSecret = "DUMMY_HUGE_SECRET_" + "0123456789abcdef".repeat(62_500);
    expect(hugeSecret.length).toBeGreaterThan(1_000_000);
    const shortSecret = "DUMMY_SHORT_SECRET_42";

    const envBody = `HUGE_TOKEN="${hugeSecret}"\nSHORT_TOKEN=${shortSecret}\n`;
    const start = performance.now();
    const parsed = parseEnvLiterals(envBody);
    const masker = new EnvLiteralMasker(parsed);
    const buildMs = performance.now() - start;

    expect(masker.size).toBe(2);
    expect(buildMs).toBeLessThan(1000);

    // Short unrelated messages skip direct large-literal scans in O(1)
    const benign = masker.mask("ordinary chat message without secrets");
    expect(benign).toEqual({ text: "ordinary chat message without secrets", count: 0 });

    // Both huge direct-scanned and short trie-indexed literals mask reliably
    const maskedHuge = masker.mask(`before ${hugeSecret} middle ${shortSecret} after`);
    expect(maskedHuge.text).toBe("before [REDACTED:ENV] middle [REDACTED:ENV] after");
    expect(maskedHuge.count).toBe(2);
    expect(maskedHuge.text).not.toContain("DUMMY_HUGE_SECRET_");
    expect(maskedHuge.text).not.toContain(shortSecret);

    // Overlapping short trie literal + huge direct literal merge cleanly without leaking tails
    const hugeOverlapSecret = "CD" + "z".repeat(200_000);
    const hybridMasker = new EnvLiteralMasker(["ABCD", hugeOverlapSecret]);
    const hybridRes = hybridMasker.mask(`token=ABCD${"z".repeat(200_000)} done`);
    expect(hybridRes.text).toBe("token=[REDACTED:ENV] done");
    expect(hybridRes.count).toBe(1);
    expect(hybridRes.text).not.toContain("zzzz");

    // Periodic self-overlapping huge direct literal stays strictly O(n) and leaves no tail
    const periodicHuge = "ab".repeat(50_000);
    const periodicMasker = new EnvLiteralMasker([periodicHuge]);
    const periodicStart = performance.now();
    const periodicRes = periodicMasker.mask("ab".repeat(75_000));
    const periodicMs = performance.now() - periodicStart;
    expect(periodicRes.text).toBe("[REDACTED:ENV]");
    expect(periodicRes.count).toBe(1);
    expect(periodicMs).toBeLessThan(500);

    // Adjacent non-overlapping huge literals count independently
    const adjHuge = "XY" + "q".repeat(1_000) + "ZW";
    const adjHugeMasker = new EnvLiteralMasker([adjHuge]);
    const adjHugeRes = adjHugeMasker.mask(adjHuge + adjHuge);
    expect(adjHugeRes.text).toBe("[REDACTED:ENV][REDACTED:ENV]");
    expect(adjHugeRes.count).toBe(2);

    // Many medium literals exceeding the trie node cap still construct quickly and mask every literal
    const manyLiterals: string[] = [];
    for (let i = 0; i < 250; i += 1) {
      manyLiterals.push(`DUMMY_OVERFLOW_${String(i).padStart(4, "0")}_${"k".repeat(180)}`);
    }
    const overflowStart = performance.now();
    const overflowMasker = new EnvLiteralMasker(manyLiterals);
    const overflowBuildMs = performance.now() - overflowStart;
    expect(overflowMasker.size).toBe(250);
    expect(overflowBuildMs).toBeLessThan(500);

    const first = manyLiterals[0]!;
    const last = manyLiterals[manyLiterals.length - 1]!;
    const overflowMasked = overflowMasker.mask(`a=${first} b=${last}`);
    expect(overflowMasked.text).toBe("a=[REDACTED:ENV] b=[REDACTED:ENV]");
    expect(overflowMasked.count).toBe(2);

    // Many overlapping long direct literals matching repeated text merge incrementally per literal
    // without accumulating O(numLiterals * numRepetitions) span tuples.
    const chunkBase = Array.from({ length: 700 }, (_, idx) =>
      String.fromCharCode(97 + ((idx * 7 + 3) % 26)),
    ).join("");
    const overlappingDirectLiterals: string[] = [];
    for (let offset = 0; offset < 120; offset += 1) {
      overlappingDirectLiterals.push(chunkBase.slice(offset, offset + 560));
    }
    // Include short Aho-Corasick literals overlapping the start and end of each chunk
    const triePrefix = chunkBase.slice(0, 12);
    const trieSuffix = chunkBase.slice(chunkBase.length - 12);
    const incrementalMasker = new EnvLiteralMasker([
      triePrefix,
      trieSuffix,
      ...overlappingDirectLiterals,
    ]);
    const repeatedChunks = Array.from({ length: 100 }, () => chunkBase).join(" | ");
    const incStart = performance.now();
    const incRes = incrementalMasker.mask(repeatedChunks);
    const incMs = performance.now() - incStart;
    expect(incRes.count).toBe(100);
    expect(incRes.text).toBe(Array.from({ length: 100 }, () => "[REDACTED:ENV]").join(" | "));
    expect(incMs).toBeLessThan(1000);

    // Verify incremental merge with Aho-Corasick spans: bridging, enclosing, and adjacent non-overlapping
    const bridgeDirect = "CD" + "m".repeat(520) + "EF";
    const bridgeMasker = new EnvLiteralMasker(["ABCD", "EFGH", "IJKL", bridgeDirect]);
    const bridged = bridgeMasker.mask(`ABCD${"m".repeat(520)}EFGHIJKL`);
    expect(bridged.text).toBe("[REDACTED:ENV][REDACTED:ENV]");
    expect(bridged.count).toBe(2);

    const enclosingDirect = "01" + "ABCD" + "x".repeat(520) + "EFGH" + "23";
    const enclosingMasker = new EnvLiteralMasker(["ABCD", "EFGH", enclosingDirect]);
    const enclosed = enclosingMasker.mask(`prefix ${enclosingDirect} suffix`);
    expect(enclosed.text).toBe("prefix [REDACTED:ENV] suffix");
    expect(enclosed.count).toBe(1);
  });

  test("extracts and masks unquoted dotenv values with embedded # across python-dotenv and strict-comment parsers", () => {
    // Short prefix before `#` (`ab`) falls below minLen=4, so dropping at the first `#`
    // would leave the entire python-dotenv runtime value `ab#sample` completely unmasked.
    for (const envBody of [
      "TOKEN=ab#sample",
      "TOKEN=ab#sample # trailing comment",
      "TOKEN=ab#sample\t# tab comment",
      "TOKEN=ab#sample   ",
    ]) {
      const parsed = parseEnvLiterals(envBody);
      expect(parsed).toContain("ab#sample");
      expect(parsed).not.toContain("ab");
      expect(parsed.some((v) => v.includes("comment"))).toBe(false);

      const masker = new EnvLiteralMasker(parsed);
      const maskedAlone = masker.mask("ab#sample");
      expect(maskedAlone).toEqual({ text: "[REDACTED:ENV]", count: 1 });

      const maskedInLine = masker.mask("printed token=ab#sample ok");
      expect(maskedInLine).toEqual({ text: "printed token=[REDACTED:ENV] ok", count: 1 });

      const untouchedComment = masker.mask("trailing comment");
      expect(untouchedComment).toEqual({ text: "trailing comment", count: 0 });
    }

    // When the strict-comment prefix meets minLen, BOTH stripped and full embedded-# values are masked.
    const bothParsed = parseEnvLiterals(
      [
        "TOKEN=abcd#sample # trailing comment",
        "SAFE_PREFIX_TOKEN=true#sample",
        "APP_CONFIG=ab#sample",
        "MULTI_HASH_TOKEN=a#b#c # comment",
        "LEADING_HASH_TOKEN=#synthetic_dummy # trailing comment",
        "EMPTY_TOKEN= # only a comment",
        "SPACED_EMPTY=   #only-a-comment",
        "TAB_EMPTY=\t#only-a-comment",
      ].join("\n"),
    );

    expect(bothParsed).toContain("abcd");
    expect(bothParsed).toContain("abcd#sample");
    expect(bothParsed).toContain("true#sample");
    expect(bothParsed).not.toContain("true");
    expect(bothParsed).toContain("ab#sample");
    expect(bothParsed).toContain("a#b#c");
    expect(bothParsed).toContain("#synthetic_dummy");
    expect(bothParsed).not.toContain("#only-a-comment");
    expect(bothParsed.some((v) => v.includes("only a comment"))).toBe(false);
    expect(bothParsed.some((v) => v.includes("trailing comment"))).toBe(false);

    const bothMasker = new EnvLiteralMasker(bothParsed);
    expect(bothMasker.mask("abcd")).toEqual({ text: "[REDACTED:ENV]", count: 1 });
    expect(bothMasker.mask("abcd#sample")).toEqual({ text: "[REDACTED:ENV]", count: 1 });
    expect(bothMasker.mask("true#sample")).toEqual({ text: "[REDACTED:ENV]", count: 1 });
    expect(bothMasker.mask("true")).toEqual({ text: "true", count: 0 });
    expect(bothMasker.mask("a#b#c")).toEqual({ text: "[REDACTED:ENV]", count: 1 });
    expect(bothMasker.mask("#synthetic_dummy")).toEqual({ text: "[REDACTED:ENV]", count: 1 });
  });

  test("extracts and masks unquoted secrets starting with # immediately after = while ignoring whitespace-preceded # comments", () => {
    for (const envBody of [
      "TOKEN=#synthetic_dummy",
      "TOKEN=#synthetic_dummy # trailing comment",
      "TOKEN=#synthetic_dummy\t# tab comment",
      "TOKEN=#synthetic_dummy   ",
      "export TOKEN=#synthetic_dummy",
      "APP_CONFIG=#synthetic_dummy",
    ]) {
      const parsed = parseEnvLiterals(envBody);
      expect(parsed).toContain("#synthetic_dummy");
      expect(parsed.some((v) => v.includes("comment"))).toBe(false);

      const masker = new EnvLiteralMasker(parsed);
      expect(masker.mask("#synthetic_dummy")).toEqual({ text: "[REDACTED:ENV]", count: 1 });
      expect(masker.mask("printed token=#synthetic_dummy ok")).toEqual({
        text: "printed token=[REDACTED:ENV] ok",
        count: 1,
      });
      expect(masker.mask("trailing comment")).toEqual({ text: "trailing comment", count: 0 });
    }

    // Whitespace between `=` and `#` begins a comment in POSIX sh / Bash and dotenv runtimes.
    const commentsOnly = parseEnvLiterals(
      [
        "TOKEN= # only a comment",
        "TOKEN=   #only-a-comment",
        "TOKEN=\t#tab-comment",
        "APP_CONFIG= # long_comment_that_would_pass_minlen",
      ].join("\n"),
    );
    expect(commentsOnly).toEqual([]);

    // Length thresholds still apply to leading-# unquoted values.
    const shortParsed = parseEnvLiterals(
      [
        "TOKEN=#ab",
        "APP_CONFIG=#short",
        "TOKEN=#a#b # comment",
      ].join("\n"),
    );
    expect(shortParsed).toEqual(["#a#b"]);
    expect(new EnvLiteralMasker(shortParsed).mask("#a#b")).toEqual({
      text: "[REDACTED:ENV]",
      count: 1,
    });
  });

  test("extracts and masks both multiline backtick spans and intervening standalone assignments", () => {
    const basicEnv = [
      "NOTE=`start",
      "TOKEN=synth_inner_secret_value",
      "end`",
    ].join("\n");

    const basicParsed = parseEnvLiterals(basicEnv);
    const fullMultiline = "start\nTOKEN=synth_inner_secret_value\nend";
    expect(basicParsed).toContain(fullMultiline);
    expect(basicParsed).toContain("synth_inner_secret_value");

    const basicMasker = new EnvLiteralMasker(basicParsed);
    expect(basicMasker.mask(fullMultiline)).toEqual({ text: "[REDACTED:ENV]", count: 1 });
    expect(basicMasker.mask("synth_inner_secret_value")).toEqual({
      text: "[REDACTED:ENV]",
      count: 1,
    });
    expect(basicMasker.mask("leaked=synth_inner_secret_value done")).toEqual({
      text: "leaked=[REDACTED:ENV] done",
      count: 1,
    });

    // Sensitive backtick key, intervening assignments (including embedded-# and assignment on the
    // closing-backtick line), and trailing assignments after the closing backtick all mask cleanly.
    const richEnv = [
      "FIRST_SECRET=`synth_first_line_secret",
      "TOKEN=ab#sample # inline comment",
      "TAIL_TOKEN=synth_tail_secret`",
      "AFTER_TOKEN=synth_after_secret_value",
    ].join("\n");

    const richParsed = parseEnvLiterals(richEnv);
    const richFull =
      "synth_first_line_secret\nTOKEN=ab#sample # inline comment\nTAIL_TOKEN=synth_tail_secret";
    expect(richParsed).toContain(richFull);
    expect(richParsed).toContain("`synth_first_line_secret");
    expect(richParsed).toContain("ab#sample");
    expect(richParsed).toContain("synth_tail_secret`");
    expect(richParsed).toContain("synth_after_secret_value");

    const richMasker = new EnvLiteralMasker(richParsed);
    for (const secret of [
      richFull,
      "`synth_first_line_secret",
      "ab#sample",
      "synth_tail_secret`",
      "synth_after_secret_value",
    ]) {
      expect(richMasker.mask(`val=${secret};`)).toEqual({
        text: "val=[REDACTED:ENV];",
        count: 1,
      });
    }

    // Intervening double-quoted multiline assignment crossing the closing backtick still resolves
    // both the backtick span and the double-quoted span plus subsequent keys.
    const crossingEnv = [
      "NOTE=`start",
      'INNER_SECRET="synth_inner_head',
      "end`",
      'synth_inner_tail"',
      "AFTER_TOKEN=synth_after_crossing_secret",
    ].join("\n");

    const crossingParsed = parseEnvLiterals(crossingEnv);
    expect(crossingParsed).toContain('start\nINNER_SECRET="synth_inner_head\nend');
    expect(crossingParsed).toContain("synth_inner_head\nend`\nsynth_inner_tail");
    expect(crossingParsed).toContain("synth_after_crossing_secret");

    // Linear-time scaling on many multiline backtick lines
    const manyBacktickLines: string[] = [];
    for (let i = 0; i < 200; i += 1) {
      manyBacktickLines.push(`BT_${i}=\`line_${i}`);
    }
    manyBacktickLines.push("FINAL_BT_SECRET=synth_final_backtick_secret_99");
    manyBacktickLines.push("end`");

    const start = performance.now();
    const parsedMany = parseEnvLiterals(manyBacktickLines.join("\n"));
    const elapsedMs = performance.now() - start;

    expect(parsedMany).toContain("synth_final_backtick_secret_99");
    expect(elapsedMs).toBeLessThan(200);
  });
});
