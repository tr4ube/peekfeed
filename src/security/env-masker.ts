import { closeSync, constants, fstatSync, openSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const SENSITIVE_KEY_HINT = /(?:KEY|SECRET|TOKEN|PASS|PWD|AUTH|CREDENTIAL|PRIVATE|DSN|URI|URL|COOKIE|SESSION|SIGNING)/i;

const SAFE_COMMON_VALUES = new Set([
  "true",
  "false",
  "yes",
  "no",
  "on",
  "off",
  "null",
  "none",
  "undefined",
  "localhost",
  "127.0.0.1",
  "0.0.0.0",
  "development",
  "production",
  "staging",
  "test",
  "debug",
  "info",
  "warn",
  "error",
]);

const ENV_TEMPLATE_FILES = new Set([".env.example", ".env.sample", ".env.template"]);

export interface EnvMaskResult {
  text: string;
  count: number;
}

function unquoteEnvValue(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    return "";
  }
  const first = trimmed[0];
  if (first === '"' || first === "'") {
    const closingIdx = trimmed.indexOf(first, 1);
    if (closingIdx > 0) {
      return trimmed.slice(1, closingIdx);
    }
  }
  const commentIdx = trimmed.indexOf(" #");
  return (commentIdx === -1 ? trimmed : trimmed.slice(0, commentIdx)).trim();
}

/**
 * Parse literal secret values from a `.env` file body.
 *
 * Security note: Literal value masking is a seatbelt, not a vault — values transformed
 * via base64, URL-encoding, or slicing will not match literally and rely on downstream
 * pattern/entropy scrubbing and path blocklisting.
 */
export function parseEnvLiterals(content: string): string[] {
  const literals = new Set<string>();

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }

    const cleaned = line.startsWith("export ") ? line.slice("export ".length).trim() : line;
    const eqIndex = cleaned.indexOf("=");
    if (eqIndex <= 0) {
      continue;
    }

    const key = cleaned.slice(0, eqIndex).trim();
    const value = unquoteEnvValue(cleaned.slice(eqIndex + 1));
    if (!value) {
      continue;
    }

    const lowered = value.toLowerCase();
    if (SAFE_COMMON_VALUES.has(lowered)) {
      continue;
    }

    const minLen = SENSITIVE_KEY_HINT.test(key) ? 4 : 8;
    if (value.length < minLen) {
      continue;
    }

    literals.add(value);
  }

  return Array.from(literals).sort((a, b) => b.length - a.length);
}

/**
 * Discover `.env` / `.env.*` files directly inside `workspaceDir` (excluding template examples)
 * and extract literal values to mask at share start.
 */
export function loadEnvLiteralsFromDirectory(workspaceDir: string): string[] {
  let entries: string[];
  try {
    entries = readdirSync(workspaceDir);
  } catch {
    return [];
  }

  const allValues = new Set<string>();

  for (const entry of entries) {
    if (entry !== ".env" && !entry.startsWith(".env.")) {
      continue;
    }
    if (ENV_TEMPLATE_FILES.has(entry.toLowerCase())) {
      continue;
    }

    const fullPath = join(workspaceDir, entry);
    let fd: number | undefined;
    try {
      fd = openSync(fullPath, constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0));
      if (!fstatSync(fd).isFile()) {
        continue;
      }
      const content = readFileSync(fd, "utf8");
      for (const value of parseEnvLiterals(content)) {
        allValues.add(value);
      }
    } catch {
      // Ignore symlinks or unreadable files rather than crashing share startup.
    } finally {
      if (fd !== undefined) {
        try {
          closeSync(fd);
        } catch {
          // Ignore close errors.
        }
      }
    }
  }

  return Array.from(allValues).sort((a, b) => b.length - a.length);
}

export class EnvLiteralMasker {
  private readonly literals: string[];

  constructor(literals: readonly string[] = []) {
    const unique = new Set<string>();
    for (const val of literals) {
      if (val.length >= 4 && !SAFE_COMMON_VALUES.has(val.toLowerCase())) {
        unique.add(val);
      }
    }
    this.literals = Array.from(unique).sort((a, b) => b.length - a.length);
  }

  get size(): number {
    return this.literals.length;
  }

  mask(input: string): EnvMaskResult {
    if (!input || this.literals.length === 0) {
      return { text: input, count: 0 };
    }

    let current = input;
    let count = 0;

    for (const literal of this.literals) {
      if (!current.includes(literal)) {
        continue;
      }
      const parts = current.split(literal);
      count += parts.length - 1;
      current = parts.join("[REDACTED:ENV]");
    }

    return { text: current, count };
  }
}
