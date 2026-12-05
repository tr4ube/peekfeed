import type { RawAgentEvent } from "../core/model.ts";
import { normalizePathForMatch } from "../core/scope.ts";

export interface BlocklistOptions {
  extraDenyPatterns?: string[];
  /**
   * When true, non-secret template files like `.env.example` / `.env.sample` / `.env.template`
   * are exempted from the `.env*` path blocklist. Defaults to false (strictest).
   */
  allowEnvTemplates?: boolean;
}

const ENV_TEMPLATE_BASENAMES = new Set([".env.example", ".env.sample", ".env.template"]);

const DEFAULT_DENY_PATTERNS: readonly string[] = [
  "**/.env",
  "**/.env.*",
  "**/.ssh/**",
  "**/*.pem",
  "**/*.key",
  "**/*.p12",
  "**/*.pfx",
  "**/*.jks",
  "**/*.kdbx",
  "**/id_rsa",
  "**/id_ed25519",
  "**/id_ecdsa",
  "**/id_dsa",
  "**/credentials.json",
  "**/.aws/credentials",
  "**/.kube/config",
  "**/.npmrc",
  "**/.netrc",
  "**/.pypirc",
  "**/.git-credentials",
  "**/auth.json",
  "**/secrets.json",
  "**/secrets.yaml",
  "**/secrets.yml",
  "**/.gemini/**",
  "**/.claude/**",
  "**/.codex/**",
  "**/MEMORY.md",
  "**/memory/**",
];

function globToRegExp(glob: string): RegExp {
  const normalized = normalizePathForMatch(glob);
  let out = "^";
  let i = 0;

  while (i < normalized.length) {
    const ch = normalized[i]!;
    if (ch === "*") {
      if (normalized[i + 1] === "*") {
        if (normalized[i + 2] === "/") {
          out += "(?:.*/)?";
          i += 3;
        } else {
          out += ".*";
          i += 2;
        }
      } else {
        out += "[^/]*";
        i += 1;
      }
    } else if (ch === "?") {
      out += "[^/]";
      i += 1;
    } else if ("\\^$+?.()|[]{}".includes(ch)) {
      out += `\\${ch}`;
      i += 1;
    } else {
      out += ch;
      i += 1;
    }
  }

  out += "$";
  return new RegExp(out, "i");
}

function normalizeCandidatePath(rawPath: string): string {
  let normalized = normalizePathForMatch(rawPath.trim());
  if (normalized.startsWith("~/")) {
    normalized = `home/${normalized.slice(2)}`;
  } else if (normalized.startsWith("./")) {
    normalized = normalized.slice(2);
  }
  return normalized;
}

function getBasename(normalizedPath: string): string {
  const idx = normalizedPath.lastIndexOf("/");
  return idx === -1 ? normalizedPath : normalizedPath.slice(idx + 1);
}

export class PathSourceBlocklist {
  private readonly compiledPatterns: RegExp[];
  private readonly allowEnvTemplates: boolean;

  constructor(options: BlocklistOptions = {}) {
    this.allowEnvTemplates = options.allowEnvTemplates ?? false;
    const allPatterns = [...DEFAULT_DENY_PATTERNS, ...(options.extraDenyPatterns ?? [])];
    this.compiledPatterns = allPatterns.map(globToRegExp);
  }

  isBlockedPath(filePath: string): boolean {
    if (!filePath.trim()) {
      return false;
    }
    const candidate = normalizeCandidatePath(filePath);
    const basename = getBasename(candidate).toLowerCase();

    if (this.allowEnvTemplates && ENV_TEMPLATE_BASENAMES.has(basename)) {
      return false;
    }

    const withLeadingSlash = candidate.startsWith("/") ? candidate : `/${candidate}`;
    return this.compiledPatterns.some(
      (regex) => regex.test(candidate) || regex.test(withLeadingSlash),
    );
  }

  checkEvent(event: RawAgentEvent): { blocked: boolean; reason?: "blocked_path" | "blocked_source" } {
    if (event.context?.sourcePath && this.isBlockedPath(event.context.sourcePath)) {
      return { blocked: true, reason: "blocked_path" };
    }

    if (event.kind === "message") {
      if (event.role === "system" || event.role === "developer" || event.isMemory) {
        return { blocked: true, reason: "blocked_source" };
      }
      return { blocked: false };
    }

    if (event.kind === "file_change") {
      if (this.isBlockedPath(event.filePath)) {
        return { blocked: true, reason: "blocked_path" };
      }
      return { blocked: false };
    }

    if (event.kind === "tool_call") {
      if (event.filePath && this.isBlockedPath(event.filePath)) {
        return { blocked: true, reason: "blocked_path" };
      }
      return { blocked: false };
    }

    return { blocked: false };
  }
}
