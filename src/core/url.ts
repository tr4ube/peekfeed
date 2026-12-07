/**
 * Normalizes a base HTTP(S) URL by trimming whitespace and removing trailing slashes
 * from `url.pathname` ONLY, preserving `url.search` (including query values ending in `/`)
 * and `url.hash` verbatim.
 *
 * Examples:
 * - normalizeBaseUrl("https://demo.example.test/") -> "https://demo.example.test"
 * - normalizeBaseUrl("https://demo.example.test/prefix/") -> "https://demo.example.test/prefix"
 * - normalizeBaseUrl("https://demo.example.test?route=team/") -> "https://demo.example.test?route=team/"
 * - normalizeBaseUrl("https://demo.example.test/prefix/?route=team/") -> "https://demo.example.test/prefix?route=team/"
 */
export function normalizeBaseUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  try {
    const url = new URL(trimmed);
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      return trimmed.replace(/\/+$/, "");
    }
    const normalizedPath = url.pathname.replace(/\/+$/, "");
    return `${url.origin}${normalizedPath}${url.search}${url.hash}`;
  } catch {
    return trimmed.replace(/\/+$/, "");
  }
}

/**
 * Formats an HTTP(S) URL for logs/banners by keeping only the scheme + host (+ optional port),
 * omitting userinfo, path, query string, and fragment so routing tokens or signatures never leak.
 */
export function formatSafeUrlForLog(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  try {
    const url = new URL(trimmed);
    if ((url.protocol === "http:" || url.protocol === "https:") && url.origin !== "null") {
      return url.origin;
    }
  } catch {
    // Fall through to redacted placeholder for malformed or non-HTTP(S) URLs.
  }
  return "[redacted-url]";
}

/**
 * POSIX single-quotes a shell argument so metacharacters like `&`, `?`, `;`, `$`, spaces,
 * and quotes are passed literally without shell interpretation.
 */
export function quotePosixShellArg(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

/**
 * Appends a path suffix (and optional query string on the suffix) to a base URL
 * without corrupting any existing query string on the base URL.
 *
 * Examples:
 * - appendUrlPath("https://demo.example.test?mode=live", "/context.md")
 *   -> "https://demo.example.test/context.md?mode=live"
 * - appendUrlPath("https://demo.example.test:8443/prefix?mode=live", "/context.md")
 *   -> "https://demo.example.test:8443/prefix/context.md?mode=live"
 */
export function appendUrlPath(baseUrl: string, suffixPath: string): string {
  const trimmedBase = baseUrl.trim();
  const qIndex = suffixPath.indexOf("?");
  const rawPath = qIndex === -1 ? suffixPath : suffixPath.slice(0, qIndex);
  const suffixQuery = qIndex === -1 ? "" : suffixPath.slice(qIndex + 1);
  const normalizedSuffixPath = rawPath.startsWith("/") ? rawPath : `/${rawPath}`;

  try {
    const url = new URL(trimmedBase);
    const basePath = url.pathname.replace(/\/+$/, "");
    url.pathname = `${basePath}${normalizedSuffixPath}`;
    url.hash = "";
    if (suffixQuery) {
      const extraParams = new URLSearchParams(suffixQuery);
      for (const key of new Set(extraParams.keys())) {
        url.searchParams.delete(key);
      }
      for (const [key, value] of extraParams.entries()) {
        url.searchParams.append(key, value);
      }
    }
    return url.toString();
  } catch {
    const fallbackBase = trimmedBase.replace(/\/+$/, "");
    const fallbackSuffix = suffixQuery
      ? `${normalizedSuffixPath}?${suffixQuery}`
      : normalizedSuffixPath;
    return `${fallbackBase}${fallbackSuffix}`;
  }
}
