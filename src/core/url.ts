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

function decodeRawQueryKey(segment: string): string {
  const eqIdx = segment.indexOf("=");
  const rawKey = eqIdx === -1 ? segment : segment.slice(0, eqIdx);
  const plusAsSpace = rawKey.replace(/\+/g, " ");
  try {
    return decodeURIComponent(plusAsSpace);
  } catch {
    for (const [k] of new URLSearchParams(`${rawKey}=`)) {
      return k;
    }
    return rawKey;
  }
}

function mergeRawQuery(baseSearch: string, extraQuery: string): string {
  const rawBase = baseSearch.startsWith("?") ? baseSearch.slice(1) : baseSearch;
  const rawExtra = extraQuery.replace(/^\?/, "");
  const extraSegments = rawExtra.split("&").filter((seg) => seg.length > 0);
  if (extraSegments.length === 0) {
    return rawBase ? `?${rawBase}` : "";
  }
  const extraKeys = new Set(extraSegments.map(decodeRawQueryKey));
  const keptBaseSegments = rawBase
    ? rawBase.split("&").filter((seg) => seg.length === 0 || !extraKeys.has(decodeRawQueryKey(seg)))
    : [];
  const merged = [...keptBaseSegments, ...extraSegments].join("&");
  return merged ? `?${merged}` : "";
}

/**
 * Appends a path suffix (and optional query string on the suffix) to a base URL
 * without corrupting or re-encoding untouched query parameters on the base URL.
 *
 * Examples:
 * - appendUrlPath("https://demo.example.test?mode=live", "/context.md")
 *   -> "https://demo.example.test/context.md?mode=live"
 * - appendUrlPath("https://demo.example.test:8443/prefix?mode=live", "/context.md")
 *   -> "https://demo.example.test:8443/prefix/context.md?mode=live"
 * - appendUrlPath("https://demo.example.test?route=a%20b&sig=x%2Fy", "/api/stream/events?afterSeq=5")
 *   -> "https://demo.example.test/api/stream/events?route=a%20b&sig=x%2Fy&afterSeq=5"
 */
export function appendUrlPath(baseUrl: string, suffixPath: string): string {
  const trimmedBase = baseUrl.trim();
  const hashIndex = suffixPath.indexOf("#");
  const suffixWithoutHash = hashIndex === -1 ? suffixPath : suffixPath.slice(0, hashIndex);
  const qIndex = suffixWithoutHash.indexOf("?");
  const rawPath = qIndex === -1 ? suffixWithoutHash : suffixWithoutHash.slice(0, qIndex);
  const suffixQuery = qIndex === -1 ? "" : suffixWithoutHash.slice(qIndex + 1);
  const normalizedSuffixPath = rawPath.startsWith("/") ? rawPath : `/${rawPath}`;

  try {
    const url = new URL(trimmedBase);
    const basePath = url.pathname.replace(/\/+$/, "");
    url.pathname = `${basePath}${normalizedSuffixPath}`;
    url.hash = "";
    if (suffixQuery) {
      url.search = mergeRawQuery(url.search, suffixQuery);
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
