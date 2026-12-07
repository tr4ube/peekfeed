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
