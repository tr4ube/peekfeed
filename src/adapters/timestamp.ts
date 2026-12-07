import { isValidDateTimestamp, type RawAgentEvent } from "../core/model.ts";

export type RecordTimestampPolicy = "live" | "history";

export interface ParseLineOptions {
  /** Fallback epoch ms used in `"live"` mode when a record omits or cannot parse a timestamp. */
  fallbackTs?: number;
  /**
   * Timestamp handling policy:
   * - `"live"` (default when `fallbackTs` is not `NaN`): allows falling back to `fallbackTs`.
   * - `"history"`: never fabricates a timestamp; omitted timestamps produce `{ ts: NaN, tsOmitted: true }`
   *   so time-based cutoffs (`from_now`, `time_window`) fail closed while unrestricted cutoffs
   *   (`all`, `last_n`, `since_event`) can admit them; explicitly malformed timestamps produce
   *   `{ ts: NaN }` without `tsOmitted` so every cutoff mode rejects them.
   */
  timestampPolicy?: RecordTimestampPolicy;
}

export interface ParsedRecordTimestamp {
  ts: number;
  tsOmitted?: true;
}

export function resolveParseLineTimestampConfig(
  fallbackOrOptions: number | ParseLineOptions | undefined,
  defaultNow: () => number = Date.now,
): { fallbackTs: number; policy: RecordTimestampPolicy } {
  if (typeof fallbackOrOptions === "number") {
    return {
      fallbackTs: fallbackOrOptions,
      policy: Number.isNaN(fallbackOrOptions) ? "history" : "live",
    };
  }
  if (fallbackOrOptions && typeof fallbackOrOptions === "object") {
    const policy =
      fallbackOrOptions.timestampPolicy ??
      (fallbackOrOptions.fallbackTs !== undefined && Number.isNaN(fallbackOrOptions.fallbackTs)
        ? "history"
        : "live");
    const fallbackTs =
      policy === "history"
        ? Number.NaN
        : fallbackOrOptions.fallbackTs ?? defaultNow();
    return { fallbackTs, policy };
  }
  return { fallbackTs: defaultNow(), policy: "live" };
}

export function parseRecordTimestamp(
  value: unknown,
  fallbackOrOptions: number | ParseLineOptions | undefined,
  defaultNow: () => number = Date.now,
): ParsedRecordTimestamp {
  const { fallbackTs, policy } = resolveParseLineTimestampConfig(fallbackOrOptions, defaultNow);
  if (value === undefined) {
    if (policy === "history") {
      return { ts: Number.NaN, tsOmitted: true };
    }
    return isValidDateTimestamp(fallbackTs) ? { ts: fallbackTs } : { ts: Number.NaN };
  }
  if (typeof value === "number") {
    if (isValidDateTimestamp(value)) {
      return { ts: value };
    }
  } else if (typeof value === "string") {
    const parsed = Date.parse(value);
    if (isValidDateTimestamp(parsed)) {
      return { ts: parsed };
    }
  }
  if (policy === "history") {
    return { ts: Number.NaN };
  }
  return isValidDateTimestamp(fallbackTs) ? { ts: fallbackTs } : { ts: Number.NaN };
}

export function isEligibleParsedTimestamp(parsedTs: ParsedRecordTimestamp): boolean {
  return (
    isValidDateTimestamp(parsedTs.ts) ||
    (parsedTs.tsOmitted === true && Number.isNaN(parsedTs.ts))
  );
}

export function stampParsedTimestamp(
  events: RawAgentEvent[],
  parsedTs: ParsedRecordTimestamp,
): RawAgentEvent[] {
  if (!parsedTs.tsOmitted || events.length === 0) {
    return events;
  }
  return events.map((ev) => ({ ...ev, tsOmitted: true }));
}
