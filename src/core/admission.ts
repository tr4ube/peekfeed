import { randomUUID } from "node:crypto";
import type { AdmissionMode } from "./model.ts";

export const DEFAULT_MAX_GUESTS = 1000;
export const MAX_GUEST_NAME_LENGTH = 120;
export const MAX_AGENT_NAME_LENGTH = 120;
export const MAX_NOTE_LENGTH = 500;
export const MAX_REASON_LENGTH = 300;

export type GuestAdmissionState = "pending" | "approved" | "denied" | "revoked";
export type GuestEvictedListener = (guest: GuestRecord) => void;

export interface AdmissionControllerOptions {
  maxGuests?: number;
  onGuestEvicted?: GuestEvictedListener;
}

export interface KnockInput {
  guestName?: string;
  agentName?: string;
  note?: string;
}

export interface KnockOptions {
  beforeInsert?: () => void;
}

export interface GuestRecord {
  guestId: string;
  guestName: string;
  agentName?: string;
  note?: string;
  state: GuestAdmissionState;
  requestedAt: number;
  decidedAt?: number;
  reason?: string;
}

function validateAdmissionMode(mode: unknown): AdmissionMode {
  if (mode !== "manual" && mode !== "auto") {
    throw new Error(`Invalid admission mode: ${String(mode)}`);
  }
  return mode;
}

function validateMaxGuests(maxGuests: unknown): number {
  if (maxGuests === undefined) {
    return DEFAULT_MAX_GUESTS;
  }
  if (typeof maxGuests !== "number" || !Number.isSafeInteger(maxGuests) || maxGuests < 1) {
    throw new RangeError("maxGuests must be a finite integer >= 1");
  }
  return maxGuests;
}

function isPromiseLike(value: unknown): value is PromiseLike<unknown> {
  return (
    value !== null &&
    (typeof value === "object" || typeof value === "function") &&
    typeof (value as PromiseLike<unknown>).then === "function"
  );
}

function detachString(value: string): string {
  if (value.length === 0) {
    return "";
  }
  return Buffer.from(value, "utf16le").toString("utf16le");
}

function truncateString(value: string, maxLength: number): string {
  if (value.length <= maxLength) {
    return value;
  }
  let end = maxLength;
  const lastCode = value.charCodeAt(end - 1);
  const nextCode = value.charCodeAt(end);
  if (
    lastCode >= 0xd800 &&
    lastCode <= 0xdbff &&
    nextCode >= 0xdc00 &&
    nextCode <= 0xdfff
  ) {
    end -= 1;
  }
  return value.slice(0, end);
}

function normalizeBoundedString(value: unknown, maxLength: number): string | undefined {
  if (typeof value !== "string") {
    return undefined;
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return undefined;
  }
  const bounded = truncateString(trimmed, maxLength).trimEnd();
  if (bounded.length === 0) {
    return undefined;
  }
  return detachString(bounded);
}

export class AdmissionController {
  private readonly guests = new Map<string, GuestRecord>();
  private readonly evictionListeners = new Set<GuestEvictedListener>();
  private readonly clock: () => number;
  private readonly maxGuests: number;
  private mode: AdmissionMode;

  constructor(
    clock: () => number = Date.now,
    initialMode: AdmissionMode = "manual",
    options?: AdmissionControllerOptions,
  ) {
    this.clock = clock;
    this.mode = validateAdmissionMode(initialMode);
    const rawMaxGuests =
      options !== null && typeof options === "object" ? options.maxGuests : undefined;
    const rawOnGuestEvicted =
      options !== null && typeof options === "object" ? options.onGuestEvicted : undefined;
    this.maxGuests = validateMaxGuests(rawMaxGuests);
    if (rawOnGuestEvicted !== undefined) {
      if (typeof rawOnGuestEvicted !== "function") {
        throw new TypeError("onGuestEvicted must be a function");
      }
      this.evictionListeners.add(rawOnGuestEvicted);
    }
  }

  onEvict(listener: GuestEvictedListener): () => void {
    if (typeof listener !== "function") {
      throw new TypeError("onEvict listener must be a function");
    }
    this.evictionListeners.add(listener);
    return () => {
      this.evictionListeners.delete(listener);
    };
  }

  getMode(): AdmissionMode {
    return this.mode;
  }

  setMode(mode: AdmissionMode): AdmissionMode {
    const validatedMode = validateAdmissionMode(mode);
    this.mode = validatedMode;
    if (validatedMode === "auto") {
      const now = this.clock();
      for (const record of this.guests.values()) {
        if (record.state === "pending") {
          record.state = "approved";
          record.decidedAt = now;
          record.reason = "auto_approved";
        }
      }
    }
    return this.mode;
  }

  knock(input: KnockInput = {}, options?: KnockOptions): GuestRecord {
    const safeInput: KnockInput = input !== null && typeof input === "object" ? input : {};
    const guestName = normalizeBoundedString(safeInput.guestName, MAX_GUEST_NAME_LENGTH) ?? "Guest";
    const agentName = normalizeBoundedString(safeInput.agentName, MAX_AGENT_NAME_LENGTH);
    const note = normalizeBoundedString(safeInput.note, MAX_NOTE_LENGTH);
    const rawBeforeInsert =
      options !== null && typeof options === "object" ? options.beforeInsert : undefined;
    if (rawBeforeInsert !== undefined && typeof rawBeforeInsert !== "function") {
      throw new TypeError("beforeInsert must be a function");
    }
    const now = this.clock();

    if (this.guests.size >= this.maxGuests) {
      if (!this.evictOldestTerminalGuest() || this.guests.size >= this.maxGuests) {
        throw new Error("Maximum guest admission capacity reached");
      }
    }

    if (rawBeforeInsert !== undefined) {
      const guardResult: unknown = rawBeforeInsert();
      if (isPromiseLike(guardResult)) {
        try {
          guardResult.then(() => {}, () => {});
        } catch {
          // Ignore synchronous errors from custom thenables before failing closed.
        }
        throw new TypeError("beforeInsert guard must be synchronous");
      }
    }

    if (this.guests.size >= this.maxGuests) {
      throw new Error("Maximum guest admission capacity reached");
    }

    const autoApprove = this.mode === "auto";
    const record: GuestRecord = {
      guestId: randomUUID(),
      guestName,
      agentName,
      note,
      state: autoApprove ? "approved" : "pending",
      requestedAt: now,
      decidedAt: autoApprove ? now : undefined,
      reason: autoApprove ? "auto_approved" : undefined,
    };
    this.guests.set(record.guestId, record);
    return { ...record };
  }

  approve(guestId: string): GuestRecord {
    const record = this.requireGuest(guestId);
    if (record.state === "revoked" || record.state === "denied") {
      throw new Error(`Cannot approve guest in terminal state: ${record.state}`);
    }
    if (record.state === "approved") {
      return { ...record };
    }
    record.state = "approved";
    record.decidedAt = this.clock();
    record.reason = undefined;
    return { ...record };
  }

  deny(guestId: string, reason?: string): GuestRecord {
    const record = this.requireGuest(guestId);
    if (record.state === "revoked") {
      throw new Error("Cannot deny guest in terminal state: revoked");
    }
    if (record.state === "denied") {
      return { ...record };
    }
    record.state = "denied";
    record.decidedAt = this.clock();
    record.reason = normalizeBoundedString(reason, MAX_REASON_LENGTH);
    return { ...record };
  }

  revoke(guestId: string, reason?: string): GuestRecord {
    const record = this.requireGuest(guestId);
    if (record.state === "revoked" || record.state === "denied") {
      return { ...record };
    }
    record.state = "revoked";
    record.decidedAt = this.clock();
    record.reason = normalizeBoundedString(reason, MAX_REASON_LENGTH);
    return { ...record };
  }

  revokeAll(reason = "stream_closed"): void {
    const now = this.clock();
    const normalizedReason = normalizeBoundedString(reason, MAX_REASON_LENGTH) ?? "stream_closed";
    for (const record of this.guests.values()) {
      if (record.state === "approved" || record.state === "pending") {
        record.state = "revoked";
        record.decidedAt = now;
        record.reason = normalizedReason;
      }
    }
  }

  canReceiveEvents(guestId: string): boolean {
    return this.guests.get(guestId)?.state === "approved";
  }

  getGuest(guestId: string): GuestRecord | undefined {
    const record = this.guests.get(guestId);
    return record ? { ...record } : undefined;
  }

  listPending(): GuestRecord[] {
    return this.listByState("pending");
  }

  listApproved(): GuestRecord[] {
    return this.listByState("approved");
  }

  listAll(): GuestRecord[] {
    return Array.from(this.guests.values())
      .sort((a, b) => a.requestedAt - b.requestedAt)
      .map((g) => ({ ...g }));
  }

  private evictOldestTerminalGuest(): boolean {
    let oldestId: string | undefined;
    let oldestDecidedTs = Infinity;
    let oldestRequestedAt = Infinity;

    for (const [guestId, record] of this.guests) {
      if (record.state !== "denied" && record.state !== "revoked") {
        continue;
      }
      const decidedTs = record.decidedAt ?? record.requestedAt;
      if (
        oldestId === undefined ||
        decidedTs < oldestDecidedTs ||
        (decidedTs === oldestDecidedTs && record.requestedAt < oldestRequestedAt)
      ) {
        oldestId = guestId;
        oldestDecidedTs = decidedTs;
        oldestRequestedAt = record.requestedAt;
      }
    }

    if (oldestId === undefined) {
      return false;
    }
    const evicted = this.guests.get(oldestId)!;
    this.guests.delete(oldestId);
    if (this.evictionListeners.size > 0) {
      for (const listener of Array.from(this.evictionListeners)) {
        try {
          const result: unknown = listener({ ...evicted });
          if (isPromiseLike(result)) {
            result.then(() => {}, () => {});
          }
        } catch {
          // Isolate listener errors so every eviction subscriber runs and admission completes cleanly.
        }
      }
    }
    return true;
  }

  private listByState(state: GuestAdmissionState): GuestRecord[] {
    return Array.from(this.guests.values())
      .filter((g) => g.state === state)
      .sort((a, b) => a.requestedAt - b.requestedAt)
      .map((g) => ({ ...g }));
  }

  private requireGuest(guestId: string): GuestRecord {
    const record = this.guests.get(guestId);
    if (!record) {
      throw new Error(`Unknown guestId: ${String(guestId)}`);
    }
    return record;
  }
}
