import { randomUUID } from "node:crypto";
import type { AdmissionMode } from "./model.ts";

export type GuestAdmissionState = "pending" | "approved" | "denied" | "revoked";

export interface KnockInput {
  guestName?: string;
  agentName?: string;
  note?: string;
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

export class AdmissionController {
  private readonly guests = new Map<string, GuestRecord>();
  private readonly clock: () => number;
  private mode: AdmissionMode;

  constructor(clock: () => number = Date.now, initialMode: AdmissionMode = "manual") {
    this.clock = clock;
    this.mode = initialMode;
  }

  getMode(): AdmissionMode {
    return this.mode;
  }

  setMode(mode: AdmissionMode): AdmissionMode {
    this.mode = mode;
    if (mode === "auto") {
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

  knock(input: KnockInput = {}): GuestRecord {
    const guestName = input.guestName?.trim() || "Guest";
    const now = this.clock();
    const autoApprove = this.mode === "auto";

    const record: GuestRecord = {
      guestId: randomUUID(),
      guestName,
      agentName: input.agentName?.trim() || undefined,
      note: input.note?.trim() || undefined,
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
    record.state = "approved";
    record.decidedAt = this.clock();
    record.reason = undefined;
    return { ...record };
  }

  deny(guestId: string, reason?: string): GuestRecord {
    const record = this.requireGuest(guestId);
    record.state = "denied";
    record.decidedAt = this.clock();
    record.reason = reason;
    return { ...record };
  }

  revoke(guestId: string, reason?: string): GuestRecord {
    const record = this.requireGuest(guestId);
    record.state = "revoked";
    record.decidedAt = this.clock();
    record.reason = reason;
    return { ...record };
  }

  revokeAll(reason = "stream_closed"): void {
    const now = this.clock();
    for (const record of this.guests.values()) {
      if (record.state === "approved" || record.state === "pending") {
        record.state = "revoked";
        record.decidedAt = now;
        record.reason = reason;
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

  private listByState(state: GuestAdmissionState): GuestRecord[] {
    return Array.from(this.guests.values())
      .filter((g) => g.state === state)
      .sort((a, b) => a.requestedAt - b.requestedAt)
      .map((g) => ({ ...g }));
  }

  private requireGuest(guestId: string): GuestRecord {
    const record = this.guests.get(guestId);
    if (!record) {
      throw new Error(`Unknown guestId: ${guestId}`);
    }
    return record;
  }
}
