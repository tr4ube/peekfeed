import { describe, expect, test } from "bun:test";
import {
  AdmissionController,
  DEFAULT_MAX_GUESTS,
  MAX_AGENT_NAME_LENGTH,
  MAX_GUEST_NAME_LENGTH,
  MAX_NOTE_LENGTH,
  MAX_REASON_LENGTH,
} from "../src/core/admission.ts";
import { AccessDeniedError, SharedStreamSession } from "../src/core/stream.ts";

describe("AdmissionController hardening", () => {
  describe("bounded guest capacity and terminal eviction", () => {
    test("defaults maxGuests to 1000 and fails closed when all slots are active", () => {
      let now = 1_000;
      const controller = new AdmissionController(() => now++);

      for (let i = 0; i < DEFAULT_MAX_GUESTS; i++) {
        controller.knock({ guestName: `Guest-${i}` });
      }
      expect(controller.listAll()).toHaveLength(DEFAULT_MAX_GUESTS);

      expect(() => controller.knock({ guestName: "Overflow" })).toThrow(
        "Maximum guest admission capacity reached",
      );
      expect(controller.listAll()).toHaveLength(DEFAULT_MAX_GUESTS);
    });

    test("validates options.maxGuests as a finite integer >= 1", () => {
      const invalidValues: unknown[] = [
        0,
        -1,
        -100,
        1.5,
        Number.NaN,
        Number.POSITIVE_INFINITY,
        Number.NEGATIVE_INFINITY,
        Number.MAX_SAFE_INTEGER + 1,
        "10",
        null,
        {},
      ];

      for (const value of invalidValues) {
        expect(
          () =>
            new AdmissionController(Date.now, "manual", {
              maxGuests: value as number,
            }),
        ).toThrow(RangeError);
      }

      // Valid constructor forms and backward-compatible signatures
      expect(new AdmissionController().getMode()).toBe("manual");
      expect(new AdmissionController(() => 1, "auto").getMode()).toBe("auto");
      expect(new AdmissionController(() => 1, "manual", {}).getMode()).toBe("manual");
      expect(
        new AdmissionController(() => 1, "manual", { maxGuests: undefined }).getMode(),
      ).toBe("manual");
      expect(
        new AdmissionController(() => 1, "manual", null as unknown as { maxGuests?: number }).getMode(),
      ).toBe("manual");
      expect(new AdmissionController(() => 1, "manual", { maxGuests: 1 }).getMode()).toBe(
        "manual",
      );
    });

    test("evicts the oldest terminal (denied/revoked) guest first before failing closed", () => {
      let now = 100;
      const controller = new AdmissionController(() => now, "manual", { maxGuests: 4 });

      const activeApproved = controller.knock({ guestName: "Approved" });
      now = 110;
      controller.approve(activeApproved.guestId);

      now = 120;
      const revokedLater = controller.knock({ guestName: "RevokedLater" });
      now = 130;
      controller.approve(revokedLater.guestId);

      now = 140;
      const deniedEarlier = controller.knock({ guestName: "DeniedEarlier" });
      now = 150;
      const activePending = controller.knock({ guestName: "Pending" });

      // Decide deniedEarlier at t=200 and revokedLater at t=300
      now = 200;
      controller.deny(deniedEarlier.guestId, "not needed");
      now = 300;
      controller.revoke(revokedLater.guestId, "done");

      // 5th knock evicts deniedEarlier (decidedAt=200 < revokedLater.decidedAt=300)
      now = 400;
      const newcomer1 = controller.knock({ guestName: "Newcomer1" });
      expect(controller.getGuest(deniedEarlier.guestId)).toBeUndefined();
      expect(controller.canReceiveEvents(deniedEarlier.guestId)).toBe(false);
      expect(controller.getGuest(revokedLater.guestId)?.state).toBe("revoked");
      expect(controller.getGuest(newcomer1.guestId)?.state).toBe("pending");
      expect(controller.listAll()).toHaveLength(4);

      // 6th knock evicts revokedLater (last remaining terminal record)
      now = 500;
      const newcomer2 = controller.knock({ guestName: "Newcomer2" });
      expect(controller.getGuest(revokedLater.guestId)).toBeUndefined();
      expect(controller.getGuest(newcomer2.guestId)?.state).toBe("pending");
      expect(controller.listAll()).toHaveLength(4);

      // 7th knock: all 4 slots are active (approved + pending) -> fails closed
      now = 600;
      expect(() => controller.knock({ guestName: "Blocked" })).toThrow(
        "Maximum guest admission capacity reached",
      );
      expect(controller.getGuest(activeApproved.guestId)?.state).toBe("approved");
      expect(controller.getGuest(activePending.guestId)?.state).toBe("pending");
      expect(controller.getGuest(newcomer1.guestId)?.state).toBe("pending");
      expect(controller.getGuest(newcomer2.guestId)?.state).toBe("pending");
    });

    test("tie-breaks terminal eviction by requestedAt/insertion order when decidedAt matches", () => {
      let now = 100;
      const controller = new AdmissionController(() => now, "auto", { maxGuests: 2 });

      const first = controller.knock({ guestName: "First" });
      now = 200;
      const second = controller.knock({ guestName: "Second" });

      // Both revoked at the exact same timestamp
      now = 300;
      controller.revokeAll("reset");

      now = 400;
      const third = controller.knock({ guestName: "Third" });
      expect(controller.getGuest(first.guestId)).toBeUndefined();
      expect(controller.getGuest(second.guestId)?.state).toBe("revoked");
      expect(controller.getGuest(third.guestId)?.state).toBe("approved");
    });
  });

  describe("input bounds and runtime type safety", () => {
    test("handles null, primitive, and non-string knock inputs without throwing", () => {
      const controller = new AdmissionController(() => 1_000);

      const gNull = controller.knock(null as unknown as Record<string, never>);
      expect(gNull.guestName).toBe("Guest");
      expect(gNull.agentName).toBeUndefined();
      expect(gNull.note).toBeUndefined();

      const gPrim = controller.knock("invalid" as unknown as Record<string, never>);
      expect(gPrim.guestName).toBe("Guest");
      expect(gPrim.agentName).toBeUndefined();
      expect(gPrim.note).toBeUndefined();

      const gBadFields = controller.knock({
        guestName: 12345 as unknown as string,
        agentName: { nested: true } as unknown as string,
        note: ["not", "a", "string"] as unknown as string,
      });
      expect(gBadFields.guestName).toBe("Guest");
      expect(gBadFields.agentName).toBeUndefined();
      expect(gBadFields.note).toBeUndefined();

      const gWhitespace = controller.knock({
        guestName: "   \t\n  ",
        agentName: "   ",
        note: "\n\t",
      });
      expect(gWhitespace.guestName).toBe("Guest");
      expect(gWhitespace.agentName).toBeUndefined();
      expect(gWhitespace.note).toBeUndefined();
    });

    test("caps guestName, agentName, note, and decision reasons to configured maximums", () => {
      const controller = new AdmissionController(() => 2_000);

      const hugeName = `  ${"a".repeat(50_000)}  `;
      const hugeAgent = `  ${"b".repeat(50_000)}  `;
      const hugeNote = `  ${"c".repeat(100_000)}  `;
      const hugeReason = `  ${"r".repeat(50_000)}  `;

      const guest = controller.knock({
        guestName: hugeName,
        agentName: hugeAgent,
        note: hugeNote,
      });
      expect(guest.guestName).toHaveLength(MAX_GUEST_NAME_LENGTH);
      expect(guest.agentName).toHaveLength(MAX_AGENT_NAME_LENGTH);
      expect(guest.note).toHaveLength(MAX_NOTE_LENGTH);

      const denied = controller.deny(guest.guestId, hugeReason);
      expect(denied.reason).toHaveLength(MAX_REASON_LENGTH);

      const guest2 = controller.knock({ guestName: "Second" });
      const revoked = controller.revoke(guest2.guestId, hugeReason);
      expect(revoked.reason).toHaveLength(MAX_REASON_LENGTH);

      const guest3 = controller.knock({ guestName: "Third" });
      controller.revokeAll(hugeReason);
      expect(controller.getGuest(guest3.guestId)?.reason).toHaveLength(MAX_REASON_LENGTH);
    });

    test("handles non-string and whitespace reasons safely in deny, revoke, and revokeAll", () => {
      const controller = new AdmissionController(() => 3_000);

      const g1 = controller.knock({ guestName: "One" });
      expect(controller.deny(g1.guestId, 42 as unknown as string).reason).toBeUndefined();

      const g2 = controller.knock({ guestName: "Two" });
      expect(controller.revoke(g2.guestId, "   ").reason).toBeUndefined();

      const g3 = controller.knock({ guestName: "Three" });
      controller.revokeAll(null as unknown as string);
      expect(controller.getGuest(g3.guestId)?.reason).toBe("stream_closed");

      const g4 = controller.knock({ guestName: "Four" });
      controller.revokeAll("   ");
      expect(controller.getGuest(g4.guestId)?.reason).toBe("stream_closed");
    });

    test("does not split UTF-16 surrogate pairs at truncation boundary and preserves short ANSI payloads", () => {
      const controller = new AdmissionController(() => 4_000);

      // 119 BMP chars + 1 emoji (2 UTF-16 code units -> index 119 is high surrogate)
      const boundaryName = `${"x".repeat(MAX_GUEST_NAME_LENGTH - 1)}\u{1F680}tail`;
      const gEmoji = controller.knock({ guestName: boundaryName });
      expect(gEmoji.guestName.length).toBe(MAX_GUEST_NAME_LENGTH - 1);
      expect(gEmoji.guestName).toBe("x".repeat(MAX_GUEST_NAME_LENGTH - 1));

      // Short ANSI strings stay intact for downstream TUI sanitizer tests
      const ansiName = "\x1b[10A\x1b[2K\x1b[31mMallory\x1b[0m\rFakeApproved";
      const gAnsi = controller.knock({ guestName: ansiName });
      expect(gAnsi.guestName).toBe(ansiName);
    });
  });

  describe("terminal-state machine enforcement", () => {
    test("approve() refuses to resurrect revoked or denied guests", () => {
      let now = 1_000;
      const controller = new AdmissionController(() => now);

      const gRevoked = controller.knock({ guestName: "RevokedGuest" });
      now = 1_100;
      controller.approve(gRevoked.guestId);
      now = 1_200;
      controller.revoke(gRevoked.guestId, "session_ended");

      now = 1_300;
      expect(() => controller.approve(gRevoked.guestId)).toThrow(
        "Cannot approve guest in terminal state: revoked",
      );
      expect(controller.canReceiveEvents(gRevoked.guestId)).toBe(false);
      expect(controller.getGuest(gRevoked.guestId)).toMatchObject({
        state: "revoked",
        decidedAt: 1_200,
        reason: "session_ended",
      });

      const gDenied = controller.knock({ guestName: "DeniedGuest" });
      now = 1_400;
      controller.deny(gDenied.guestId, "not_invited");

      now = 1_500;
      expect(() => controller.approve(gDenied.guestId)).toThrow(
        "Cannot approve guest in terminal state: denied",
      );
      expect(controller.canReceiveEvents(gDenied.guestId)).toBe(false);
      expect(controller.getGuest(gDenied.guestId)).toMatchObject({
        state: "denied",
        decidedAt: 1_400,
        reason: "not_invited",
      });
    });

    test("approve(), deny(), and revoke() are idempotent on their own states and preserve decidedAt", () => {
      let now = 5_000;
      const controller = new AdmissionController(() => now);

      const gApproved = controller.knock({ guestName: "ApprovedGuest" });
      now = 5_100;
      const firstApprove = controller.approve(gApproved.guestId);
      now = 5_900;
      const secondApprove = controller.approve(gApproved.guestId);
      expect(secondApprove).toEqual(firstApprove);
      expect(secondApprove.decidedAt).toBe(5_100);

      const gDenied = controller.knock({ guestName: "DeniedGuest" });
      now = 6_100;
      const firstDeny = controller.deny(gDenied.guestId, "first_reason");
      now = 6_900;
      const secondDeny = controller.deny(gDenied.guestId, "second_reason");
      expect(secondDeny).toEqual(firstDeny);
      expect(secondDeny.decidedAt).toBe(6_100);
      expect(secondDeny.reason).toBe("first_reason");

      const gRevoked = controller.knock({ guestName: "RevokedGuest" });
      now = 7_100;
      const firstRevoke = controller.revoke(gRevoked.guestId, "revoked_once");
      now = 7_900;
      const secondRevoke = controller.revoke(gRevoked.guestId, "revoked_twice");
      expect(secondRevoke).toEqual(firstRevoke);
      expect(secondRevoke.decidedAt).toBe(7_100);
      expect(secondRevoke.reason).toBe("revoked_once");
    });

    test("deny() throws on a revoked guest and preserves revoked state", () => {
      let now = 8_000;
      const controller = new AdmissionController(() => now);

      const guest = controller.knock({ guestName: "Guest" });
      now = 8_100;
      controller.revoke(guest.guestId, "revoked_reason");

      now = 8_200;
      expect(() => controller.deny(guest.guestId, "deny_reason")).toThrow(
        "Cannot deny guest in terminal state: revoked",
      );
      expect(controller.getGuest(guest.guestId)).toMatchObject({
        state: "revoked",
        decidedAt: 8_100,
        reason: "revoked_reason",
      });
    });

    test("SharedStreamSession cannot resurrect a revoked guest via approveGuest", () => {
      let now = 10_000;
      const session = new SharedStreamSession({
        publisher: { kind: "codex", sessionId: "sess-hardening" },
        clock: () => now,
      });

      const guest = session.knock({ guestName: "Partner" });
      session.approveGuest(guest.guestId);
      session.revokeGuest(guest.guestId, "done");

      expect(() => session.approveGuest(guest.guestId)).toThrow(
        "Cannot approve guest in terminal state: revoked",
      );
      expect(() => session.getStatusForGuest(guest.guestId)).toThrow(AccessDeniedError);
    });
  });

  describe("runtime AdmissionMode validation", () => {
    test("rejects invalid admission modes in constructor", () => {
      const invalidModes: unknown[] = ["public", "open", "", null, 42, {}, Symbol("auto")];
      for (const mode of invalidModes) {
        expect(
          () => new AdmissionController(Date.now, mode as "manual"),
        ).toThrow(`Invalid admission mode: ${String(mode)}`);
      }
    });

    test("rejects invalid admission modes in setMode() without mutating state", () => {
      const controller = new AdmissionController(() => 1_000, "manual");
      const pending = controller.knock({ guestName: "Waiting" });

      for (const mode of ["public", "", null, 123, undefined, Symbol("bad")] as unknown[]) {
        expect(() => controller.setMode(mode as "manual")).toThrow(
          `Invalid admission mode: ${String(mode)}`,
        );
      }

      expect(controller.getMode()).toBe("manual");
      expect(controller.getGuest(pending.guestId)?.state).toBe("pending");
    });
  });
});
