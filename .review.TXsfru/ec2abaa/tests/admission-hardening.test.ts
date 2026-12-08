import { describe, expect, test } from "bun:test";
import { describe as jscDescribe, memoryUsage } from "bun:jsc";
import {
  AdmissionController,
  DEFAULT_MAX_GUESTS,
  MAX_AGENT_NAME_LENGTH,
  MAX_GUEST_NAME_LENGTH,
  MAX_NOTE_LENGTH,
  MAX_REASON_LENGTH,
  type GuestRecord,
} from "../src/core/admission.ts";
import { AccessDeniedError, SharedStreamSession } from "../src/core/stream.ts";
import { PeekfeedSidecarServer } from "../src/server/http.ts";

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

    test("notifies onGuestEvicted option and onEvict() listeners with detached snapshots", () => {
      let now = 100;
      const optionEvicted: GuestRecord[] = [];
      const subscribedEvicted: GuestRecord[] = [];

      expect(
        () =>
          new AdmissionController(() => now, "manual", {
            onGuestEvicted: "invalid" as unknown as (guest: GuestRecord) => void,
          }),
      ).toThrow(TypeError);

      const controller = new AdmissionController(() => now, "manual", {
        maxGuests: 2,
        onGuestEvicted: (guest) => {
          // Guest is already removed from the controller when the callback runs
          expect(controller.getGuest(guest.guestId)).toBeUndefined();
          optionEvicted.push(guest);
          guest.guestName = "MutatedByFirstListener";
        },
      });

      expect(() =>
        controller.onEvict("invalid" as unknown as (guest: GuestRecord) => void),
      ).toThrow(TypeError);

      const unsubscribe = controller.onEvict((guest) => {
        subscribedEvicted.push(guest);
      });

      const g1 = controller.knock({ guestName: "First" });
      now = 200;
      const g2 = controller.knock({ guestName: "Second" });
      now = 300;
      controller.deny(g1.guestId, "denied_first");
      now = 400;
      controller.deny(g2.guestId, "denied_second");

      // Evicts g1
      now = 500;
      controller.knock({ guestName: "Third" });
      expect(optionEvicted).toHaveLength(1);
      expect(optionEvicted[0]?.guestId).toBe(g1.guestId);
      expect(subscribedEvicted).toHaveLength(1);
      expect(subscribedEvicted[0]?.guestId).toBe(g1.guestId);
      // Mutation in first listener did not leak into second listener's snapshot
      expect(subscribedEvicted[0]?.guestName).toBe("First");

      // Unsubscribe second listener, then trigger another eviction
      unsubscribe();
      now = 600;
      controller.knock({ guestName: "Fourth" });
      expect(optionEvicted).toHaveLength(2);
      expect(optionEvicted[1]?.guestId).toBe(g2.guestId);
      expect(subscribedEvicted).toHaveLength(1);
    });

    test("reentrant knock from input getter or eviction listener cannot exceed maxGuests", () => {
      let now = 100;
      const controller = new AdmissionController(() => now++, "manual", { maxGuests: 1 });

      let nestedGuest: GuestRecord | undefined;
      const reentrantInput = {
        get guestName(): string {
          nestedGuest = controller.knock({ guestName: "NestedFromGetter" });
          return "OuterFromGetter";
        },
      };

      expect(() => controller.knock(reentrantInput)).toThrow(
        "Maximum guest admission capacity reached",
      );
      expect(nestedGuest?.guestName).toBe("NestedFromGetter");
      expect(controller.listAll()).toHaveLength(1);
      expect(controller.listAll()[0]?.guestId).toBe(nestedGuest?.guestId);

      // Even if the existing record becomes terminal and an eviction listener reentrantly refills
      // the table, the outer knock must re-check capacity and never exceed maxGuests.
      controller.deny(nestedGuest!.guestId, "make_terminal");
      let refilledGuest: GuestRecord | undefined;
      const unsubscribe = controller.onEvict(() => {
        if (!refilledGuest) {
          refilledGuest = controller.knock({ guestName: "NestedFromEvict" });
        }
      });

      try {
        expect(() => controller.knock({ guestName: "OuterAfterEvictRefill" })).toThrow(
          "Maximum guest admission capacity reached",
        );
        expect(refilledGuest?.guestName).toBe("NestedFromEvict");
        expect(controller.listAll()).toHaveLength(1);
        expect(controller.listAll()[0]?.guestId).toBe(refilledGuest?.guestId);
      } finally {
        unsubscribe();
      }

      expect(() =>
        controller.knock(
          { guestName: "BadGuard" },
          { beforeInsert: "not-a-function" as unknown as () => void },
        ),
      ).toThrow(TypeError);
    });

    test("bounded eviction fails closed instead of looping when eviction listener or beforeInsert refills and terminates a guest", () => {
      let now = 500;
      const controller = new AdmissionController(() => now++, "manual", { maxGuests: 1 });

      // 1. Eviction listener reentrantly calls knock() + deny() on the freed slot
      const initial = controller.knock({ guestName: "InitialTerminal" });
      controller.deny(initial.guestId, "make_terminal");

      let evictionCalls = 0;
      let reentrantReplacement: GuestRecord | undefined;
      const unsubscribe = controller.onEvict(() => {
        evictionCalls += 1;
        if (evictionCalls === 1) {
          reentrantReplacement = controller.knock({ guestName: `EvictRefill-${evictionCalls}` });
          controller.deny(reentrantReplacement.guestId, "reentrant_deny");
        }
      });

      try {
        expect(() => controller.knock({ guestName: "OuterShouldFailClosed" })).toThrow(
          "Maximum guest admission capacity reached",
        );
        expect(evictionCalls).toBe(1);
        expect(reentrantReplacement?.guestName).toBe("EvictRefill-1");
        const remaining = controller.listAll();
        expect(remaining).toHaveLength(1);
        expect(remaining[0]?.guestId).toBe(reentrantReplacement?.guestId);
        expect(remaining[0]?.state).toBe("denied");
      } finally {
        unsubscribe();
      }

      // 2. beforeInsert guard refills and immediately denies the freed slot
      let guardEvictions = 0;
      const unsubscribeCount = controller.onEvict(() => {
        guardEvictions += 1;
      });
      let guardCalls = 0;
      let guardReplacement: GuestRecord | undefined;

      try {
        expect(() =>
          controller.knock(
            { guestName: "OuterAfterGuardRefill" },
            {
              beforeInsert: () => {
                guardCalls += 1;
                if (guardCalls === 1) {
                  guardReplacement = controller.knock({ guestName: "GuardRefill" });
                  controller.deny(guardReplacement.guestId, "guard_deny");
                }
              },
            },
          ),
        ).toThrow("Maximum guest admission capacity reached");
        expect(guardEvictions).toBe(1);
        expect(guardCalls).toBe(1);
        const remaining = controller.listAll();
        expect(remaining).toHaveLength(1);
        expect(remaining[0]?.guestId).toBe(guardReplacement?.guestId);
        expect(remaining[0]?.state).toBe("denied");
      } finally {
        unsubscribeCount();
      }
    });

    test("rejects async or thenable beforeInsert guards synchronously without admitting guest or causing unhandledRejection", async () => {
      let now = 900;
      const controller = new AdmissionController(() => now++, "auto", { maxGuests: 4 });

      const unhandledRejections: unknown[] = [];
      const onUnhandledRejection = (reason: unknown) => {
        unhandledRejections.push(reason);
      };
      process.on("unhandledRejection", onUnhandledRejection);

      const assertSyncTypeError = (fn: () => unknown) => {
        let caught: unknown;
        try {
          fn();
        } catch (err) {
          caught = err;
        }
        expect(caught).toBeInstanceOf(TypeError);
        expect((caught as Error).message).toBe("beforeInsert guard must be synchronous");
      };

      try {
        // 1. Immediate async rejecting guard
        assertSyncTypeError(() =>
          controller.knock(
            { guestName: "ImmediateAsyncReject" },
            {
              beforeInsert: async () => {
                throw new Error("immediate async guard failure");
              },
            },
          ),
        );

        // 2. Delayed async rejecting guard
        assertSyncTypeError(() =>
          controller.knock(
            { guestName: "DelayedAsyncReject" },
            {
              beforeInsert: async () => {
                await Promise.resolve();
                throw new Error("delayed async guard failure");
              },
            },
          ),
        );

        // 3. Async resolving guard is also rejected synchronously
        assertSyncTypeError(() =>
          controller.knock(
            { guestName: "AsyncResolveGuard" },
            {
              beforeInsert: async () => {},
            },
          ),
        );

        // 4. Custom rejecting thenable object
        assertSyncTypeError(() =>
          controller.knock(
            { guestName: "CustomThenableGuard" },
            {
              beforeInsert: (() => ({
                then(_onFulfilled?: unknown, onRejected?: (err: unknown) => void) {
                  queueMicrotask(() => onRejected?.(new Error("custom thenable failure")));
                },
              })) as unknown as () => void,
            },
          ),
        );

        // Flush microtasks and a timer turn so any unhandled rejection would surface
        await new Promise((resolve) => setTimeout(resolve, 25));

        expect(unhandledRejections).toEqual([]);
        expect(controller.listAll()).toEqual([]);
      } finally {
        process.off("unhandledRejection", onUnhandledRejection);
      }
    });

    test("passes a callable onFulfilled handler to custom thenables in beforeInsert and eviction listeners", async () => {
      let now = 950;
      const controller = new AdmissionController(() => now++, "manual", { maxGuests: 1 });

      const unhandledRejections: unknown[] = [];
      const uncaughtExceptions: unknown[] = [];
      const onUnhandledRejection = (reason: unknown) => {
        unhandledRejections.push(reason);
      };
      const onUncaughtException = (err: unknown) => {
        uncaughtExceptions.push(err);
      };
      process.on("unhandledRejection", onUnhandledRejection);
      process.on("uncaughtException", onUncaughtException);

      let beforeInsertMicrotaskResolved = 0;
      let beforeInsertTimerResolved = 0;
      let evictionMicrotaskResolved = 0;
      let evictionTimerResolved = 0;

      const unsubscribeMicrotask = controller.onEvict((() => ({
        then(resolve: (value?: unknown) => void) {
          Promise.resolve().then(() => {
            resolve("evict-microtask");
            evictionMicrotaskResolved += 1;
          });
        },
      })) as unknown as (guest: GuestRecord) => void);

      const unsubscribeTimer = controller.onEvict((() => ({
        then(resolve: (value?: unknown) => void) {
          setTimeout(() => {
            resolve("evict-timer");
            evictionTimerResolved += 1;
          }, 0);
        },
      })) as unknown as (guest: GuestRecord) => void);

      try {
        // 1. Custom thenable beforeInsert guards whose then(resolve) invokes resolve() asynchronously
        expect(() =>
          controller.knock(
            { guestName: "BeforeInsertMicrotaskThenable" },
            {
              beforeInsert: (() => ({
                then(resolve: (value?: unknown) => void) {
                  Promise.resolve().then(() => {
                    resolve("guard-microtask");
                    beforeInsertMicrotaskResolved += 1;
                  });
                },
              })) as unknown as () => void,
            },
          ),
        ).toThrow(new TypeError("beforeInsert guard must be synchronous"));

        expect(() =>
          controller.knock(
            { guestName: "BeforeInsertTimerThenable" },
            {
              beforeInsert: (() => ({
                then(resolve: (value?: unknown) => void) {
                  setTimeout(() => {
                    resolve("guard-timer");
                    beforeInsertTimerResolved += 1;
                  }, 0);
                },
              })) as unknown as () => void,
            },
          ),
        ).toThrow(new TypeError("beforeInsert guard must be synchronous"));

        expect(controller.listAll()).toEqual([]);

        // 2. Trigger eviction so custom thenable eviction listeners invoke resolve() on microtask & timer
        const first = controller.knock({ guestName: "EvictableGuest" });
        controller.deny(first.guestId, "evict_me");
        const replacement = controller.knock({ guestName: "ReplacementGuest" });

        expect(controller.getGuest(first.guestId)).toBeUndefined();
        expect(controller.getGuest(replacement.guestId)?.guestName).toBe("ReplacementGuest");

        // Flush microtasks and timers so any TypeError / unhandledRejection would surface
        await new Promise((resolve) => setTimeout(resolve, 25));

        expect(beforeInsertMicrotaskResolved).toBe(1);
        expect(beforeInsertTimerResolved).toBe(1);
        expect(evictionMicrotaskResolved).toBe(1);
        expect(evictionTimerResolved).toBe(1);
        expect(unhandledRejections).toEqual([]);
        expect(uncaughtExceptions).toEqual([]);
      } finally {
        unsubscribeMicrotask();
        unsubscribeTimer();
        process.off("unhandledRejection", onUnhandledRejection);
        process.off("uncaughtException", onUncaughtException);
      }
    });

    test("eviction subscriber stopping or expiring session mid-admission aborts insertion and issues no guest token", async () => {
      // 1. Unit check: eviction subscriber calls session.stop()
      let now = 1_000;
      const stoppedSession = new SharedStreamSession({
        publisher: { kind: "codex", sessionId: "sess-evict-stops-unit" },
        admissionMode: "auto",
        maxGuests: 1,
        clock: () => now++,
      });

      const first = stoppedSession.knock({ guestName: "FirstApproved" });
      expect(first.state).toBe("approved");
      stoppedSession.revokeGuest(first.guestId, "done");

      let stopCalled = 0;
      stoppedSession.subscribeGuestEvicted(() => {
        stopCalled += 1;
        stoppedSession.stop();
      });

      let caughtStopErr: unknown;
      try {
        stoppedSession.knock({ guestName: "ShouldNotInsert" });
      } catch (err) {
        caughtStopErr = err;
      }
      expect(stopCalled).toBe(1);
      expect(caughtStopErr).toBeInstanceOf(AccessDeniedError);
      expect((caughtStopErr as AccessDeniedError).code).toBe("STREAM_STOPPED");
      expect(stoppedSession.getState()).toBe("stopped");
      expect(stoppedSession.listAllGuests()).toHaveLength(0);
      expect(stoppedSession.listApprovedGuests()).toHaveLength(0);

      // 2. Unit check: stream expires during eviction callback
      let expNow = 10_000;
      const expiringSession = new SharedStreamSession({
        publisher: { kind: "codex", sessionId: "sess-evict-expires-unit" },
        admissionMode: "auto",
        ttlMs: 5_000,
        maxGuests: 1,
        clock: () => expNow,
      });
      const expFirst = expiringSession.knock({ guestName: "FirstBeforeExpiry" });
      expiringSession.revokeGuest(expFirst.guestId, "done");
      expiringSession.subscribeGuestEvicted(() => {
        expNow = 20_000;
      });

      let caughtExpireErr: unknown;
      try {
        expiringSession.knock({ guestName: "ShouldNotInsertExpired" });
      } catch (err) {
        caughtExpireErr = err;
      }
      expect(caughtExpireErr).toBeInstanceOf(AccessDeniedError);
      expect((caughtExpireErr as AccessDeniedError).code).toBe("STREAM_EXPIRED");
      expect(expiringSession.getState()).toBe("expired");
      expect(expiringSession.listAllGuests()).toHaveLength(0);

      // 3. HTTP sidecar check: POST /api/knock returns 403 STREAM_STOPPED and issues zero token
      let httpNow = 30_000;
      const httpSession = new SharedStreamSession({
        publisher: { kind: "codex", sessionId: "sess-evict-stops-http" },
        admissionMode: "auto",
        maxGuests: 1,
        clock: () => httpNow++,
      });
      const sidecar = new PeekfeedSidecarServer({ session: httpSession, port: 0 });
      const { localUrl } = await sidecar.start();

      try {
        const firstRes = await fetch(`${localUrl}/api/knock`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ guestName: "InitialGuest" }),
        });
        expect(firstRes.status).toBe(201);
        const firstGuest = (await firstRes.json()) as {
          guestId: string;
          guestToken: string;
          state: string;
        };
        expect(firstGuest.state).toBe("approved");

        const revokeRes = await fetch(
          `${localUrl}/api/host/guests/${encodeURIComponent(firstGuest.guestId)}/revoke`,
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${sidecar.hostToken}`,
            },
            body: JSON.stringify({ reason: "evictable" }),
          },
        );
        expect(revokeRes.status).toBe(200);

        httpSession.subscribeGuestEvicted(() => {
          httpSession.stop();
        });

        const secondRes = await fetch(`${localUrl}/api/knock`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ guestName: "ReplacementBlockedByStop" }),
        });
        expect(secondRes.status).toBe(403);
        const secondBody = (await secondRes.json()) as {
          error: string;
          code: string;
          guestToken?: string;
          guestId?: string;
        };
        expect(secondBody.code).toBe("STREAM_STOPPED");
        expect(secondBody.guestToken).toBeUndefined();
        expect(secondBody.guestId).toBeUndefined();

        expect(httpSession.getState()).toBe("stopped");
        expect(httpSession.listAllGuests()).toHaveLength(0);
        const maps = sidecar as unknown as {
          tokenToGuestId: Map<string, string>;
          guestIdToToken: Map<string, string>;
        };
        expect(maps.tokenToGuestId.size).toBe(0);
        expect(maps.guestIdToToken.size).toBe(0);
      } finally {
        await sidecar.close();
      }
    });

    test("swallows async rejecting eviction subscribers without unhandledRejection while cleaning up sidecar tokens", async () => {
      const maxGuests = 3;
      let now = 5_000;
      const session = new SharedStreamSession({
        publisher: { kind: "codex", sessionId: "sess-async-rejecting-eviction-listener" },
        admissionMode: "manual",
        maxGuests,
        clock: () => now++,
      });

      const unhandledRejections: unknown[] = [];
      const onUnhandledRejection = (reason: unknown) => {
        unhandledRejections.push(reason);
      };
      process.on("unhandledRejection", onUnhandledRejection);

      const immediateAsyncCalls: string[] = [];
      const delayedAsyncCalls: string[] = [];
      const trailingSyncCalls: string[] = [];

      // Register async rejecting subscribers BEFORE sidecar.start()
      session.subscribeGuestEvicted(async (guest) => {
        immediateAsyncCalls.push(guest.guestId);
        throw new Error(`immediate async eviction failure for ${guest.guestId}`);
      });
      session.subscribeGuestEvicted(async (guest) => {
        delayedAsyncCalls.push(guest.guestId);
        await Promise.resolve();
        throw new Error(`delayed async eviction failure for ${guest.guestId}`);
      });

      const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
      const { localUrl } = await sidecar.start();
      const unsubscribeTrailing = session.subscribeGuestEvicted((guest) => {
        trailingSyncCalls.push(guest.guestId);
      });

      try {
        const knock = async (guestName: string) => {
          const res = await fetch(`${localUrl}/api/knock`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ guestName }),
          });
          expect(res.status).toBe(201);
          return (await res.json()) as { guestId: string; guestToken: string; state: string };
        };

        const hostAction = async (guestId: string, action: "approve" | "deny", reason?: string) => {
          const res = await fetch(`${localUrl}/api/host/guests/${encodeURIComponent(guestId)}/${action}`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${sidecar.hostToken}`,
            },
            body: JSON.stringify(reason ? { reason } : {}),
          });
          expect(res.status).toBe(200);
        };

        const approved = await knock("ApprovedPartner");
        await hostAction(approved.guestId, "approve");

        const deniedFirst = await knock("DeniedFirst");
        await hostAction(deniedFirst.guestId, "deny", "first");

        const deniedSecond = await knock("DeniedSecond");
        await hostAction(deniedSecond.guestId, "deny", "second");

        // 4th knock evicts deniedFirst; async subscribers reject while sidecar cleanup runs synchronously
        const replacement = await knock("ReplacementAfterAsyncReject");
        expect(replacement.state).toBe("pending");

        // Flush microtasks and a timer turn so any unhandled rejection would surface
        await new Promise((resolve) => setTimeout(resolve, 25));

        expect(unhandledRejections).toEqual([]);
        expect(immediateAsyncCalls).toEqual([deniedFirst.guestId]);
        expect(delayedAsyncCalls).toEqual([deniedFirst.guestId]);
        expect(trailingSyncCalls).toEqual([deniedFirst.guestId]);

        const maps = sidecar as unknown as {
          tokenToGuestId: Map<string, string>;
          guestIdToToken: Map<string, string>;
        };
        expect(maps.tokenToGuestId.has(deniedFirst.guestToken)).toBe(false);
        expect(maps.guestIdToToken.has(deniedFirst.guestId)).toBe(false);
        expect(maps.tokenToGuestId.size).toBe(maxGuests);
        expect(maps.guestIdToToken.size).toBe(maxGuests);

        const evictedStatus = await fetch(
          `${localUrl}/api/knock/${encodeURIComponent(deniedFirst.guestId)}/status`,
          { headers: { Authorization: `Bearer ${deniedFirst.guestToken}` } },
        );
        expect(evictedStatus.status).toBe(403);
        const evictedBody = (await evictedStatus.json()) as { error: string };
        expect(evictedBody.error).toBe("Invalid guest token");

        const approvedStatus = await fetch(`${localUrl}/api/stream/status`, {
          headers: { Authorization: `Bearer ${approved.guestToken}` },
        });
        expect(approvedStatus.status).toBe(200);
      } finally {
        process.off("unhandledRejection", onUnhandledRejection);
        unsubscribeTrailing();
        await sidecar.close();
      }
    });

    test("HTTP knock/deny turnover bounds guest token maps while preserving approved guest tokens", async () => {
      const maxGuests = 5;
      let now = 1_000;
      const session = new SharedStreamSession({
        publisher: { kind: "codex", sessionId: "sess-http-token-eviction" },
        admissionMode: "manual",
        maxGuests,
        clock: () => now++,
      });
      const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
      const { localUrl } = await sidecar.start();

      try {
        const knock = async (guestName: string) => {
          const res = await fetch(`${localUrl}/api/knock`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ guestName }),
          });
          expect(res.status).toBe(201);
          return (await res.json()) as { guestId: string; guestToken: string; state: string };
        };

        const hostAction = async (guestId: string, action: "approve" | "deny", reason?: string) => {
          const res = await fetch(`${localUrl}/api/host/guests/${encodeURIComponent(guestId)}/${action}`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${sidecar.hostToken}`,
            },
            body: JSON.stringify(reason ? { reason } : {}),
          });
          expect(res.status).toBe(200);
        };

        // 1. Create and approve a long-lived guest
        const approved = await knock("ApprovedPartner");
        await hostAction(approved.guestId, "approve");

        // 2. Drive repeated knock -> deny turnover well past maxGuests
        const deniedGuests: Array<{ guestId: string; guestToken: string }> = [];
        const turnoverCount = maxGuests * 5;
        for (let i = 0; i < turnoverCount; i++) {
          const guest = await knock(`Denied-${i}`);
          await hostAction(guest.guestId, "deny", `nope-${i}`);
          deniedGuests.push(guest);
        }

        // 3. Verify internal token tables stay strictly bounded by maxGuests
        const maps = sidecar as unknown as {
          tokenToGuestId: Map<string, string>;
          guestIdToToken: Map<string, string>;
        };
        expect(maps.tokenToGuestId.size).toBeLessThanOrEqual(maxGuests);
        expect(maps.guestIdToToken.size).toBeLessThanOrEqual(maxGuests);
        expect(maps.tokenToGuestId.size).toBe(maps.guestIdToToken.size);
        expect(session.listAllGuests()).toHaveLength(maxGuests);

        // 4. Evicted guests' tokens are purged and rejected with 403 Invalid guest token
        const evictedCount = turnoverCount - (maxGuests - 1);
        for (let i = 0; i < evictedCount; i++) {
          const evicted = deniedGuests[i]!;
          expect(maps.tokenToGuestId.has(evicted.guestToken)).toBe(false);
          expect(maps.guestIdToToken.has(evicted.guestId)).toBe(false);
        }
        const oldestEvicted = deniedGuests[0]!;
        const evictedKnockStatus = await fetch(
          `${localUrl}/api/knock/${encodeURIComponent(oldestEvicted.guestId)}/status`,
          { headers: { Authorization: `Bearer ${oldestEvicted.guestToken}` } },
        );
        expect(evictedKnockStatus.status).toBe(403);
        const evictedKnockBody = (await evictedKnockStatus.json()) as { error: string };
        expect(evictedKnockBody.error).toBe("Invalid guest token");

        const evictedStreamStatus = await fetch(`${localUrl}/api/stream/status`, {
          headers: { Authorization: `Bearer ${oldestEvicted.guestToken}` },
        });
        expect(evictedStreamStatus.status).toBe(403);

        // 5. Most recently denied (non-evicted) guest still reports denied status
        const latestDenied = deniedGuests[deniedGuests.length - 1]!;
        const latestDeniedRes = await fetch(
          `${localUrl}/api/knock/${encodeURIComponent(latestDenied.guestId)}/status`,
          { headers: { Authorization: `Bearer ${latestDenied.guestToken}` } },
        );
        expect(latestDeniedRes.status).toBe(200);
        const latestDeniedBody = (await latestDeniedRes.json()) as { state: string };
        expect(latestDeniedBody.state).toBe("denied");

        // 6. Approved guest's token remains intact and authorized throughout turnover
        const approvedStreamRes = await fetch(`${localUrl}/api/stream/status`, {
          headers: { Authorization: `Bearer ${approved.guestToken}` },
        });
        expect(approvedStreamRes.status).toBe(200);

        const approvedKnockRes = await fetch(
          `${localUrl}/api/knock/${encodeURIComponent(approved.guestId)}/status`,
          { headers: { Authorization: `Bearer ${approved.guestToken}` } },
        );
        expect(approvedKnockRes.status).toBe(200);
        const approvedKnockBody = (await approvedKnockRes.json()) as { state: string };
        expect(approvedKnockBody.state).toBe("approved");
      } finally {
        await sidecar.close();
      }
    });

    test("isolates throwing eviction subscribers registered before sidecar.start() so knocks succeed and tokens are cleaned up", async () => {
      const maxGuests = 3;
      let now = 1_000;
      const session = new SharedStreamSession({
        publisher: { kind: "codex", sessionId: "sess-throwing-eviction-listener" },
        admissionMode: "manual",
        maxGuests,
        clock: () => now++,
      });

      const throwingCalls: string[] = [];
      const trailingCalls: string[] = [];
      session.subscribeGuestEvicted((guest) => {
        throwingCalls.push(guest.guestId);
        throw new Error(`simulated subscriber failure for ${guest.guestId}`);
      });

      const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
      const { localUrl } = await sidecar.start();
      const unsubscribeTrailing = session.subscribeGuestEvicted((guest) => {
        trailingCalls.push(guest.guestId);
      });

      try {
        const knock = async (guestName: string) => {
          const res = await fetch(`${localUrl}/api/knock`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ guestName }),
          });
          expect(res.status).toBe(201);
          return (await res.json()) as { guestId: string; guestToken: string; state: string };
        };

        const hostAction = async (guestId: string, action: "approve" | "deny", reason?: string) => {
          const res = await fetch(`${localUrl}/api/host/guests/${encodeURIComponent(guestId)}/${action}`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${sidecar.hostToken}`,
            },
            body: JSON.stringify(reason ? { reason } : {}),
          });
          expect(res.status).toBe(200);
        };

        const approved = await knock("ApprovedPartner");
        await hostAction(approved.guestId, "approve");

        const deniedFirst = await knock("DeniedFirst");
        await hostAction(deniedFirst.guestId, "deny", "first");

        const deniedSecond = await knock("DeniedSecond");
        await hostAction(deniedSecond.guestId, "deny", "second");

        // 4th knock triggers eviction of deniedFirst despite the throwing subscriber registered first
        const replacement = await knock("Replacement");
        expect(replacement.state).toBe("pending");

        expect(throwingCalls).toEqual([deniedFirst.guestId]);
        expect(trailingCalls).toEqual([deniedFirst.guestId]);

        const maps = sidecar as unknown as {
          tokenToGuestId: Map<string, string>;
          guestIdToToken: Map<string, string>;
        };
        expect(maps.tokenToGuestId.has(deniedFirst.guestToken)).toBe(false);
        expect(maps.guestIdToToken.has(deniedFirst.guestId)).toBe(false);
        expect(maps.tokenToGuestId.size).toBe(maxGuests);
        expect(maps.guestIdToToken.size).toBe(maxGuests);

        const evictedKnockStatus = await fetch(
          `${localUrl}/api/knock/${encodeURIComponent(deniedFirst.guestId)}/status`,
          { headers: { Authorization: `Bearer ${deniedFirst.guestToken}` } },
        );
        expect(evictedKnockStatus.status).toBe(403);
        const evictedKnockBody = (await evictedKnockStatus.json()) as { error: string };
        expect(evictedKnockBody.error).toBe("Invalid guest token");

        const evictedStreamStatus = await fetch(`${localUrl}/api/stream/status`, {
          headers: { Authorization: `Bearer ${deniedFirst.guestToken}` },
        });
        expect(evictedStreamStatus.status).toBe(403);

        const approvedStreamRes = await fetch(`${localUrl}/api/stream/status`, {
          headers: { Authorization: `Bearer ${approved.guestToken}` },
        });
        expect(approvedStreamRes.status).toBe(200);
      } finally {
        unsubscribeTrailing();
        await sidecar.close();
      }
    });

    test("restarting a sidecar reconciles and purges tokens for guests evicted while closed", async () => {
      const maxGuests = 3;
      let now = 2_000;
      const session = new SharedStreamSession({
        publisher: { kind: "codex", sessionId: "sess-sidecar-restart-reconcile" },
        admissionMode: "manual",
        maxGuests,
        clock: () => now++,
      });
      const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
      const firstStart = await sidecar.start();

      try {
        const knockAt = async (baseUrl: string, guestName: string) => {
          const res = await fetch(`${baseUrl}/api/knock`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ guestName }),
          });
          expect(res.status).toBe(201);
          return (await res.json()) as { guestId: string; guestToken: string; state: string };
        };

        const hostActionAt = async (
          baseUrl: string,
          guestId: string,
          action: "approve" | "deny",
          reason?: string,
        ) => {
          const res = await fetch(`${baseUrl}/api/host/guests/${encodeURIComponent(guestId)}/${action}`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${sidecar.hostToken}`,
            },
            body: JSON.stringify(reason ? { reason } : {}),
          });
          expect(res.status).toBe(200);
        };

        // 1. Knock + approve guest A, knock + deny guest B while sidecar is running
        const guestA = await knockAt(firstStart.localUrl, "GuestA");
        await hostActionAt(firstStart.localUrl, guestA.guestId, "approve");

        const guestB = await knockAt(firstStart.localUrl, "GuestB");
        await hostActionAt(firstStart.localUrl, guestB.guestId, "deny", "denied_before_close");

        // 2. Close sidecar (unsubscribes from eviction notifications)
        await sidecar.close();

        // 3. Drive turnover directly on session so guest B is evicted while guest A remains approved
        for (let i = 0; i < maxGuests; i++) {
          const transient = session.knock({ guestName: `DirectSession-${i}` });
          session.denyGuest(transient.guestId, `direct_${i}`);
        }
        expect(session.listAllGuests().some((g) => g.guestId === guestA.guestId)).toBe(true);
        expect(session.listAllGuests().some((g) => g.guestId === guestB.guestId)).toBe(false);

        // 4. Restart sidecar -> stale token for evicted guest B must be reconciled and purged
        const restarted = await sidecar.start();

        const maps = sidecar as unknown as {
          tokenToGuestId: Map<string, string>;
          guestIdToToken: Map<string, string>;
        };
        expect(maps.tokenToGuestId.has(guestB.guestToken)).toBe(false);
        expect(maps.guestIdToToken.has(guestB.guestId)).toBe(false);
        expect(maps.tokenToGuestId.has(guestA.guestToken)).toBe(true);
        expect(maps.guestIdToToken.has(guestA.guestId)).toBe(true);

        const guestBKnockStatus = await fetch(
          `${restarted.localUrl}/api/knock/${encodeURIComponent(guestB.guestId)}/status`,
          { headers: { Authorization: `Bearer ${guestB.guestToken}` } },
        );
        expect(guestBKnockStatus.status).toBe(403);
        const guestBKnockBody = (await guestBKnockStatus.json()) as { error: string };
        expect(guestBKnockBody.error).toBe("Invalid guest token");

        const guestBStreamStatus = await fetch(`${restarted.localUrl}/api/stream/status`, {
          headers: { Authorization: `Bearer ${guestB.guestToken}` },
        });
        expect(guestBStreamStatus.status).toBe(403);

        const guestAStreamStatus = await fetch(`${restarted.localUrl}/api/stream/status`, {
          headers: { Authorization: `Bearer ${guestA.guestToken}` },
        });
        expect(guestAStreamStatus.status).toBe(200);

        const guestAKnockStatus = await fetch(
          `${restarted.localUrl}/api/knock/${encodeURIComponent(guestA.guestId)}/status`,
          { headers: { Authorization: `Bearer ${guestA.guestToken}` } },
        );
        expect(guestAKnockStatus.status).toBe(200);
        const guestAKnockBody = (await guestAKnockStatus.json()) as { state: string };
        expect(guestAKnockBody.state).toBe("approved");
      } finally {
        await sidecar.close();
      }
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

    test("preserves a lone high surrogate at the truncation boundary while still avoiding splitting a genuine surrogate pair", () => {
      const controller = new AdmissionController(() => 4_100);

      // Lone high surrogate at index 119 followed by ordinary char 'y' must NOT be dropped
      const loneHighFollowedByAscii = `${"x".repeat(MAX_GUEST_NAME_LENGTH - 1)}\uD800y`;
      const gLoneHigh = controller.knock({ guestName: loneHighFollowedByAscii });
      expect(gLoneHigh.guestName).toHaveLength(MAX_GUEST_NAME_LENGTH);
      expect(gLoneHigh.guestName).toBe(`${"x".repeat(MAX_GUEST_NAME_LENGTH - 1)}\uD800`);
      expect(gLoneHigh.guestName.charCodeAt(MAX_GUEST_NAME_LENGTH - 1)).toBe(0xd800);

      // Lone high surrogate followed by another high surrogate (not a low surrogate) is also preserved
      const twoHighSurrogates = `${"x".repeat(MAX_GUEST_NAME_LENGTH - 1)}\uD800\uD801`;
      const gTwoHigh = controller.knock({ guestName: twoHighSurrogates });
      expect(gTwoHigh.guestName).toHaveLength(MAX_GUEST_NAME_LENGTH);
      expect(gTwoHigh.guestName.charCodeAt(MAX_GUEST_NAME_LENGTH - 1)).toBe(0xd800);

      // Genuine surrogate pair spanning index 119..120 (😀 = \uD83D\uDE00) still backs off to 119
      const genuinePairBoundary = `${"x".repeat(MAX_GUEST_NAME_LENGTH - 1)}😀`;
      const gGenuinePair = controller.knock({ guestName: genuinePairBoundary });
      expect(gGenuinePair.guestName).toHaveLength(MAX_GUEST_NAME_LENGTH - 1);
      expect(gGenuinePair.guestName).toBe("x".repeat(MAX_GUEST_NAME_LENGTH - 1));
    });

    test("materializes truncated and trimmed oversized strings independently with exact UTF-16 code units", () => {
      const controller = new AdmissionController(() => 4_500);
      const hugeTail = "z".repeat(512 * 1024);

      // 1. Exact UTF-16 preservation when a supplementary pair fits cleanly at maxLength
      const exactPairPrefix = `${"a".repeat(MAX_GUEST_NAME_LENGTH - 2)}\u{1F680}`;
      const gExactPair = controller.knock({
        guestName: `${exactPairPrefix}${hugeTail}`,
        agentName: `${"b".repeat(MAX_AGENT_NAME_LENGTH - 1)}\u{1F680}${hugeTail}`,
        note: `prefix-\uD800-mid-\uDC00-${"n".repeat(MAX_NOTE_LENGTH)}${hugeTail}`,
      });

      expect(gExactPair.guestName).toBe(exactPairPrefix);
      expect(gExactPair.guestName).toHaveLength(MAX_GUEST_NAME_LENGTH);
      expect(gExactPair.agentName).toBe("b".repeat(MAX_AGENT_NAME_LENGTH - 1));
      expect(gExactPair.note).toHaveLength(MAX_NOTE_LENGTH);
      // Lone surrogates in the preserved prefix roundtrip verbatim as exact UTF-16 code units
      expect(gExactPair.note?.charCodeAt(7)).toBe(0xd800);
      expect(gExactPair.note?.charCodeAt(13)).toBe(0xdc00);

      // 2. Oversized whitespace-padded short string is also detached from the large parent
      const gPadded = controller.knock({
        guestName: `${" ".repeat(512 * 1024)}Alice${" ".repeat(1024)}`,
      });
      expect(gPadded.guestName).toBe("Alice");

      // 3. Oversized deny reason is materialized independently
      const denied = controller.deny(gExactPair.guestId, `${"r".repeat(MAX_REASON_LENGTH)}${hugeTail}`);
      expect(denied.reason).toBe("r".repeat(MAX_REASON_LENGTH));

      // 4. Verify JSC/engine materializes flat strings rather than unresolved slice/rope views
      for (const value of [
        gExactPair.guestName,
        gExactPair.agentName!,
        gExactPair.note!,
        gPadded.guestName,
        denied.reason!,
      ]) {
        expect(jscDescribe(value)).not.toContain("(rope)");
      }
    });

    test("detaches already-short slices extracted from huge parent strings without retaining parent memory", () => {
      const parentBytes = 1024 * 1024;
      const sliceOffset = 512 * 1024;
      const sliceLength = 40;
      const guestCount = 64; // 64 MiB per single leaked field (256 MiB across all 4 fields)

      const makeShortSlice = (index: number, tag: string): { slice: string; expected: string } => {
        const fillByte = 65 + (index % 26);
        const buf = Buffer.alloc(parentBytes, fillByte);
        const prefix = `${tag}-${String(index).padStart(3, "0")}-`;
        buf.write(prefix, sliceOffset, "latin1");
        const parent = buf.toString("latin1");
        const slice = parent.slice(sliceOffset, sliceOffset + sliceLength);
        const expected = `${prefix}${String.fromCharCode(fillByte).repeat(sliceLength - prefix.length)}`;
        return { slice, expected };
      };

      const controller = new AdmissionController(() => 4_600, "manual", { maxGuests: guestCount + 10 });
      const expectedRecords: Array<{
        guestId: string;
        guestName: string;
        agentName: string;
        note: string;
        reason: string;
      }> = [];

      Bun.gc(true);
      Bun.gc(true);
      const heapBefore = memoryUsage().current;

      for (let i = 0; i < guestCount; i++) {
        const name = makeShortSlice(i, "name");
        const agent = makeShortSlice(i, "agnt");
        const note = makeShortSlice(i, "note");
        const reason = makeShortSlice(i, "rsn");

        // Confirm inputs are already well within field limits before normalization
        expect(name.slice.length).toBe(sliceLength);
        expect(name.slice.length).toBeLessThan(MAX_GUEST_NAME_LENGTH);
        expect(agent.slice.length).toBeLessThan(MAX_AGENT_NAME_LENGTH);
        expect(note.slice.length).toBeLessThan(MAX_NOTE_LENGTH);
        expect(reason.slice.length).toBeLessThan(MAX_REASON_LENGTH);

        const guest = controller.knock({
          guestName: name.slice,
          agentName: agent.slice,
          note: note.slice,
        });
        controller.deny(guest.guestId, reason.slice);
        expectedRecords.push({
          guestId: guest.guestId,
          guestName: name.expected,
          agentName: agent.expected,
          note: note.expected,
          reason: reason.expected,
        });
      }

      Bun.gc(true);
      Bun.gc(true);
      const heapAfter = memoryUsage().current;

      // Keep controller and all stored strings live past the GC measurement and verify exact values
      const stored = controller.listAll();
      expect(stored).toHaveLength(guestCount);
      for (const expected of expectedRecords) {
        const actual = controller.getGuest(expected.guestId);
        expect(actual?.guestName).toBe(expected.guestName);
        expect(actual?.agentName).toBe(expected.agentName);
        expect(actual?.note).toBe(expected.note);
        expect(actual?.reason).toBe(expected.reason);
      }

      // Detached 40-char strings hold ~a few KiB total (delta < 5 MiB);
      // retaining even ONE field's 64 * 1 MiB parent backing stores pushes delta above ~64 MiB
      // (2x the 32 MiB threshold), while all 4 fields would exceed ~256 MiB.
      const retainedDeltaBytes = heapAfter - heapBefore;
      expect(retainedDeltaBytes).toBeLessThan(32 * 1024 * 1024);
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

    test("revoke() treats denied as terminal and preserves state, reason, decidedAt, and eviction order", () => {
      let now = 8_000;
      const controller = new AdmissionController(() => now, "manual", { maxGuests: 2 });

      const deniedFirst = controller.knock({ guestName: "DeniedFirst" });
      now = 8_050;
      const deniedSecond = controller.knock({ guestName: "DeniedSecond" });

      now = 8_100;
      const originalDeny = controller.deny(deniedFirst.guestId, "not_invited");
      now = 8_200;
      controller.deny(deniedSecond.guestId, "later_denial");

      // Attempting to revoke an already-denied guest must not overwrite its terminal decision
      now = 8_900;
      const revokeResult = controller.revoke(deniedFirst.guestId, "overwrite_attempt");
      expect(revokeResult).toEqual(originalDeny);
      expect(controller.getGuest(deniedFirst.guestId)).toMatchObject({
        state: "denied",
        decidedAt: 8_100,
        reason: "not_invited",
      });
      expect(controller.canReceiveEvents(deniedFirst.guestId)).toBe(false);

      // Eviction order must still use deniedFirst's original decidedAt (8_100 < 8_200)
      now = 9_000;
      const newcomer = controller.knock({ guestName: "Newcomer" });
      expect(controller.getGuest(deniedFirst.guestId)).toBeUndefined();
      expect(controller.getGuest(deniedSecond.guestId)).toMatchObject({
        state: "denied",
        decidedAt: 8_200,
        reason: "later_denial",
      });
      expect(controller.getGuest(newcomer.guestId)?.state).toBe("pending");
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
