import { afterEach, describe, expect, spyOn, test } from "bun:test";
import * as fs from "node:fs";
import {
  chmodSync, existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync,
  realpathSync, renameSync, rmSync, symlinkSync, utimesSync, writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import {
  DirectoryConsentStore,
  getCurrentProcessNamespaceIdentity,
  parseLinuxProcStatStartTicks,
  readLinuxProcessStartTicks,
  type LockIncarnationReader,
} from "../src/adapters/consents.ts";
import {
  analyzeDiscoveredSessions, discoverSessions, discoverSessionsWithMeta, pickBestWorkspaceSession,
  resolveExplicitSourcePath, type DiscoveredSession,
} from "../src/adapters/discover.ts";
import { verifyEventWorkspaceContainment } from "../src/adapters/drift-guard.ts";
import { formatStatId } from "../src/adapters/stat-id.ts";
import type { RawAgentEvent } from "../src/core/model.ts";

const fixtures: string[] = [];

function fixture(parent = tmpdir()): string {
  const path = mkdtempSync(join(realpathSync(parent), ".consents-drift-"));
  fixtures.push(path);
  return path;
}

afterEach(() => {
  for (const path of fixtures.splice(0)) rmSync(path, { recursive: true, force: true });
});

function planner(...args: Record<string, string>[]): string {
  return JSON.stringify({ type: "PLANNER_RESPONSE", tool_calls: args.map((arg) => ({ args: arg })) }) + "\n";
}

function fileChange(filePath: string): RawAgentEvent {
  return { id: "edit", ts: 0, kind: "file_change", filePath, changeType: "modify" };
}

describe("directory consents", () => {
  test("stores private grants, deduplicates, validates directory identity, and revokes", () => {
    const root = fixture();
    const homeDir = join(root, "home");
    mkdirSync(homeDir, { recursive: true });
    const configDir = join(root, "config", "peekfeed");
    const transcripts = join(root, "brain");
    mkdirSync(transcripts);
    const store = new DirectoryConsentStore({ configDir, homeDir });

    expect(store.list()).toEqual([]);
    const grant = store.grant("antigravity", transcripts);
    const { dev, ino } = lstatSync(transcripts);
    expect(grant).toMatchObject({ agent: "antigravity", realpath: transcripts, dev, ino });
    expect(lstatSync(configDir).mode & 0o777).toBe(0o700);
    expect(lstatSync(join(configDir, "consents.json")).mode & 0o777).toBe(0o600);
    expect(store.grant("antigravity", transcripts)).toEqual(grant);
    expect(new DirectoryConsentStore({ configDir, homeDir }).list()).toEqual([grant]);
    expect(store.hasValidConsent("antigravity", transcripts)).toBe(true);

    renameSync(transcripts, join(root, "old-brain"));
    mkdirSync(transcripts);
    expect(store.hasValidConsent("antigravity", transcripts)).toBe(false);
    const replacement = store.grant("antigravity", transcripts);
    expect(replacement.id).not.toBe(grant.id);
    expect(store.list()).toEqual([replacement]);
    expect(store.revoke(grant.id)).toBeUndefined();
    expect(store.revoke(replacement.id)).toEqual(replacement);
    expect(new DirectoryConsentStore({ configDir, homeDir }).list()).toEqual([]);
    expect(store.hasValidConsent("antigravity", transcripts)).toBe(false);
  });

  test("rejects non-object constructor arguments instead of falling back to the default config dir", () => {
    const root = fixture();
    const consentFile = join(root, "consents.json");
    expect(() => new DirectoryConsentStore(consentFile as never)).toThrow(TypeError);
    expect(() => new DirectoryConsentStore(null as never)).toThrow(TypeError);
    expect(() => new DirectoryConsentStore(["config"] as never)).toThrow(TypeError);
  });

  test("refuses symlinked grant directories, config directories, and consent files", () => {
    const root = fixture();
    const homeDir = join(root, "home");
    mkdirSync(homeDir, { recursive: true });
    const target = join(root, "target");
    const link = join(root, "link");
    mkdirSync(target);
    symlinkSync(target, link, "dir");

    expect(() => new DirectoryConsentStore({ configDir: link, homeDir }).grant("antigravity", target)).toThrow(/symlink/);
    expect(() => new DirectoryConsentStore({ configDir: join(link, "config"), homeDir }).list()).toThrow(/symlink/);

    const configDir = join(root, "config");
    mkdirSync(configDir, { mode: 0o700 });
    const store = new DirectoryConsentStore({ configDir, homeDir });
    store.grant("antigravity", target);
    expect(() => store.grant("antigravity", link)).toThrow(/symlink/);
    expect(() => store.grant("antigravity", link + "/")).toThrow(/symlink/);
    expect(store.hasValidConsent("antigravity", link)).toBe(false);

    const storeFile = join(configDir, "consents.json");
    const targetFile = join(root, "consents-original.json");
    renameSync(storeFile, targetFile);
    symlinkSync(targetFile, storeFile, "file");
    expect(() => store.list()).toThrow(/symlink/);
    expect(() => store.grant("antigravity", target)).toThrow(/symlink/);
    expect(store.hasValidConsent("antigravity", target)).toBe(false);
    expect(lstatSync(storeFile).isSymbolicLink()).toBe(true);
  });

  test("serializes concurrent cross-process grant and revoke so revoked consent is never restored", async () => {
    const root = fixture();
    const configDir = join(root, "config", "peekfeed");
    const dirA = join(root, "brain-a");
    const dirB = join(root, "brain-b");
    const dirC = join(root, "brain-c");
    mkdirSync(dirA);
    mkdirSync(dirB);
    mkdirSync(dirC);

    const store = new DirectoryConsentStore({ configDir });
    const consentsModuleUrl = Bun.pathToFileURL(resolve(import.meta.dir, "../src/adapters/consents.ts")).href;

    // 1. Deterministic overlap: hold the consent lock in a child process while it revokes dirA,
    //    and invoke grant(dirB) from this process while the lock is held. grant(dirB) must wait
    //    for the lock, re-read the updated store inside the lock, and never restore dirA.
    const grantA = store.grant("antigravity", dirA);
    const readyFile = join(root, "holder-ready");
    const holderScript = `
      import { openSync, writeFileSync, closeSync, constants, unlinkSync, chmodSync } from "node:fs";
      import { join } from "node:path";
      const [configDir, readyFile, revokeId] = process.argv.slice(1);
      const lockPath = join(configDir, ".consents.lock");
      const fd = openSync(lockPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
      writeFileSync(fd, JSON.stringify({ pid: process.pid, owner: "synthetic-holder", createdAt: Date.now() }) + "\\n");
      closeSync(fd);
      chmodSync(lockPath, 0o600);
      writeFileSync(readyFile, "ready");
      await Bun.sleep(100);
      // Simulate the holder revoking grantA before releasing its lock.
      const storePath = join(configDir, "consents.json");
      const grants = JSON.parse(await Bun.file(storePath).text()).filter((g) => g.id !== revokeId);
      writeFileSync(storePath, JSON.stringify(grants) + "\\n");
      chmodSync(storePath, 0o600);
      unlinkSync(lockPath);
    `;
    const holder = Bun.spawn([process.execPath, "-e", holderScript, configDir, readyFile, grantA.id], {
      stdout: "pipe",
      stderr: "pipe",
    });
    const waitDeadline = Date.now() + 3_000;
    while (!existsSync(readyFile) && Date.now() < waitDeadline) {
      await Bun.sleep(5);
    }
    expect(existsSync(readyFile)).toBe(true);

    const grantB = store.grant("antigravity", dirB);
    const holderExit = await holder.exited;
    expect(holderExit).toBe(0);
    expect(store.hasValidConsent("antigravity", dirA)).toBe(false);
    expect(store.hasValidConsent("antigravity", dirB)).toBe(true);
    expect(store.list().map((entry) => entry.id)).toEqual([grantB.id]);

    // 2. Repeated overlapping multi-process grant + revoke + grant races.
    const workerScript = `
      import { DirectoryConsentStore } from ${JSON.stringify(consentsModuleUrl)};
      const [mode, configDir, arg] = process.argv.slice(1);
      const store = new DirectoryConsentStore({ configDir, lockTimeoutMs: 5000 });
      if (mode === "grant") {
        store.grant("antigravity", arg);
      } else if (mode === "revoke") {
        store.revoke(arg);
      }
    `;
    for (let round = 0; round < 6; round += 1) {
      const freshA = store.grant("antigravity", dirA);
      store.revoke(grantB.id);
      for (const entry of store.list()) {
        if (entry.realpath !== dirA) store.revoke(entry.id);
      }
      expect(store.list().map((entry) => entry.realpath)).toEqual([dirA]);

      const revokeProc = Bun.spawn([process.execPath, "-e", workerScript, "revoke", configDir, freshA.id], {
        stdout: "pipe",
        stderr: "pipe",
      });
      const grantBProc = Bun.spawn([process.execPath, "-e", workerScript, "grant", configDir, dirB], {
        stdout: "pipe",
        stderr: "pipe",
      });
      const grantCProc = Bun.spawn([process.execPath, "-e", workerScript, "grant", configDir, dirC], {
        stdout: "pipe",
        stderr: "pipe",
      });
      const [rcRevoke, rcGrantB, rcGrantC] = await Promise.all([
        revokeProc.exited,
        grantBProc.exited,
        grantCProc.exited,
      ]);
      expect([rcRevoke, rcGrantB, rcGrantC]).toEqual([0, 0, 0]);
      const finalPaths = store.list().map((entry) => entry.realpath).sort();
      expect(finalPaths).toEqual([dirB, dirC].sort());
      expect(store.hasValidConsent("antigravity", dirA)).toBe(false);
      expect(store.hasValidConsent("antigravity", dirB)).toBe(true);
      expect(store.hasValidConsent("antigravity", dirC)).toBe(true);
    }

    // Lock and staging files must be cleaned up cleanly.
    expect(readdirSync(configDir).filter((name) => name.includes(".lock") || name.includes("stage"))).toEqual([]);
  });

  test("recovers stale dead-PID and expired corrupt locks while failing closed on symlinks and live contention", async () => {
    const root = fixture();
    const configDir = join(root, "config");
    const targetA = join(root, "target-a");
    const targetB = join(root, "target-b");
    mkdirSync(configDir, { mode: 0o700 });
    mkdirSync(targetA);
    mkdirSync(targetB);

    const lockPath = join(configDir, ".consents.lock");
    const store = new DirectoryConsentStore({ configDir, lockTimeoutMs: 2_000, staleLockMs: 50 });

    // 1. Dead-PID stale lock is recovered safely without leaving reclaim artifacts behind.
    const exitedChild = Bun.spawn([process.execPath, "-e", "process.exit(0)"]);
    const deadPid = exitedChild.pid;
    await exitedChild.exited;
    const localNs = getCurrentProcessNamespaceIdentity();
    writeFileSync(
      lockPath,
      JSON.stringify({
        pid: deadPid,
        token: "dead-owner",
        createdAt: Date.now() - 10_000,
        ...(localNs ? { bootId: localNs.bootId, pidNs: localNs.pidNs, ...(localNs.hostId ? { hostId: localNs.hostId } : {}) } : {}),
      }) + "\n",
    );
    chmodSync(lockPath, 0o600);

    const grantA = store.grant("antigravity", targetA);
    expect(store.hasValidConsent("antigravity", targetA)).toBe(true);
    expect(existsSync(lockPath)).toBe(false);
    expect(readdirSync(configDir).filter((name) => name.includes("reclaim"))).toEqual([]);

    // 2. Corrupt expired lock (empty file older than staleLockMs) is recovered cleanly.
    writeFileSync(lockPath, "");
    chmodSync(lockPath, 0o600);
    const expired = new Date(Date.now() - 5_000);
    utimesSync(lockPath, expired, expired);

    const grantB = store.grant("antigravity", targetB);
    expect(store.list().map((entry) => entry.id).sort()).toEqual([grantA.id, grantB.id].sort());
    expect(existsSync(lockPath)).toBe(false);

    // 3. Live-PID lock causes bounded wait timeout without stealing or unlinking the live lock.
    writeFileSync(
      lockPath,
      JSON.stringify({
        pid: process.pid,
        token: "live-holder",
        createdAt: Date.now(),
        ...(localNs ? { bootId: localNs.bootId, pidNs: localNs.pidNs, ...(localNs.hostId ? { hostId: localNs.hostId } : {}) } : {}),
      }) + "\n",
    );
    chmodSync(lockPath, 0o600);
    const shortTimeoutStore = new DirectoryConsentStore({ configDir, lockTimeoutMs: 40, staleLockMs: 50 });
    expect(() => shortTimeoutStore.revoke(grantA.id)).toThrow(/Timed out (?:waiting for|acquiring) consent store lock/);
    expect(existsSync(lockPath)).toBe(true);
    rmSync(lockPath);

    // 4. Pre-planted symlink at .consents.lock fails closed and is never followed or unlinked.
    const decoy = join(root, "lock-decoy");
    writeFileSync(decoy, "decoy");
    symlinkSync(decoy, lockPath, "file");
    expect(() => store.grant("antigravity", targetA)).toThrow(/symlink/);
    expect(() => store.revoke(grantA.id)).toThrow(/symlink/);
    expect(lstatSync(lockPath).isSymbolicLink()).toBe(true);
  });

  test("fails closed without empty-file fallback when hardlink publication is unavailable", () => {
    const root = fixture();
    const configDir = join(root, "config");
    const targetA = join(root, "target-a");
    const targetB = join(root, "target-b");
    mkdirSync(configDir, { mode: 0o700 });
    mkdirSync(targetA);
    mkdirSync(targetB);

    const healthyStore = new DirectoryConsentStore({ configDir });
    const grantA = healthyStore.grant("antigravity", targetA);

    for (const code of ["EPERM", "EXDEV", "ENOTSUP", "ENOSYS"] as const) {
      const noHardlinkStore = new DirectoryConsentStore({
        configDir,
        linkLockFile: () => {
          const err = Object.assign(new Error(`Simulated ${code}`), { code });
          throw err;
        },
      });
      expect(() => noHardlinkStore.grant("antigravity", targetB)).toThrow(
        new RegExp(`atomic hardlink support \\(${code}\\)`),
      );
      expect(() => noHardlinkStore.revoke(grantA.id)).toThrow(
        new RegExp(`atomic hardlink support \\(${code}\\)`),
      );
      // Must leave neither an empty .consents.lock nor any staging temp file behind.
      expect(existsSync(join(configDir, ".consents.lock"))).toBe(false);
      expect(readdirSync(configDir).filter((name) => name.includes("stage") || name.includes(".lock"))).toEqual([]);
    }

    // Original consent remains completely intact.
    expect(healthyStore.list().map((entry) => entry.id)).toEqual([grantA.id]);
  });

  test("reclamation re-verifies lock contents and owner before unlinking the same inode", () => {
    const root = fixture();
    const configDir = join(root, "config");
    const targetA = join(root, "target-a");
    mkdirSync(configDir, { mode: 0o700 });
    mkdirSync(targetA);

    const lockPath = join(configDir, ".consents.lock");
    const baseStore = new DirectoryConsentStore({ configDir });
    const grantA = baseStore.grant("antigravity", targetA);

    // Plant an expired empty lock file; simulate an external writer populating valid live owner
    // metadata into that exact same inode right as reclaim acquires its coordinator lock.
    writeFileSync(lockPath, "");
    chmodSync(lockPath, 0o600);
    const expired = new Date(Date.now() - 10_000);
    utimesSync(lockPath, expired, expired);

    const incarnation: LockIncarnationReader = {
      getBootId: () => "boot-same-1",
      getProcessStartTicks: () => "123456",
      isProcessAlive: () => true,
      now: () => Date.now(),
    };
    let mutatedInPlace = false;
    const racingStore = new DirectoryConsentStore({
      configDir,
      lockTimeoutMs: 40,
      staleLockMs: 50,
      getProcessNamespace: () => ({ bootId: "boot-same-1", pidNs: "pid:[4026531001]" }),
      incarnationReader: incarnation,
      linkLockFile: (src, dst) => {
        linkSync(src, dst);
        if (!mutatedInPlace && dst.includes(".consents.lock.reclaim.")) {
          mutatedInPlace = true;
          // Mutate the exact same inode in-place with live owner metadata before reclaim re-checks.
          writeFileSync(
            lockPath,
            JSON.stringify({
              pid: process.pid,
              bootId: "boot-same-1",
              pidNs: "pid:[4026531001]",
              processStartTicks: "123456",
              acquiredAtMs: Date.now(),
              token: "resumed-live-writer",
            }) + "\n",
          );
          chmodSync(lockPath, 0o600);
        }
      },
    });

    expect(() => racingStore.revoke(grantA.id)).toThrow(/Timed out (?:waiting for|acquiring) consent store lock/);
    expect(mutatedInPlace).toBe(true);
    // The live writer's lock file MUST NOT have been unlinked!
    expect(existsSync(lockPath)).toBe(true);
    expect(JSON.parse(readFileSync(lockPath, "utf8"))).toMatchObject({
      token: "resumed-live-writer",
    });
    expect(baseStore.hasValidConsent("antigravity", targetA)).toBe(true);
  });

  test("binds lock ownership to process incarnation (bootId + processStartTicks) and reclaims reused PIDs while blocking on live owners", () => {
    const root = fixture();
    const configDir = join(root, "config");
    const targetA = join(root, "target-a");
    const targetB = join(root, "target-b");
    mkdirSync(configDir, { mode: 0o700 });
    mkdirSync(targetA);
    mkdirSync(targetB);

    // Verify /proc/<pid>/stat parser handles comm names containing spaces and closing parentheses.
    const syntheticStat =
      "4242 (agent (worker) v2) S 1 4242 4242 0 -1 4194304 100 0 0 0 10 5 0 0 20 0 4 0 987654321 12345678 500 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0";
    expect(parseLinuxProcStatStartTicks(syntheticStat)).toBe("987654321");
    expect(parseLinuxProcStatStartTicks("invalid stat without parens")).toBeUndefined();

    // Verify actual published lock metadata contains { pid, bootId, processStartTicks, acquiredAtMs, token }.
    let capturedPublishedLock: Record<string, unknown> | undefined;
    const captureStore = new DirectoryConsentStore({
      configDir,
      linkLockFile: (src, dst) => {
        linkSync(src, dst);
        if (dst.endsWith(".consents.lock")) {
          capturedPublishedLock = JSON.parse(readFileSync(dst, "utf8")) as Record<string, unknown>;
        }
      },
    });
    const grantA = captureStore.grant("antigravity", targetA);
    expect(capturedPublishedLock).toBeDefined();
    expect(capturedPublishedLock?.pid).toBe(process.pid);
    expect(typeof capturedPublishedLock?.token).toBe("string");
    expect((capturedPublishedLock?.token as string).length).toBeGreaterThanOrEqual(16);
    expect(typeof capturedPublishedLock?.acquiredAtMs).toBe("number");
    if (process.platform === "linux") {
      expect(typeof capturedPublishedLock?.bootId).toBe("string");
      expect((capturedPublishedLock?.bootId as string).length).toBeGreaterThan(0);
      expect(typeof capturedPublishedLock?.processStartTicks).toBe("string");
      expect(capturedPublishedLock?.processStartTicks).toMatch(/^\d+$/);
    }

    const lockPath = join(configDir, ".consents.lock");

    // 1. Reused PID (same live PID, same bootId + pidNs, DIFFERENT processStartTicks) -> immediately stale; revoke succeeds!
    writeFileSync(
      lockPath,
      JSON.stringify({
        pid: process.pid,
        bootId: "boot-host-1",
        pidNs: "pid:[4026531001]",
        processStartTicks: "111111",
        acquiredAtMs: Date.now(),
        token: "crashed-old-owner",
      }) + "\n",
    );
    chmodSync(lockPath, 0o600);
    const reusedPidStore = new DirectoryConsentStore({
      configDir,
      lockTimeoutMs: 500,
      getProcessNamespace: () => ({ bootId: "boot-host-1", pidNs: "pid:[4026531001]" }),
      incarnationReader: {
        getBootId: () => "boot-host-1",
        getProcessStartTicks: () => "222222", // different start ticks -> reused PID!
        isProcessAlive: () => true,
      },
    });
    expect(reusedPidStore.revoke(grantA.id)?.id).toBe(grantA.id);
    expect(reusedPidStore.hasValidConsent("antigravity", targetA)).toBe(false);
    expect(existsSync(lockPath)).toBe(false);

    // 2. Cross-boot lock (DIFFERENT bootId) -> fail closed (undetermined) so cloned VMs sharing storage never clobber live writers.
    const grantB = captureStore.grant("antigravity", targetB);
    writeFileSync(
      lockPath,
      JSON.stringify({
        pid: process.pid,
        bootId: "boot-before-reboot",
        pidNs: "pid:[4026531001]",
        processStartTicks: "333333",
        acquiredAtMs: Date.now(),
        token: "pre-reboot-owner",
      }) + "\n",
    );
    chmodSync(lockPath, 0o600);
    const postRebootStore = new DirectoryConsentStore({
      configDir,
      lockTimeoutMs: 40,
      getProcessNamespace: () => ({ bootId: "boot-after-reboot", pidNs: "pid:[4026531001]" }),
      incarnationReader: {
        getBootId: () => "boot-after-reboot",
        getProcessStartTicks: () => "333333",
        isProcessAlive: () => true,
      },
    });
    expect(() => postRebootStore.revoke(grantB.id)).toThrow(/Timed out (?:waiting for|acquiring) consent store lock/);
    expect(existsSync(lockPath)).toBe(true);
    rmSync(lockPath);
    expect(captureStore.revoke(grantB.id)?.id).toBe(grantB.id);

    // 3. Genuinely live owner (matching pid + bootId + pidNs + processStartTicks) -> blocks and times out without stealing!
    const grantLive = captureStore.grant("antigravity", targetA);
    writeFileSync(
      lockPath,
      JSON.stringify({
        pid: process.pid,
        bootId: "boot-live-1",
        pidNs: "pid:[4026531001]",
        processStartTicks: "444444",
        acquiredAtMs: Date.now() - 600_000, // even old lease stays protected when exact incarnation is alive!
        token: "genuinely-live-owner",
      }) + "\n",
    );
    chmodSync(lockPath, 0o600);
    const liveOwnerStore = new DirectoryConsentStore({
      configDir,
      lockTimeoutMs: 40,
      maxLockAgeMs: 100,
      getProcessNamespace: () => ({ bootId: "boot-live-1", pidNs: "pid:[4026531001]" }),
      incarnationReader: {
        getBootId: () => "boot-live-1",
        getProcessStartTicks: () => "444444",
        isProcessAlive: () => true,
      },
    });
    expect(() => liveOwnerStore.revoke(grantLive.id)).toThrow(/Timed out (?:waiting for|acquiring) consent store lock/);
    expect(existsSync(lockPath)).toBe(true);
    expect(captureStore.hasValidConsent("antigravity", targetA)).toBe(true);
    rmSync(lockPath);

    // 4. Unavailable incarnation lookup (non-Linux / lock without start ticks):
    //    keep a live owner's lock until exit so a paused writer can NEVER be reclaimed mid-commit
    //    and silently restore a revoked grant when it resumes renameSync.
    let virtualNow = 1_700_000_000_000;
    let ownerAlive = true;
    const nonLinuxNs = { bootId: "non-linux-boot-1", pidNs: "host-pid-ns" };
    const nonLinuxReader: LockIncarnationReader = {
      getBootId: () => nonLinuxNs.bootId,
      getProcessStartTicks: () => undefined,
      isProcessAlive: () => ownerAlive,
      now: () => virtualNow,
    };
    writeFileSync(
      lockPath,
      JSON.stringify({
        pid: process.pid,
        bootId: nonLinuxNs.bootId,
        pidNs: nonLinuxNs.pidNs,
        acquiredAtMs: virtualNow,
        token: "non-linux-holder",
      }) + "\n",
    );
    chmodSync(lockPath, 0o600);

    const nonLinuxStore = new DirectoryConsentStore({
      configDir,
      lockTimeoutMs: 40,
      maxLockAgeMs: 5_000,
      getProcessNamespace: () => nonLinuxNs,
      incarnationReader: nonLinuxReader,
    });
    expect(() => nonLinuxStore.revoke(grantLive.id)).toThrow(/Timed out (?:waiting for|acquiring) consent store lock/);
    expect(existsSync(lockPath)).toBe(true);

    // Even well past maxLockAgeMs, a live owner PID MUST NOT be reclaimed.
    virtualNow += 600_000;
    expect(() => nonLinuxStore.revoke(grantLive.id)).toThrow(/Timed out (?:waiting for|acquiring) consent store lock/);
    expect(existsSync(lockPath)).toBe(true);
    expect(captureStore.hasValidConsent("antigravity", targetA)).toBe(true);

    // Once the non-Linux owner PID actually exits, reclamation succeeds immediately.
    ownerAlive = false;
    expect(nonLinuxStore.revoke(grantLive.id)?.id).toBe(grantLive.id);
    expect(captureStore.hasValidConsent("antigravity", targetA)).toBe(false);
    expect(existsSync(lockPath)).toBe(false);

    // 5. Paused-writer scenario: Writer A acquires the lock without start ticks, reads the store
    //    containing grantX, pauses after its pre-write lock verification (right before renameSync)
    //    while virtualNow advances far past maxLockAgeMs. Writer B must NOT steal the lock and
    //    revoke grantX mid-pause (which Writer A's subsequent renameSync would otherwise restore).
    ownerAlive = true;
    const grantX = captureStore.grant("antigravity", targetA);
    let pauseHookRan = false;
    const pausedWriterA = new DirectoryConsentStore({
      configDir,
      lockTimeoutMs: 500,
      maxLockAgeMs: 500,
      getProcessNamespace: () => nonLinuxNs,
      incarnationReader: nonLinuxReader,
      beforeCommit: () => {
        pauseHookRan = true;
        // Advance clock far past maxLockAgeMs while Writer A is suspended right before renameSync.
        virtualNow += 60_000;
        const writerB = new DirectoryConsentStore({
          configDir,
          lockTimeoutMs: 40,
          maxLockAgeMs: 500,
          getProcessNamespace: () => nonLinuxNs,
          incarnationReader: nonLinuxReader,
        });
        expect(() => writerB.revoke(grantX.id)).toThrow(/Timed out (?:waiting for|acquiring) consent store lock/);
        expect(existsSync(lockPath)).toBe(true);
      },
    });
    const grantY = pausedWriterA.grant("antigravity", targetB);
    expect(pauseHookRan).toBe(true);
    expect(captureStore.hasValidConsent("antigravity", targetA)).toBe(true);
    expect(captureStore.hasValidConsent("antigravity", targetB)).toBe(true);

    // After Writer A finishes and releases its lock, Writer B revokes grantX cleanly and permanently.
    const writerBAfter = new DirectoryConsentStore({
      configDir,
      lockTimeoutMs: 500,
      maxLockAgeMs: 500,
      incarnationReader: nonLinuxReader,
    });
    expect(writerBAfter.revoke(grantX.id)?.id).toBe(grantX.id);
    expect(captureStore.hasValidConsent("antigravity", targetA)).toBe(false);
    expect(captureStore.hasValidConsent("antigravity", targetB)).toBe(true);
    expect(captureStore.list().map((entry) => entry.id)).toEqual([grantY.id]);
    expect(existsSync(lockPath)).toBe(false);
  });

  test("preserves live owner lock when /proc/<pid>/stat returns EACCES or EPERM, and reclaims only on ENOENT/ESRCH", () => {
    const root = fixture();
    const configDir = join(root, "config");
    const targetA = join(root, "target-a");
    mkdirSync(configDir, { mode: 0o700 });
    mkdirSync(targetA);

    // 1. Direct unit checks on readLinuxProcessStartTicks error classification.
    const errno = (code: string) => Object.assign(new Error(`Simulated ${code}`), { code });
    expect(
      readLinuxProcessStartTicks(1234, {
        platform: "linux",
        readFile: () => {
          throw errno("EACCES");
        },
        pathExists: () => true,
      }),
    ).toBeUndefined();
    expect(
      readLinuxProcessStartTicks(1234, {
        platform: "linux",
        readFile: () => {
          throw errno("EPERM");
        },
        pathExists: () => true,
      }),
    ).toBeUndefined();
    expect(
      readLinuxProcessStartTicks(1234, {
        platform: "linux",
        readFile: () => {
          throw errno("ENOENT");
        },
        pathExists: () => true,
      }),
    ).toBeNull();
    expect(
      readLinuxProcessStartTicks(1234, {
        platform: "linux",
        readFile: () => {
          throw errno("ESRCH");
        },
        pathExists: () => true,
      }),
    ).toBeNull();
    expect(
      readLinuxProcessStartTicks(1234, {
        platform: "linux",
        readFile: () => {
          throw errno("ENOENT");
        },
        pathExists: () => false,
      }),
    ).toBeUndefined();
    expect(
      readLinuxProcessStartTicks(1234, {
        platform: "darwin",
        readFile: () => "1234 (proc) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 0 0 1 0 9999 0 0",
        pathExists: () => true,
      }),
    ).toBeUndefined();

    // 2. End-to-end DirectoryConsentStore: EACCES/EPERM reading /proc/<pid>/stat MUST NOT reclaim
    //    a live owner's lock; ENOENT/ESRCH with procfs mounted DOES reclaim it.
    const baseStore = new DirectoryConsentStore({ configDir });
    const grantA = baseStore.grant("antigravity", targetA);
    const lockPath = join(configDir, ".consents.lock");

    const permNs = { bootId: "boot-perm-1", pidNs: "pid:[4026531001]" };
    const plantLiveLock = () => {
      writeFileSync(
        lockPath,
        JSON.stringify({
          pid: process.pid,
          bootId: permNs.bootId,
          pidNs: permNs.pidNs,
          processStartTicks: "555555",
          acquiredAtMs: Date.now() - 600_000,
          token: "live-perm-holder",
        }) + "\n",
      );
      chmodSync(lockPath, 0o600);
    };

    for (const code of ["EACCES", "EPERM"] as const) {
      plantLiveLock();
      const restrictedReader: LockIncarnationReader = {
        getBootId: () => permNs.bootId,
        getProcessStartTicks: (pid) =>
          readLinuxProcessStartTicks(pid, {
            platform: "linux",
            readFile: () => {
              throw errno(code);
            },
            pathExists: () => true,
          }),
        isProcessAlive: () => true,
      };
      const store = new DirectoryConsentStore({
        configDir,
        lockTimeoutMs: 40,
        getProcessNamespace: () => permNs,
        incarnationReader: restrictedReader,
      });
      expect(() => store.revoke(grantA.id)).toThrow(/Timed out (?:waiting for|acquiring) consent store lock/);
      expect(existsSync(lockPath)).toBe(true);
      expect(baseStore.hasValidConsent("antigravity", targetA)).toBe(true);
      rmSync(lockPath);
    }

    for (const code of ["ENOENT", "ESRCH"] as const) {
      const currentGrant = baseStore.grant("antigravity", targetA);
      plantLiveLock();
      const goneReader: LockIncarnationReader = {
        getBootId: () => permNs.bootId,
        getProcessStartTicks: (pid) =>
          readLinuxProcessStartTicks(pid, {
            platform: "linux",
            readFile: () => {
              throw errno(code);
            },
            pathExists: () => true,
          }),
        isProcessAlive: () => true,
      };
      const store = new DirectoryConsentStore({
        configDir,
        lockTimeoutMs: 500,
        getProcessNamespace: () => permNs,
        incarnationReader: goneReader,
      });
      expect(store.revoke(currentGrant.id)?.id).toBe(currentGrant.id);
      expect(baseStore.hasValidConsent("antigravity", targetA)).toBe(false);
      expect(existsSync(lockPath)).toBe(false);
    }
  });

  test("treats legacy unsafe numeric inode entries as unauthorized without bricking unrelated grants, revocation, or re-grant", () => {
    const root = fixture();
    const configDir = join(root, "config");
    const legacyInoDir = join(root, "legacy-ino");
    const legacyDevDir = join(root, "legacy-dev");
    const validDir = join(root, "valid-dir");
    const extraDir = join(root, "extra-dir");
    mkdirSync(configDir, { mode: 0o700 });
    mkdirSync(legacyInoDir);
    mkdirSync(legacyDevDir);
    mkdirSync(validDir);
    mkdirSync(extraDir);

    const store = new DirectoryConsentStore({ configDir });
    const validGrant = store.grant("antigravity", validDir);
    const storeFile = join(configDir, "consents.json");

    const unsafeNumA = Number(9007199254740992n); // 2^53 (unsafe JS number)
    const unsafeNumB = Number(9007199254740993n); // rounds to 2^53 (ambiguous!)
    writeFileSync(
      storeFile,
      JSON.stringify([
        {
          id: "legacy-unsafe-ino",
          agent: "antigravity",
          realpath: legacyInoDir,
          dev: 1,
          ino: unsafeNumB,
          grantedAt: 1_700_000_000_000,
        },
        {
          id: "legacy-unsafe-dev",
          agent: "antigravity",
          realpath: legacyDevDir,
          dev: unsafeNumA,
          ino: 42,
          grantedAt: 1_700_000_000_001,
        },
        validGrant,
      ]) + "\n",
    );
    chmodSync(storeFile, 0o600);

    // 1. Legacy unsafe entries are treated as unauthorized and omitted from list(), while valid entries remain intact.
    expect(store.list()).toEqual([validGrant]);
    expect(store.hasValidConsent("antigravity", legacyInoDir)).toBe(false);
    expect(store.hasValidConsent("antigravity", legacyDevDir)).toBe(false);
    expect(store.hasValidConsent("antigravity", validDir)).toBe(true);

    // 2. Explicit revocation of a legacy unsafe entry removes it cleanly before any other write prunes it.
    const revokedLegacy = store.revoke("legacy-unsafe-dev");
    expect(revokedLegacy?.id).toBe("legacy-unsafe-dev");
    expect(store.revoke("legacy-unsafe-dev")).toBeUndefined();
    const rawAfterLegacyRevoke = JSON.parse(readFileSync(storeFile, "utf8")) as Array<{ id: string }>;
    expect(rawAfterLegacyRevoke.map((entry) => entry.id)).not.toContain("legacy-unsafe-dev");

    // 3. Granting and revoking unrelated valid directories still works normally.
    const extraGrant = store.grant("antigravity", extraDir);
    expect(store.hasValidConsent("antigravity", extraDir)).toBe(true);
    expect(store.list().map((g) => g.id).sort()).toEqual([validGrant.id, extraGrant.id].sort());
    expect(store.revoke(validGrant.id)?.id).toBe(validGrant.id);
    expect(store.hasValidConsent("antigravity", validDir)).toBe(false);
    expect(store.list().map((g) => g.id)).toEqual([extraGrant.id]);

    // 4. Re-granting the legacy directory replaces the unsafe entry with a lossless identity.
    const renewedGrant = store.grant("antigravity", legacyInoDir);
    expect(renewedGrant.id).not.toBe("legacy-unsafe-ino");
    expect(store.hasValidConsent("antigravity", legacyInoDir)).toBe(true);
    expect(store.list().map((g) => g.id).sort()).toEqual([extraGrant.id, renewedGrant.id].sort());
    const rawAfterRenew = JSON.parse(readFileSync(storeFile, "utf8")) as Array<{ id: string }>;
    expect(rawAfterRenew.map((entry) => entry.id)).not.toContain("legacy-unsafe-ino");

    // 5. Genuinely corrupt entries (negative numbers, fractional numbers, non-numeric strings) still fail closed.
    for (const badIno of [-1, 1.5, "not-an-inode", null]) {
      writeFileSync(
        storeFile,
        JSON.stringify([
          {
            id: "corrupt-entry",
            agent: "antigravity",
            realpath: validDir,
            dev: 1,
            ino: badIno,
            grantedAt: 1_700_000_000_000,
          },
        ]) + "\n",
      );
      chmodSync(storeFile, 0o600);
      expect(() => store.list()).toThrow("Invalid consent store");
    }
  });

  test("never probes the process real home directory when a synthetic fixture homeDir is supplied", () => {
    const root = fixture();
    const homeDir = join(root, "home");
    mkdirSync(homeDir, { recursive: true });
    const configDir = join(root, "config", "peekfeed");
    const brain = join(root, "brain");
    mkdirSync(brain);

    const processHome = homedir();
    const agentDirs = [".claude", ".codex", ".gemini", ".antigravity", ".t3"];
    const probed: string[] = [];
    const realLstat = fs.lstatSync;
    const realRealpathNative = fs.realpathSync.native;
    const lstatSpy = spyOn(fs, "lstatSync").mockImplementation((path, ...rest) => {
      probed.push(String(path));
      return realLstat(path, ...(rest as [fs.StatSyncOptions?]));
    });
    const realpathSpy = spyOn(fs.realpathSync, "native").mockImplementation((path, ...rest) => {
      probed.push(String(path));
      return realRealpathNative(path, ...(rest as [fs.EncodingOption?]));
    });

    try {
      const store = new DirectoryConsentStore({ configDir, homeDir });
      const grant = store.grant("antigravity", brain);
      expect(store.list()).toEqual([grant]);
      expect(store.revoke(grant.id)).toEqual(grant);
    } finally {
      lstatSpy.mockRestore();
      realpathSpy.mockRestore();
    }

    for (const name of agentDirs) {
      expect(probed).toContain(join(homeDir, name));
      if (processHome !== homeDir) {
        expect(probed).not.toContain(join(processHome, name));
      }
    }
  });
});

describe("workspace drift", () => {
  test("allows valid paths and checks every structured path before emitting an event", () => {
    const root = fixture();
    const workspace = join(root, "repo");
    const outside = join(root, "repo-other");
    mkdirSync(workspace);
    mkdirSync(join(outside, "nested"), { recursive: true });
    const file = join(workspace, "index.ts");
    writeFileSync(file, "");
    const escape = join(workspace, "escape");
    symlinkSync(join(outside, "nested"), escape, "dir");
    symlinkSync(join(outside, "missing-target"), join(workspace, "dangling"), "dir");

    for (const path of ["index.ts", file, join(workspace, "deleted", "index.ts")]) {
      expect(verifyEventWorkspaceContainment(fileChange(path), workspace)).toEqual({ allowed: true });
    }
    for (const path of [
      "../repo-other/index.ts", "../repo/index.ts", outside, join(outside, "deleted", "index.ts"),
      "escape/index.ts", escape, "escape/../index.ts", "dangling/new.ts",
    ]) {
      expect(verifyEventWorkspaceContainment(fileChange(path), workspace)).toEqual({
        allowed: false, reason: "workspace_drift", offendingPath: path,
      });
    }

    const toolCall: RawAgentEvent = { id: "tool", ts: 0, kind: "tool_call", toolName: "read", summary: "" };
    const contexts = [{ repoPath: outside }, { repoPath: workspace, sourcePath: outside }];
    for (const context of contexts) {
      expect(verifyEventWorkspaceContainment({ ...toolCall, context }, workspace)).toEqual({
        allowed: false, reason: "workspace_drift", offendingPath: outside,
      });
    }
    expect(verifyEventWorkspaceContainment({ ...toolCall, filePath: outside }, workspace).allowed).toBe(false);
    expect(verifyEventWorkspaceContainment({
      id: "child", ts: 0, kind: "subagent_event", title: "Check", childId: "1", parentEventId: "parent",
      status: "done", touchedFiles: ["index.ts", outside],
    }, workspace)).toEqual({ allowed: false, reason: "workspace_drift", offendingPath: outside });
  });
});

describe("Antigravity discovery", () => {
  test("uses all tail paths to find the repo root and detects conflicting roots", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo");
    const foreign = join(root, "foreign");
    const nested = join(workspaceDir, "src", "nested");
    const brain = join(root, "brain");
    mkdirSync(nested, { recursive: true });
    mkdirSync(join(workspaceDir, ".git"));
    mkdirSync(foreign);
    writeFileSync(join(foreign, ".git"), "gitdir: synthetic-worktree\n");
    mkdirSync(brain);
    writeFileSync(join(workspaceDir, ".env"), "DUMMY_SECRET=synthetic-antigravity-root\n");
    const source = join(brain, "agreed.jsonl");
    const oversizedMixed = join(brain, "oversized-mixed-prefix.jsonl");
    const file = join(nested, "index.ts");
    writeFileSync(file, "");
    writeFileSync(source,
      planner({ Path: JSON.stringify(file) }) + planner({ Cwd: nested, Path: join(nested, "deleted.ts") }),
    );
    writeFileSync(oversizedMixed,
      planner({ Cwd: foreign }) + JSON.stringify({ padding: "x".repeat(1024 * 1024) }) + "\n" +
      planner({ Path: JSON.stringify(file) }) + planner({ Cwd: nested, Path: join(nested, "deleted.ts") }),
    );
    writeFileSync(join(brain, "conflict.jsonl"), planner({ Cwd: workspaceDir, Path: join(foreign, "index.ts") }));
    writeFileSync(join(brain, "conflict-across-lines.jsonl"), planner({ Cwd: foreign }) + planner({ Path: file }));

    const consentRoot = fixture();
    const consentHome = join(consentRoot, "home");
    mkdirSync(consentHome, { recursive: true });
    const consentStore = new DirectoryConsentStore({ configDir: join(consentRoot, "config"), homeDir: consentHome });
    const options = { workspaceDir, consentStore, includeDefaultAgentDirs: false, homeDir: consentHome };
    expect(await discoverSessions({ ...options, antigravityBrainDir: brain })).toEqual([]);
    const grant = consentStore.grant("antigravity", brain);
    const sessions = await discoverSessions(options);
    const workspaceStat = lstatSync(workspaceDir, { bigint: true });
    const fileStat = lstatSync(source, { bigint: true });
    expect(sessions).toHaveLength(4);
    const agreedSession = sessions.find((s) => s.sourceLocation === source);
    expect(agreedSession).toMatchObject({
      sourceLocation: source, resolvable: true, matchesWorkspace: true, resolvedWorkspaceDir: workspaceDir,
      dev: formatStatId(fileStat.dev), ino: formatStatId(fileStat.ino),
      wsDev: formatStatId(workspaceStat.dev), wsIno: formatStatId(workspaceStat.ino),
    });
    for (const unverifiedName of ["oversized-mixed-prefix.jsonl", "conflict.jsonl", "conflict-across-lines.jsonl"]) {
      const session = sessions.find((s) => s.sourceLocation === join(brain, unverifiedName));
      expect(session).toMatchObject({ resolvable: false, matchesWorkspace: false });
      expect(session?.resolvedWorkspaceDir).toBeUndefined();
      expect(session?.workspaceHint).toBeUndefined();
    }
    expect(await resolveExplicitSourcePath(source, options)).toEqual(agreedSession!);
    await expect(resolveExplicitSourcePath(oversizedMixed, options)).rejects.toThrow(/verify.*workspace/i);
    await expect(resolveExplicitSourcePath(join(brain, "conflict.jsonl"), options)).rejects.toThrow(/verify.*workspace/i);
    consentStore.revoke(grant.id);
    expect(await discoverSessions(options)).toEqual([]);
    await expect(resolveExplicitSourcePath(source, options)).rejects.toThrow(/consent/i);
  });

  test("without Git requires at least one absolute path and canonical containment of every path", async () => {
    // Establish a deterministic Git-root search boundary inside the synthetic fixture so host
    // filesystem state (such as /tmp/.git) cannot influence ancestor traversal.
    const outer = fixture(tmpdir());
    mkdirSync(join(outer, ".git"));
    const root = join(outer, "sandbox");
    const workspaceDir = join(root, "repo");
    const foreign = join(root, "foreign");
    const brain = join(root, "brain");
    mkdirSync(workspaceDir, { recursive: true });
    mkdirSync(foreign);
    mkdirSync(brain);
    symlinkSync(foreign, join(workspaceDir, "escape"), "dir");
    const consentRoot = fixture();
    const consentHome = join(consentRoot, "home");
    mkdirSync(consentHome, { recursive: true });
    const consentStore = new DirectoryConsentStore({ configDir: join(consentRoot, "config"), homeDir: consentHome });
    consentStore.grant("antigravity", brain);

    const records = {
      "inside.jsonl": planner({ Cwd: workspaceDir, Path: join(workspaceDir, "new.ts") }),
      "empty.jsonl": planner({ Path: "relative.ts" }),
      "outside.jsonl": planner({ Cwd: workspaceDir }, { Cwd: foreign }),
      "symlink.jsonl": planner({ Path: join(workspaceDir, "escape", "new.ts") }),
    };
    for (const [file, record] of Object.entries(records)) writeFileSync(join(brain, file), record);
    const sessions = await discoverSessions({
      workspaceDir,
      consentStore,
      includeDefaultAgentDirs: false,
      homeDir: root,
    });
    expect(sessions).toHaveLength(4);
    expect(sessions[0]).toMatchObject({ sessionId: "inside", resolvedWorkspaceDir: workspaceDir, resolvable: true });
    for (const session of sessions.slice(1)) {
      expect(session.resolvable).toBe(false);
      expect(session.resolvedWorkspaceDir).toBeUndefined();
    }
  });
});

describe("discovery analysis and pasted sources", () => {
  test("avoids focusing on multiple recent verified workspace sessions", () => {
    const newest: DiscoveredSession = {
      id: "newest", agent: "generic", sessionId: "newest", title: "Newest",
      sourceLocation: "newest.jsonl", updatedAt: 1_000_000, matchesWorkspace: true,
    };
    const other = { ...newest, id: "other", updatedAt: newest.updatedAt - 60_000 };
    const unverified = { ...newest, id: "unverified", resolvable: false, updatedAt: newest.updatedAt + 1 };

    const sessions = [other, unverified, newest];
    expect(analyzeDiscoveredSessions(sessions)).toEqual({
      sessions, ambiguous: true, focusId: null, ambiguousIds: ["newest", "other"], truncated: false,
    });
    expect(analyzeDiscoveredSessions([{ ...other, updatedAt: newest.updatedAt - 600_000 }, newest])).toMatchObject({
      ambiguous: false, focusId: "newest", ambiguousIds: [],
    });
  });

  test("verifies regular in-workspace JSONL files and refuses non-files, symlinks, and unconsented sources", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo");
    mkdirSync(workspaceDir);
    const source = join(workspaceDir, "stream.jsonl");
    const falseFile = join(workspaceDir, "directory.jsonl");
    const outside = join(root, "outside.jsonl");
    const link = join(workspaceDir, "link.jsonl");
    const options = { workspaceDir, homeDir: root };
    writeFileSync(source, JSON.stringify(fileChange("index.ts")) + "\n");
    writeFileSync(outside, "");
    mkdirSync(falseFile);
    symlinkSync(source, link, "file");
    symlinkSync(root, join(workspaceDir, "parent"), "dir");

    expect(await resolveExplicitSourcePath(basename(source), options)).toMatchObject({
      agent: "generic", matchesWorkspace: true, resolvable: true,
      sourceLocation: source, resolvedWorkspaceDir: workspaceDir,
      dev: lstatSync(source).dev, ino: lstatSync(source).ino,
    });
    await expect(resolveExplicitSourcePath(link, options)).rejects.toThrow(/symlink/i);
    await expect(resolveExplicitSourcePath(outside, options)).rejects.toThrow(/outside/i);
    await expect(resolveExplicitSourcePath(falseFile, options)).rejects.toThrow(/regular file/i);
    await expect(resolveExplicitSourcePath(`${workspaceDir}/parent/outside.jsonl`, options)).rejects.toThrow(/symlink/i);
  });

  test("preserves truncation metadata when discoverSessionsWithMeta().sessions is passed directly to pickBestWorkspaceSession and analyzeDiscoveredSessions", async () => {
    const root = fixture();
    const workspaceDir = join(root, "repo");
    const claudeDir = join(root, "claude-projects");
    mkdirSync(workspaceDir, { recursive: true });
    mkdirSync(join(claudeDir, "proj"), { recursive: true });

    const s1 = join(claudeDir, "proj", "s1.jsonl");
    const s2 = join(claudeDir, "proj", "s2.jsonl");
    writeFileSync(s1, JSON.stringify({ type: "user", cwd: workspaceDir, message: { content: "one" } }) + "\n");
    writeFileSync(s2, JSON.stringify({ type: "user", cwd: workspaceDir, message: { content: "two" } }) + "\n");

    const baseOpts = {
      workspaceDir,
      homeDir: root,
      claudeProjectsDir: claudeDir,
      includeDefaultAgentDirs: false,
    };

    // Truncated discovery (limit: 1 with 2 matching sessions).
    const truncatedResult = await discoverSessionsWithMeta({ ...baseOpts, limit: 1 });
    expect(truncatedResult.truncated).toBe(true);
    expect(truncatedResult.sessions).toHaveLength(1);

    // Passing `.sessions` directly without an explicit `{ truncated }` override must stay fail-closed.
    expect(pickBestWorkspaceSession(truncatedResult.sessions)).toBeUndefined();
    const analysis = analyzeDiscoveredSessions(truncatedResult.sessions);
    expect(analysis.truncated).toBe(true);
    expect(analysis.focusId).toBeNull();
    expect(pickBestWorkspaceSession(analysis.sessions)).toBeUndefined();

    // Non-truncated discovery with a single session still selects and focuses normally.
    rmSync(s2);
    const fullResult = await discoverSessionsWithMeta({ ...baseOpts, limit: 10 });
    expect(fullResult.truncated).toBe(false);
    expect(fullResult.sessions).toHaveLength(1);
    expect(pickBestWorkspaceSession(fullResult.sessions)?.sourceLocation).toBe(s1);
    expect(analyzeDiscoveredSessions(fullResult.sessions)).toMatchObject({
      truncated: false,
      ambiguous: false,
      focusId: fullResult.sessions[0]!.id,
    });
  });
});
