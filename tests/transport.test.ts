import { describe, expect, test } from "bun:test";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import type { ChildProcess, spawn } from "node:child_process";
import { SharedStreamSession } from "../src/core/stream.ts";
import { PeekfeedSidecarServer } from "../src/server/http.ts";
import {
  CloudflareTunnelAdapter,
  CommandTunnelAdapter,
  extractTryCloudflareUrl,
} from "../src/transport/index.ts";

function createFakeChild() {
  const proc = new EventEmitter() as ChildProcess;
  const stdout = new PassThrough();
  const stderr = new PassThrough();
  let killedSignal: string | undefined;
  let exitCode: number | null = null;

  Object.defineProperty(proc, "stdout", { value: stdout });
  Object.defineProperty(proc, "stderr", { value: stderr });
  Object.defineProperty(proc, "exitCode", { get: () => exitCode });
  Object.defineProperty(proc, "killed", { get: () => killedSignal !== undefined });
  proc.kill = ((signal?: NodeJS.Signals | number) => {
    killedSignal = String(signal ?? "SIGTERM");
    exitCode = 0;
    queueMicrotask(() => proc.emit("exit", 0, killedSignal));
    return true;
  }) as ChildProcess["kill"];

  return { proc, stdout, stderr, getKilledSignal: () => killedSignal };
}

describe("Pluggable online tunnel transports & remote host-admin lockdown", () => {
  test("CloudflareTunnelAdapter extracts trycloudflare URL from stderr and cleanly terminates process on close", async () => {
    const fake = createFakeChild();
    const spawnStub = (() => {
      setTimeout(() => {
        fake.stderr.write("INF +---------------------------------------------------+\n");
        fake.stderr.write("INF |  https://gentle-breeze-42.trycloudflare.com       |\n");
        fake.stderr.write("INF +---------------------------------------------------+\n");
      }, 15);
      return fake.proc;
    }) as unknown as typeof spawn;

    const adapter = new CloudflareTunnelAdapter({
      binaryPath: "/fake/cloudflared",
      startupTimeoutMs: 2000,
      spawnImpl: spawnStub,
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "s-1" });
    expect(handle.mode).toBe("local_tunnel");
    expect(handle.publicUrl).toBe("https://gentle-breeze-42.trycloudflare.com");

    await handle.close();
    expect(fake.getKilledSignal()).toBe("SIGTERM");
  });

  test("extractTryCloudflareUrl parses Cloudflare Quick Tunnel URLs reliably", () => {
    expect(
      extractTryCloudflareUrl("Your quick tunnel is at https://hello-world-123.trycloudflare.com !"),
    ).toBe("https://hello-world-123.trycloudflare.com");
    expect(extractTryCloudflareUrl("no url here")).toBeUndefined();
  });

  test("CommandTunnelAdapter launches custom tunnel command with {port} substitution", async () => {
    const fake = createFakeChild();
    let seenCommand = "";
    const spawnStub = ((cmd: string) => {
      seenCommand = cmd;
      setTimeout(() => {
        fake.stdout.write("Forwarding https://demo-custom.example.dev -> http://127.0.0.1:4173\n");
      }, 10);
      return fake.proc;
    }) as unknown as typeof spawn;

    const adapter = new CommandTunnelAdapter({
      commandTemplate: "my-tunnel --port {port}",
      startupTimeoutMs: 2000,
      spawnImpl: spawnStub,
    });

    const handle = await adapter.start({ localPort: 4173, streamId: "s-2" });
    expect(seenCommand).toBe("my-tunnel --port 4173");
    expect(handle.publicUrl).toBe("https://demo-custom.example.dev");
    await handle.close();
    expect(fake.getKilledSignal()).toBe("SIGTERM");
  });

  test("Sidecar blocks /host and /api/host/* when request comes through external tunnel proxy headers even with valid hostToken", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "claude" },
      admissionMode: "auto",
    });
    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    const { localUrl } = await sidecar.start();

    try {
      // Local direct access with hostToken succeeds
      const localOk = await fetch(`${localUrl}/api/host/state`, {
        headers: { Authorization: `Bearer ${sidecar.hostToken}` },
      });
      expect(localOk.status).toBe(200);

      // Tunnel-forwarded request (Cloudflare headers) with the exact same valid hostToken MUST be rejected (403)
      const cfBlocked = await fetch(`${localUrl}/api/host/state`, {
        headers: {
          Authorization: `Bearer ${sidecar.hostToken}`,
          "CF-Connecting-IP": "203.0.113.10",
          "X-Forwarded-For": "203.0.113.10",
        },
      });
      expect(cfBlocked.status).toBe(403);

      const cfHostUiBlocked = await fetch(
        `${localUrl}/host?token=${encodeURIComponent(sidecar.hostToken)}`,
        {
          headers: { "CF-Connecting-IP": "203.0.113.10" },
        },
      );
      expect(cfHostUiBlocked.status).toBe(403);

      // Guest endpoints still work cleanly through the tunnel headers
      const guestInfoOk = await fetch(`${localUrl}/api/info`, {
        headers: { "CF-Connecting-IP": "203.0.113.10" },
      });
      expect(guestInfoOk.status).toBe(200);
    } finally {
      await sidecar.close();
    }
  });
});
