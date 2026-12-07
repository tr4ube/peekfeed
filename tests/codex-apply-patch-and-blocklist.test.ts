import { describe, expect, test } from "bun:test";
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CodexCliAdapter, CodexSessionParser } from "../src/adapters/codex.ts";
import {
  OVERFLOW_OFFENDING_PATH,
  verifyEventWorkspaceContainment,
  WorkspaceDriftError,
} from "../src/adapters/drift-guard.ts";
import { SourceLostError } from "../src/adapters/jsonl-tailer.ts";
import type { RawAgentEvent } from "../src/core/model.ts";
import { evaluateScope } from "../src/core/scope.ts";
import { PathSourceBlocklist } from "../src/security/blocklist.ts";
import { RedactionPipeline } from "../src/security/projection.ts";

function feed(parser: CodexSessionParser, ...records: unknown[]): RawAgentEvent[] {
  return records.flatMap((r, i) => parser.parseLine(JSON.stringify(r), 1_000 + i));
}

async function waitFor(
  condition: () => boolean,
  timeoutMs = 2_000,
  pollMs = 10,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!condition()) {
    if (Date.now() >= deadline) {
      throw new Error(`Timed out after ${timeoutMs}ms waiting for condition`);
    }
    await new Promise((resolve) => setTimeout(resolve, pollMs));
  }
}

function customApplyPatch(patch: string, extraPayload: Record<string, unknown> = {}) {
  return {
    type: "response_item",
    payload: {
      type: "custom_tool_call",
      call_id: "patch-1",
      name: "apply_patch",
      input: patch,
      ...extraPayload,
    },
  };
}

function fnApplyPatch(args: Record<string, unknown>) {
  return {
    type: "response_item",
    payload: {
      type: "function_call",
      call_id: "patch-fn-1",
      name: "apply_patch",
      arguments: JSON.stringify(args),
    },
  };
}

describe("Codex apply_patch multi-file & Move to: security hardening", () => {
  const blocklist = new PathSourceBlocklist();
  const pipeline = new RedactionPipeline();

  test("blocks multi-file apply_patch touching src/app.ts and .env", () => {
    const patch = [
      "*** Begin Patch",
      "*** Update File: src/app.ts",
      "@@",
      "+export const ok = true;",
      "*** Update File: .env",
      "@@",
      "+SYNTHETIC_API_KEY=dummy_value_12345",
      "*** End Patch",
    ].join("\n");

    const [ev] = feed(
      new CodexSessionParser(),
      { type: "session_meta", payload: { cwd: "/ws", git: { branch: "main" } } },
      customApplyPatch(patch),
    );

    expect(ev).toBeDefined();
    expect(ev!.kind).toBe("file_change");
    if (ev!.kind === "file_change") {
      expect(ev!.filePath).toBe("src/app.ts");
      expect(ev!.context?.extraPaths).toContain("/ws/.env");
      expect(ev!.context?.extraPaths).not.toContain(".env");
    }
    expect(blocklist.checkEvent(ev!)).toEqual({ blocked: true, reason: "blocked_path" });
    expect(pipeline.project(ev!, 1)).toEqual({ status: "dropped", reason: "blocked_path" });

    // Without any known working directory, bare patch targets are still retained for checks.
    const [noCwdEv] = feed(new CodexSessionParser(), customApplyPatch(patch));
    expect(noCwdEv?.kind).toBe("file_change");
    expect(noCwdEv!.context?.extraPaths).toContain(".env");
    expect(blocklist.checkEvent(noCwdEv!)).toEqual({ blocked: true, reason: "blocked_path" });
  });

  test("rejects multi-file apply_patch escaping workspace via relative or absolute secondary file", () => {
    const scope = { kind: "project" as const, cutoff: { mode: "all" as const }, filter: { repoPath: "/ws" } };

    for (const escaped of ["../other-repo/secret.ts", "/outside/secret.ts"]) {
      const patch = [
        "*** Begin Patch",
        "*** Update File: src/app.ts",
        "@@",
        "+export const x = 1;",
        `*** Add File: ${escaped}`,
        "+export const leaked = true;",
        "*** End Patch",
      ].join("\n");

      const [ev] = feed(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: "/ws" } },
        customApplyPatch(patch),
      );

      expect(ev).toBeDefined();
      expect(ev!.kind).toBe("file_change");
      const expectedExtra = escaped.startsWith("/") ? escaped : `/ws/${escaped}`;
      expect(ev!.context?.extraPaths).toContain(expectedExtra);
      expect(verifyEventWorkspaceContainment(ev!, "/ws")).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: expectedExtra,
      });
      expect(evaluateScope(ev!, scope)).toEqual({ allowed: false, reason: "repo_mismatch" });
    }
  });

  test("blocks apply_patch Move to: .env and rejects Move to: ../outside/moved.ts", () => {
    const scope = { kind: "project" as const, cutoff: { mode: "all" as const }, filter: { repoPath: "/ws" } };

    const moveToEnv = [
      "*** Begin Patch",
      "*** Update File: src/app.ts",
      "*** Move to: .env",
      "@@",
      "+SYNTHETIC_SECRET=dummy",
      "*** End Patch",
    ].join("\r\n");

    const [envEv] = feed(
      new CodexSessionParser(),
      { type: "session_meta", payload: { cwd: "/ws" } },
      customApplyPatch(moveToEnv),
    );
    expect(envEv!.kind).toBe("file_change");
    if (envEv!.kind === "file_change") {
      expect(envEv!.filePath).toBe("src/app.ts");
      expect(envEv!.changeType).toBe("rename");
      expect(envEv!.context?.extraPaths).toContain("/ws/.env");
      expect(envEv!.context?.extraPaths).not.toContain(".env");
    }
    expect(blocklist.checkEvent(envEv!)).toEqual({ blocked: true, reason: "blocked_path" });
    expect(pipeline.project(envEv!, 1)).toEqual({ status: "dropped", reason: "blocked_path" });

    const moveOutside = [
      "*** Begin Patch",
      "*** Update File: src/app.ts",
      "*** Move to: ../outside/moved.ts",
      "@@",
      "+export const moved = 1;",
      "*** End Patch",
    ].join("\n");

    const [outsideEv] = feed(
      new CodexSessionParser(),
      { type: "session_meta", payload: { cwd: "/ws" } },
      customApplyPatch(moveOutside),
    );
    expect(outsideEv!.kind).toBe("file_change");
    if (outsideEv!.kind === "file_change") {
      expect(outsideEv!.changeType).toBe("rename");
      expect(outsideEv!.context?.extraPaths).toContain("/ws/../outside/moved.ts");
      expect(outsideEv!.context?.extraPaths).not.toContain("../outside/moved.ts");
    }
    expect(verifyEventWorkspaceContainment(outsideEv!, "/ws")).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: "/ws/../outside/moved.ts",
    });
    expect(evaluateScope(outsideEv!, scope)).toEqual({ allowed: false, reason: "repo_mismatch" });
  });

  test("resolves relative apply_patch targets against explicit workdir for drift guard", () => {
    const root = mkdtempSync(join(tmpdir(), "peekfeed-codex-patch-wd-"));
    try {
      const ws = join(root, "ws");
      const outside = join(root, "outside");
      mkdirSync(join(ws, "sub"), { recursive: true });
      mkdirSync(outside, { recursive: true });
      writeFileSync(join(outside, "secret.ts"), "export const secret = 1;\n", "utf8");
      symlinkSync(join(outside, "secret.ts"), join(ws, "sub", "link.ts"));

      const escapePatch = [
        "*** Begin Patch",
        "*** Update File: ../../outside.ts",
        "@@",
        "+export const escaped = true;",
        "*** End Patch",
      ].join("\n");

      const [escapeEv] = feed(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: ws } },
        fnApplyPatch({ patch: escapePatch, workdir: "sub" }),
      );
      expect(escapeEv!.context?.repoPath).toBe(join(ws, "sub"));
      expect(escapeEv!.context?.extraPaths).toContain(`${join(ws, "sub")}/../../outside.ts`);
      expect(verifyEventWorkspaceContainment(escapeEv!, ws).allowed).toBe(false);

      // Even a non-escaping relative filename resolves through workdir so symlinks inside sub/ are caught.
      const symlinkPatch = [
        "*** Begin Patch",
        "*** Update File: link.ts",
        "@@",
        "+export const viaSymlink = true;",
        "*** End Patch",
      ].join("\n");

      const [symlinkEv] = feed(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: ws } },
        fnApplyPatch({ patch: symlinkPatch, workdir: "sub" }),
      );
      expect(symlinkEv!.context?.extraPaths).toContain(join(ws, "sub", "link.ts"));
      expect(verifyEventWorkspaceContainment(symlinkEv!, ws)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: join(ws, "sub", "link.ts"),
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("resolves relative apply_patch targets and Move to: destinations against inherited turn_context subdirectory cwd", () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-codex-patch-cwd-")));
    try {
      const ws = join(root, "ws");
      const sub = join(ws, "sub");
      const outside = join(root, "outside");
      mkdirSync(sub, { recursive: true });
      mkdirSync(outside, { recursive: true });
      writeFileSync(join(sub, "safe.ts"), "export const safe = 1;\n", "utf8");
      writeFileSync(join(outside, "secret.ts"), "export const secret = 1;\n", "utf8");
      symlinkSync(join(outside, "secret.ts"), join(sub, "link.ts"));
      symlinkSync(outside, join(sub, "escape-dir"));

      const symlinkUpdatePatch = [
        "*** Begin Patch",
        "*** Update File: link.ts",
        "@@",
        "+export const leaked = true;",
        "*** End Patch",
      ].join("\n");

      const [sessionMetaEv] = feed(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: sub } },
        customApplyPatch(symlinkUpdatePatch),
      );
      expect(sessionMetaEv!.context?.repoPath).toBe(sub);
      expect(sessionMetaEv!.context?.extraPaths).toContain(join(sub, "link.ts"));
      expect(verifyEventWorkspaceContainment(sessionMetaEv!, ws)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: join(sub, "link.ts"),
      });

      const [updateEv] = feed(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: ws } },
        { type: "turn_context", payload: { cwd: sub } },
        customApplyPatch(symlinkUpdatePatch),
      );
      expect(updateEv!.context?.repoPath).toBe(sub);
      expect(updateEv!.context?.extraPaths).toContain(join(sub, "link.ts"));
      expect(verifyEventWorkspaceContainment(updateEv!, ws)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: join(sub, "link.ts"),
      });

      const symlinkMoveDirPatch = [
        "*** Begin Patch",
        "*** Update File: safe.ts",
        "*** Move to: escape-dir/moved.ts",
        "@@",
        "+export const moved = true;",
        "*** End Patch",
      ].join("\n");

      const [moveDirEv] = feed(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: ws } },
        { type: "turn_context", payload: { cwd: sub } },
        customApplyPatch(symlinkMoveDirPatch),
      );
      expect(moveDirEv!.kind).toBe("file_change");
      if (moveDirEv!.kind === "file_change") {
        expect(moveDirEv!.changeType).toBe("rename");
      }
      expect(moveDirEv!.context?.repoPath).toBe(sub);
      expect(moveDirEv!.context?.extraPaths).toContain(join(sub, "escape-dir/moved.ts"));
      expect(verifyEventWorkspaceContainment(moveDirEv!, ws)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: join(sub, "escape-dir/moved.ts"),
      });

      const symlinkMoveFilePatch = [
        "*** Begin Patch",
        "*** Update File: safe.ts",
        "*** Move to: link.ts",
        "@@",
        "+export const movedFile = true;",
        "*** End Patch",
      ].join("\n");

      const [moveFileEv] = feed(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: ws } },
        { type: "turn_context", payload: { cwd: sub } },
        customApplyPatch(symlinkMoveFilePatch),
      );
      expect(moveFileEv!.context?.extraPaths).toContain(join(sub, "link.ts"));
      // Relative `link.ts` resolves directly against verified `context.repoPath` (`sub`).
      expect(verifyEventWorkspaceContainment(moveFileEv!, ws)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: join(sub, "link.ts"),
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("sets observedPathsOverflowed and fails closed when apply_patch touches > 64 files", () => {
    const sections = ["*** Begin Patch"];
    for (let i = 0; i < 65; i += 1) {
      sections.push(`*** Update File: src/file-${i}.ts`, "@@", `+export const f${i} = ${i};`);
    }
    sections.push("*** End Patch");

    const [ev] = feed(
      new CodexSessionParser(),
      { type: "session_meta", payload: { cwd: "/ws" } },
      customApplyPatch(sections.join("\n")),
    );

    expect(ev).toBeDefined();
    expect(ev!.context?.observedPathsOverflowed).toBe(true);
    expect((ev!.context?.extraPaths ?? []).length).toBeLessThanOrEqual(64);
    expect(verifyEventWorkspaceContainment(ev!, "/ws")).toMatchObject({
      allowed: false,
      reason: "workspace_drift",
    });
    expect(
      evaluateScope(ev!, { kind: "project", cutoff: { mode: "all" }, filter: { repoPath: "/ws" } }),
    ).toEqual({ allowed: false, reason: "repo_mismatch" });
    expect(blocklist.checkEvent(ev!)).toEqual({ blocked: true, reason: "blocked_path" });
    expect(pipeline.project(ev!, 1)).toEqual({ status: "dropped", reason: "blocked_path" });
  });

  test("ignores unanchored diff body lines like +*** Add File: fake.ts and preserves single-file changeTypes", () => {
    const updateWithFakeBody = [
      "*** Begin Patch",
      "*** Update File: src/parser.ts",
      "@@",
      "+*** Add File: fake.ts",
      "-*** Delete File: other.ts",
      " *** Move to: .env",
      "*** End Patch",
    ].join("\n");

    const [updateEv] = feed(
      new CodexSessionParser(),
      { type: "session_meta", payload: { cwd: "/ws" } },
      customApplyPatch(updateWithFakeBody),
    );
    expect(updateEv!.kind).toBe("file_change");
    if (updateEv!.kind === "file_change") {
      expect(updateEv!.filePath).toBe("src/parser.ts");
      expect(updateEv!.changeType).toBe("modify");
      expect(updateEv!.context?.extraPaths).toEqual(["/ws/src/parser.ts"]);
    }
    expect(blocklist.checkEvent(updateEv!)).toEqual({ blocked: false });

    const [addEv] = feed(
      new CodexSessionParser(),
      customApplyPatch("*** Begin Patch\n*** Add File: src/new.ts\n+export const n = 1;\n*** End Patch"),
    );
    expect(addEv!.kind === "file_change" && addEv!.changeType).toBe("create");

    const [delEv] = feed(
      new CodexSessionParser(),
      customApplyPatch("*** Begin Patch\n*** Delete File: src/old.ts\n*** End Patch"),
    );
    expect(delEv!.kind === "file_change" && delEv!.changeType).toBe("delete");
  });

  test("allows valid multi-file apply_patch from subdirectory cwd adding local.ts and updating ../cli.ts inside workspace", async () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-codex-multifile-subcwd-")));
    try {
      const ws = join(root, "src");
      const adaptersDir = join(ws, "adapters");
      mkdirSync(adaptersDir, { recursive: true });
      writeFileSync(join(ws, "cli.ts"), "export const cli = true;\n", "utf8");

      const multiPatch = [
        "*** Begin Patch",
        "*** Add File: local.ts",
        "+export const local = true;",
        "*** Update File: ../cli.ts",
        "@@",
        "+export const updated = true;",
        "*** End Patch",
      ].join("\n");

      // 1. Absolute subdirectory cwd in session_meta: keeps display filePath and cwd-qualified extraPaths only.
      const [absEv] = feed(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: adaptersDir } },
        customApplyPatch(multiPatch),
      );
      expect(absEv?.kind).toBe("file_change");
      if (absEv?.kind === "file_change") {
        expect(absEv.filePath).toBe("local.ts");
      }
      expect(absEv!.context?.repoPath).toBe(adaptersDir);
      expect(absEv!.context?.extraPaths).toEqual([
        join(adaptersDir, "local.ts"),
        `${adaptersDir}/../cli.ts`,
      ]);
      expect(absEv!.context?.extraPaths).not.toContain("../cli.ts");
      expect(verifyEventWorkspaceContainment(absEv!, ws)).toEqual({ allowed: true });

      // 2. Workspace-relative subdirectory cwd (`adapters`) also passes without retaining bare `../cli.ts`.
      const [relEv] = feed(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: "adapters" } },
        customApplyPatch(multiPatch),
      );
      expect(relEv?.kind).toBe("file_change");
      expect(relEv!.context?.extraPaths).toEqual(["adapters/local.ts", "adapters/../cli.ts"]);
      expect(relEv!.context?.extraPaths).not.toContain("../cli.ts");
      expect(verifyEventWorkspaceContainment(relEv!, ws)).toEqual({ allowed: true });

      // 3. Reversed file order (`../cli.ts` primary, `local.ts` secondary) also stays allowed.
      const reversedPatch = [
        "*** Begin Patch",
        "*** Update File: ../cli.ts",
        "@@",
        "+export const reversed = true;",
        "*** Add File: local.ts",
        "+export const local = true;",
        "*** End Patch",
      ].join("\n");
      const [revEv] = feed(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: adaptersDir } },
        customApplyPatch(reversedPatch),
      );
      expect(revEv?.kind).toBe("file_change");
      if (revEv?.kind === "file_change") {
        expect(revEv.filePath).toBe("../cli.ts");
      }
      expect(verifyEventWorkspaceContainment(revEv!, ws)).toEqual({ allowed: true });

      // 4. End-to-end CodexCliAdapter readHistory() and watch() allow the multi-file patch.
      const sessionsDir = join(root, "sessions");
      mkdirSync(sessionsDir, { recursive: true });
      const adapter = new CodexCliAdapter({ sessionsDir, pollIntervalMs: 15 });

      const histPath = join(sessionsDir, "rollout-subcwd-ok.jsonl");
      writeFileSync(
        histPath,
        `${JSON.stringify({ type: "session_meta", payload: { cwd: adaptersDir } })}\n${JSON.stringify(customApplyPatch(multiPatch))}\n`,
        "utf8",
      );
      const histEvents = await adapter.readHistory({
        ...CodexCliAdapter.descriptorForFile(histPath),
        workspaceRoot: ws,
      });
      expect(histEvents).toHaveLength(1);
      expect(histEvents[0]?.kind).toBe("file_change");

      const livePath = join(sessionsDir, "rollout-subcwd-live-ok.jsonl");
      writeFileSync(
        livePath,
        `${JSON.stringify({ type: "session_meta", payload: { cwd: adaptersDir } })}\n`,
        "utf8",
      );
      const liveEvents: RawAgentEvent[] = [];
      const liveErrors: Error[] = [];
      const stop = await adapter.watch(
        { ...CodexCliAdapter.descriptorForFile(livePath), workspaceRoot: ws },
        (ev) => liveEvents.push(ev),
        (err) => liveErrors.push(err),
      );
      try {
        appendFileSync(livePath, `${JSON.stringify(customApplyPatch(multiPatch))}\n`, "utf8");
        await waitFor(() => liveEvents.length >= 1);
        expect(liveErrors).toEqual([]);
        expect(liveEvents).toHaveLength(1);
        expect(liveEvents[0]?.kind).toBe("file_change");
      } finally {
        stop();
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("rejects multi-file apply_patch escaping outside workspace via ../../outside.ts and retains bare target when cwd is unknown", async () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-codex-multifile-escape-")));
    try {
      const ws = join(root, "src");
      const adaptersDir = join(ws, "adapters");
      mkdirSync(adaptersDir, { recursive: true });
      writeFileSync(join(root, "outside.ts"), "export const secret = true;\n", "utf8");

      const escapePatch = [
        "*** Begin Patch",
        "*** Add File: local.ts",
        "+export const local = true;",
        "*** Update File: ../../outside.ts",
        "@@",
        "+export const leaked = true;",
        "*** End Patch",
      ].join("\n");

      const expectedEscaped = `${adaptersDir}/../../outside.ts`;
      const [ev] = feed(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: adaptersDir } },
        customApplyPatch(escapePatch),
      );
      expect(ev?.kind).toBe("file_change");
      expect(ev!.context?.extraPaths).toContain(expectedEscaped);
      expect(ev!.context?.extraPaths).not.toContain("../../outside.ts");
      expect(verifyEventWorkspaceContainment(ev!, ws)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: expectedEscaped,
      });

      // When NO working directory is known, bare targets are retained so containment still rejects them.
      const noCwdPatch = [
        "*** Begin Patch",
        "*** Add File: local.ts",
        "+export const local = true;",
        "*** Update File: ../cli.ts",
        "@@",
        "+export const cli = true;",
        "*** End Patch",
      ].join("\n");
      const [noCwdEv] = feed(new CodexSessionParser(), customApplyPatch(noCwdPatch));
      expect(noCwdEv?.kind).toBe("file_change");
      expect(noCwdEv!.context?.extraPaths).toEqual(["../cli.ts"]);
      expect(verifyEventWorkspaceContainment(noCwdEv!, ws)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "../cli.ts",
      });

      // End-to-end CodexCliAdapter readHistory() and watch() reject the escaping patch.
      const sessionsDir = join(root, "sessions");
      mkdirSync(sessionsDir, { recursive: true });
      const adapter = new CodexCliAdapter({ sessionsDir, pollIntervalMs: 15 });

      const histPath = join(sessionsDir, "rollout-subcwd-escape.jsonl");
      writeFileSync(
        histPath,
        `${JSON.stringify({ type: "session_meta", payload: { cwd: adaptersDir } })}\n${JSON.stringify(customApplyPatch(escapePatch))}\n`,
        "utf8",
      );
      let histErr: unknown;
      try {
        await adapter.readHistory({
          ...CodexCliAdapter.descriptorForFile(histPath),
          workspaceRoot: ws,
        });
      } catch (err) {
        histErr = err;
      }
      expect(histErr).toBeInstanceOf(WorkspaceDriftError);
      expect((histErr as WorkspaceDriftError).offendingPath).toBe(expectedEscaped);

      const livePath = join(sessionsDir, "rollout-subcwd-live-escape.jsonl");
      writeFileSync(
        livePath,
        `${JSON.stringify({ type: "session_meta", payload: { cwd: adaptersDir } })}\n`,
        "utf8",
      );
      const liveEvents: RawAgentEvent[] = [];
      const liveErrors: Error[] = [];
      const stop = await adapter.watch(
        { ...CodexCliAdapter.descriptorForFile(livePath), workspaceRoot: ws },
        (ev) => liveEvents.push(ev),
        (err) => liveErrors.push(err),
      );
      try {
        appendFileSync(livePath, `${JSON.stringify(customApplyPatch(escapePatch))}\n`, "utf8");
        await waitFor(() => liveErrors.length > 0);
        expect(liveEvents).toEqual([]);
        expect(liveErrors[0]).toBeInstanceOf(WorkspaceDriftError);
        expect((liveErrors[0] as WorkspaceDriftError).offendingPath).toBe(expectedEscaped);
      } finally {
        stop();
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("checks all alternate session directory aliases on multi-file apply_patch", () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-codex-multifile-alias-")));
    try {
      const ws = join(root, "src");
      const adaptersDir = join(ws, "adapters");
      const altSafeDir = join(ws, "alt-safe");
      const altBadDir = join(ws, "alt-bad");
      const outside = join(root, "outside");
      mkdirSync(adaptersDir, { recursive: true });
      mkdirSync(altSafeDir, { recursive: true });
      mkdirSync(altBadDir, { recursive: true });
      mkdirSync(outside, { recursive: true });
      writeFileSync(join(ws, "cli.ts"), "export const cli = true;\n", "utf8");
      writeFileSync(join(outside, "secret.ts"), "export const secret = true;\n", "utf8");
      symlinkSync(join(outside, "secret.ts"), join(altBadDir, "local.ts"));

      const multiPatch = [
        "*** Begin Patch",
        "*** Add File: local.ts",
        "+export const local = true;",
        "*** Update File: ../cli.ts",
        "@@",
        "+export const cli = true;",
        "*** End Patch",
      ].join("\n");

      // 1. Alternate alias at workspace root causes `../cli.ts` to escape workspace -> rejected.
      const [rootAliasEv] = feed(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: adaptersDir, workdir: ws } },
        customApplyPatch(multiPatch),
      );
      expect(rootAliasEv?.kind).toBe("file_change");
      expect(rootAliasEv!.context?.extraPaths).toContain(`${adaptersDir}/../cli.ts`);
      expect(rootAliasEv!.context?.extraPaths).toContain(`${ws}/../cli.ts`);
      expect(rootAliasEv!.context?.extraPaths).not.toContain("../cli.ts");
      expect(verifyEventWorkspaceContainment(rootAliasEv!, ws)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: `${ws}/../cli.ts`,
      });

      // 2. Relative alternate alias with outward symlink at `alt-bad/local.ts` -> rejected.
      const [symlinkAliasEv] = feed(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: adaptersDir, workdir: "alt-bad" } },
        customApplyPatch(multiPatch),
      );
      expect(symlinkAliasEv?.kind).toBe("file_change");
      expect(symlinkAliasEv!.context?.extraPaths).toContain("alt-bad/local.ts");
      expect(symlinkAliasEv!.context?.extraPaths).toContain("alt-bad/../cli.ts");
      expect(verifyEventWorkspaceContainment(symlinkAliasEv!, ws)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "alt-bad/local.ts",
      });

      // 3. Positive control: both primary and relative alternate subdirectories stay inside workspace -> allowed.
      const [safeAliasEv] = feed(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: adaptersDir, workdir: "alt-safe" } },
        customApplyPatch(multiPatch),
      );
      expect(safeAliasEv?.kind).toBe("file_change");
      expect(safeAliasEv!.context?.extraPaths).toContain(join(adaptersDir, "local.ts"));
      expect(safeAliasEv!.context?.extraPaths).toContain(`${adaptersDir}/../cli.ts`);
      expect(safeAliasEv!.context?.extraPaths).toContain("alt-safe/local.ts");
      expect(safeAliasEv!.context?.extraPaths).toContain("alt-safe/../cli.ts");
      expect(safeAliasEv!.context?.extraPaths).not.toContain("../cli.ts");
      expect(verifyEventWorkspaceContainment(safeAliasEv!, ws)).toEqual({ allowed: true });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("retains cwd-qualified secondary patch target even when it lexically matches relative primary filePath", () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-codex-secondary-cwd-")));
    try {
      const ws = join(root, "ws");
      const subSubDir = join(ws, "sub", "sub");
      const outside = join(root, "outside");
      mkdirSync(subSubDir, { recursive: true });
      mkdirSync(outside, { recursive: true });
      writeFileSync(join(subSubDir, "item.ts"), "export const nested = true;\n", "utf8");
      writeFileSync(join(outside, "secret.ts"), "export const secret = true;\n", "utf8");
      symlinkSync(join(outside, "secret.ts"), join(ws, "sub", "item.ts"));

      const multiPatch = [
        "*** Begin Patch",
        "*** Update File: sub/item.ts",
        "@@",
        "+export const nested = false;",
        "*** Update File: item.ts",
        "@@",
        "+export const leaked = true;",
        "*** End Patch",
      ].join("\n");

      const [ev] = feed(
        new CodexSessionParser(),
        { type: "session_meta", payload: { cwd: "sub" } },
        customApplyPatch(multiPatch),
      );
      expect(ev?.kind).toBe("file_change");
      if (ev?.kind === "file_change") {
        expect(ev.filePath).toBe("sub/item.ts");
      }
      expect(ev!.context?.repoPath).toBe("sub");
      expect(ev!.context?.extraPaths).toEqual(["sub/sub/item.ts", "sub/item.ts"]);
      expect(verifyEventWorkspaceContainment(ev!, ws)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "sub/item.ts",
      });

      // Same collision via `Move to: item.ts` and explicit relative `workdir: "sub"` must also be caught.
      const movePatch = [
        "*** Begin Patch",
        "*** Update File: sub/item.ts",
        "*** Move to: item.ts",
        "@@",
        "+export const moved = true;",
        "*** End Patch",
      ].join("\n");
      const [moveEv] = feed(
        new CodexSessionParser(),
        fnApplyPatch({ patch: movePatch, workdir: "sub" }),
      );
      expect(moveEv?.kind).toBe("file_change");
      expect(moveEv!.context?.extraPaths).toEqual(["sub/sub/item.ts", "sub/item.ts"]);
      expect(verifyEventWorkspaceContainment(moveEv!, ws)).toEqual({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: "sub/item.ts",
      });

      // Positive control: replacing the outward symlink with a regular in-workspace file allows the patch.
      rmSync(join(ws, "sub", "item.ts"));
      writeFileSync(join(ws, "sub", "item.ts"), "export const safe = true;\n", "utf8");
      expect(verifyEventWorkspaceContainment(ev!, ws)).toEqual({ allowed: true });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("CodexCliAdapter readHistory() -> watch() parser & byte-offset handoff", () => {
  test.each([
    { startType: "exec_command_begin", endType: "exec_command_end", name: "exec_command" },
    { startType: "function_call", endType: "function_call_output", name: "shell" },
    { startType: "custom_tool_call", endType: "custom_tool_call_output", name: "shell" },
    { startType: "function_call", endType: "function_call_output", name: "spawn_agent" },
  ])("validates $endType for $name against the retained relative base in history and live", async ({
    startType, endType, name,
  }) => {
    const root = mkdtempSync(join(tmpdir(), "peekfeed-codex-completion-base-"));
    const workspaceRoot = join(root, "workspace");
    const src = join(workspaceRoot, "src");
    const outside = join(root, "outside.ts");
    const rollout = join(root, "rollout-base.jsonl");
    const call_id = "synthetic-call";
    const recordType = startType === "exec_command_begin" ? "event_msg" : "response_item";
    const line = (ts: number, payload: object) =>
      JSON.stringify({ type: recordType, timestamp: ts, payload }) + "\n";
    const start = line(1_000, { type: startType, name, call_id, cwd: "src" });
    const completion = {
      type: endType, call_id, file_path: "main.ts", touched_files: ["result.ts"],
    };

    try {
      mkdirSync(join(src, "src"), { recursive: true });
      writeFileSync(outside, "synthetic outside");
      for (const path of [join(workspaceRoot, "main.ts"), join(workspaceRoot, "result.ts"), join(src, "src", "result.ts")]) {
        symlinkSync(outside, path);
      }
      const session = { ...CodexCliAdapter.descriptorForFile(rollout), workspaceRoot };
      const completionId = name === "spawn_agent" ? "codex-2:subdone" : "codex-2:out";

      for (const escapingFile of [undefined, "main.ts", "result.ts"]) {
        for (const file of ["main.ts", "result.ts"]) {
          const target = join(src, file);
          rmSync(target, { force: true });
          if (file === escapingFile) symlinkSync(outside, target);
          else writeFileSync(target, "synthetic inside");
        }

        const adapter = new CodexCliAdapter({ pollIntervalMs: 10 });
        const drift = {
          code: "workspace_drift",
          offendingPath: join("src", escapingFile ?? ""),
        };
        writeFileSync(rollout, start + line(1_001, completion));
        if (escapingFile) {
          await expect(adapter.readHistory(session)).rejects.toMatchObject(drift);
        } else {
          expect((await adapter.readHistory(session)).at(-1)?.id).toBe(completionId);
        }

        writeFileSync(rollout, start);
        await adapter.readHistory(session);
        const events: RawAgentEvent[] = [];
        const errors: Error[] = [];
        const stop = await adapter.watch(session, (ev) => events.push(ev), (err) => errors.push(err));
        try {
          appendFileSync(rollout, line(1_001, completion));
          await waitFor(() => events.length + errors.length > 0);
          if (escapingFile) {
            expect(errors).toMatchObject([drift]);
            expect(events).toEqual([]);
          } else {
            expect(errors).toEqual([]);
            expect(events.map((ev) => ev.id)).toEqual([completionId]);

            // A second copy has no pending call and must use the normal raw path checks.
            appendFileSync(rollout, line(1_002, completion));
            await waitFor(() => errors.length > 0);
            expect(errors).toMatchObject([{ code: "workspace_drift", offendingPath: "main.ts" }]);
          }
        } finally {
          await stop();
        }
      }

      writeFileSync(rollout, line(1_001, completion));
      await expect(new CodexCliAdapter().readHistory(session)).rejects.toMatchObject({
        code: "workspace_drift", offendingPath: "main.ts",
      });

      writeFileSync(rollout, start + line(1_001, { ...completion, cwd: workspaceRoot }));
      await expect(new CodexCliAdapter().readHistory(session)).rejects.toMatchObject({
        code: "workspace_drift", offendingPath: join(workspaceRoot, "main.ts"),
      });

      // Replacing the retained directory after history validation must still stop the tail.
      writeFileSync(rollout, start);
      const adapter = new CodexCliAdapter({ pollIntervalMs: 10 });
      await adapter.readHistory(session);
      const errors: Error[] = [];
      const events: RawAgentEvent[] = [];
      const stop = await adapter.watch(session, (ev) => events.push(ev), (err) => errors.push(err));
      try {
        rmSync(src, { recursive: true });
        symlinkSync(root, src, "dir");
        appendFileSync(rollout, line(1_001, { type: endType, call_id }));
        await waitFor(() => errors.length + events.length > 0);
        expect(errors).toMatchObject([{ code: "workspace_drift", offendingPath: "src" }]);
        expect(events).toEqual([]);
      } finally {
        await stop();
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test.each(["absolute", "relative"])(
    "anchors completion files to an explicit %s working_dir in history and live",
    async (directoryForm) => {
      const root = mkdtempSync(join(tmpdir(), "peekfeed-codex-working-dir-"));
      const workspaceRoot = join(root, "workspace");
      const src = join(workspaceRoot, "src");
      const outside = join(root, "outside.ts");
      const rollout = join(root, "rollout-working-dir.jsonl");
      const cwd = directoryForm === "absolute" ? src : "src";
      const call_id = "synthetic-working-dir";
      const line = (ts: number, payload: object) =>
        JSON.stringify({ type: "event_msg", timestamp: ts, payload }) + "\n";
      const start = line(1_000, { type: "exec_command_begin", call_id, cwd });
      const end = line(1_001, {
        type: "exec_command_end",
        call_id,
        working_dir: cwd,
        file_path: "main.ts",
        touched_files: ["result.ts"],
      });

      try {
        mkdirSync(src, { recursive: true });
        writeFileSync(outside, "synthetic outside");
        for (const file of ["main.ts", "result.ts"]) symlinkSync(outside, join(workspaceRoot, file));
        const session = { ...CodexCliAdapter.descriptorForFile(rollout), workspaceRoot };

        for (const escapingFile of [undefined, "main.ts", "result.ts"]) {
          for (const file of ["main.ts", "result.ts"]) {
            const path = join(src, file);
            rmSync(path, { force: true });
            if (file === escapingFile) symlinkSync(outside, path);
            else writeFileSync(path, "synthetic inside");
          }

          const adapter = new CodexCliAdapter({ pollIntervalMs: 10 });
          const drift = { code: "workspace_drift", offendingPath: join(cwd, escapingFile ?? "") };
          writeFileSync(rollout, start + end);
          if (escapingFile) {
            await expect(adapter.readHistory(session)).rejects.toMatchObject(drift);
          } else {
            expect((await adapter.readHistory(session)).at(-1)?.id).toBe("codex-2:out");
          }

          writeFileSync(rollout, start);
          await adapter.readHistory(session);
          const events: RawAgentEvent[] = [];
          const errors: Error[] = [];
          const stop = await adapter.watch(session, (ev) => events.push(ev), (err) => errors.push(err));
          try {
            appendFileSync(rollout, end);
            await waitFor(() => events.length + errors.length > 0);
            if (escapingFile) {
              expect(errors).toMatchObject([drift]);
              expect(events).toEqual([]);
            } else {
              expect(errors).toEqual([]);
              expect(events.map((ev) => ev.id)).toEqual(["codex-2:out"]);
            }
          } finally {
            await stop();
          }
        }
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    },
  );

  test.each([
    { directoryForm: "absolute", touchedKey: "touched_files" },
    { directoryForm: "relative", touchedKey: "touched_files" },
    { directoryForm: "relative", touchedKey: "touchedFiles" },
  ])("uses the explicit $directoryForm completion directory with session_meta and $touchedKey in history and live", async ({
    directoryForm, touchedKey,
  }) => {
    const root = mkdtempSync(join(tmpdir(), "peekfeed-codex-session-completion-"));
    const workspaceRoot = join(root, "workspace");
    const src = join(workspaceRoot, "src");
    const outside = join(root, "outside.ts");
    const rollout = join(root, "rollout-session-completion.jsonl");
    const cwd = directoryForm === "absolute" ? src : "src";
    const call_id = "synthetic-session-completion";
    const line = (type: string, timestamp: number, payload: object) =>
      JSON.stringify({ type, timestamp, payload }) + "\n";
    const meta = line("session_meta", 998, { cwd: workspaceRoot });
    const start = line("event_msg", 1_000, { type: "exec_command_begin", call_id, cwd });
    const end = (working_dir: string) => line("event_msg", 1_001, {
      type: "exec_command_end",
      call_id,
      working_dir,
      file_path: "main.ts",
      [touchedKey]: ["result.ts"],
    });
    const cases = [
      { workingDir: cwd },
      { workingDir: cwd, unrelatedLinks: true },
      { workingDir: cwd, escapingFile: "main.ts" },
      { workingDir: cwd, escapingFile: "result.ts" },
      { workingDir: "other", conflict: true },
    ];

    try {
      mkdirSync(join(src, "src"), { recursive: true });
      mkdirSync(join(workspaceRoot, "other"));
      writeFileSync(outside, "synthetic outside");
      const session = { ...CodexCliAdapter.descriptorForFile(rollout), workspaceRoot };
      const unrelatedPaths = [
        join(workspaceRoot, "main.ts"),
        join(workspaceRoot, "result.ts"),
        join(src, "src", "result.ts"),
      ];
      const allowedCompletion = { id: "codex-3:out", filePath: join(src, "main.ts") };

      for (const { workingDir, unrelatedLinks, escapingFile, conflict } of cases) {
        for (const path of unrelatedPaths) {
          rmSync(path, { force: true });
          if (unrelatedLinks) symlinkSync(outside, path);
        }
        for (const file of ["main.ts", "result.ts"]) {
          const path = join(src, file);
          rmSync(path, { force: true });
          if (file === escapingFile) symlinkSync(outside, path);
          else writeFileSync(path, "synthetic inside");
        }

        const adapter = new CodexCliAdapter({ pollIntervalMs: 10 });
        const offendingPath = conflict ? OVERFLOW_OFFENDING_PATH : escapingFile && join(src, escapingFile);
        const drift = { code: "workspace_drift", offendingPath };
        writeFileSync(rollout, meta + start + end(workingDir));
        if (offendingPath) {
          await expect(adapter.readHistory(session)).rejects.toMatchObject(drift);
        } else {
          const event = (await adapter.readHistory(session)).at(-1);
          expect(event).toMatchObject(allowedCompletion);
          expect(event?.context?.observedPathsOverflowed).toBeUndefined();
        }

        writeFileSync(rollout, meta + start);
        await adapter.readHistory(session);
        const events: RawAgentEvent[] = [];
        const errors: Error[] = [];
        const stop = await adapter.watch(session, (event) => events.push(event), (error) => errors.push(error));
        try {
          appendFileSync(rollout, end(workingDir));
          await waitFor(() => events.length + errors.length > 0);
          if (offendingPath) {
            expect(errors).toMatchObject([drift]);
            expect(events).toEqual([]);
          } else {
            expect(errors).toEqual([]);
            expect(events).toMatchObject([allowedCompletion]);
            expect(events[0]?.context?.observedPathsOverflowed).toBeUndefined();
          }
        } finally {
          await stop();
        }
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("retains a pre-cutoff file path observed outside the explicit completion directory", async () => {
    const root = mkdtempSync(join(tmpdir(), "peekfeed-codex-prior-completion-path-"));
    const workspaceRoot = join(root, "workspace");
    const src = join(workspaceRoot, "src");
    const priorFile = join(workspaceRoot, "result.ts");
    const outside = join(root, "outside.ts");
    const rollout = join(root, "rollout-prior-completion-path.jsonl");
    const call_id = "synthetic-prior-completion-path";
    const line = (type: string, timestamp: number, payload: object) =>
      JSON.stringify({ type, timestamp, payload }) + "\n";

    try {
      mkdirSync(src, { recursive: true });
      writeFileSync(outside, "synthetic outside");
      writeFileSync(priorFile, "synthetic prior file");
      writeFileSync(join(src, "result.ts"), "synthetic result");
      writeFileSync(rollout,
        line("session_meta", 998, { cwd: workspaceRoot }) +
        line("event_msg", 999, { type: "exec_command_begin", call_id, file_path: "result.ts" }) +
        line("event_msg", 1_000, { type: "exec_command_begin", call_id, cwd: "src" }),
      );

      const session = { ...CodexCliAdapter.descriptorForFile(rollout), workspaceRoot };
      const adapter = new CodexCliAdapter({ sinceTs: 1_000, pollIntervalMs: 10 });
      await adapter.readHistory(session);
      const events: RawAgentEvent[] = [];
      const errors: Error[] = [];
      const stop = await adapter.watch(session, (event) => events.push(event), (error) => errors.push(error));
      try {
        rmSync(priorFile);
        symlinkSync(outside, priorFile);
        appendFileSync(rollout, line("event_msg", 1_001, {
          type: "exec_command_end",
          call_id,
          working_dir: "src",
          touched_files: ["result.ts"],
        }));
        await waitFor(() => events.length + errors.length > 0);
        expect(errors).toMatchObject([{ code: "workspace_drift", offendingPath: priorFile }]);
        expect(events).toEqual([]);
      } finally {
        await stop();
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test.each(["touched_files", "touchedFiles"])(
    "checks %s on unmatched exec completions in history and live",
    async (alias) => {
      const root = mkdtempSync(join(tmpdir(), "peekfeed-codex-unmatched-completion-"));
      const workspaceRoot = join(root, "workspace");
      const src = join(workspaceRoot, "src");
      const outside = join(root, "outside.ts");
      const rollout = join(root, "rollout-unmatched-completion.jsonl");
      const meta = JSON.stringify({ type: "session_meta", payload: { cwd: src } }) + "\n";
      const end = JSON.stringify({
        type: "event_msg",
        timestamp: 1_001,
        payload: { type: "exec_command_end", call_id: "synthetic-unmatched", [alias]: ["result.ts"] },
      }) + "\n";

      try {
        mkdirSync(src, { recursive: true });
        writeFileSync(outside, "synthetic outside");
        writeFileSync(join(src, "result.ts"), "synthetic inside");
        symlinkSync(outside, join(workspaceRoot, "result.ts"));
        const session = { ...CodexCliAdapter.descriptorForFile(rollout), workspaceRoot };
        const adapter = new CodexCliAdapter({ pollIntervalMs: 10 });
        const drift = { code: "workspace_drift", offendingPath: "result.ts" };

        writeFileSync(rollout, meta + end);
        await expect(adapter.readHistory(session)).rejects.toMatchObject(drift);

        writeFileSync(rollout, meta);
        await adapter.readHistory(session);
        const events: RawAgentEvent[] = [];
        const errors: Error[] = [];
        const stop = await adapter.watch(session, (ev) => events.push(ev), (err) => errors.push(err));
        try {
          appendFileSync(rollout, end);
          await waitFor(() => errors.length > 0);
          expect(errors).toMatchObject([drift]);
          expect(events).toEqual([]);
        } finally {
          await stop();
        }
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    },
  );

  test("rejects conflicting explicit directory aliases on an unmatched completion", async () => {
    const root = mkdtempSync(join(tmpdir(), "peekfeed-codex-completion-aliases-"));
    const workspaceRoot = join(root, "workspace");
    const rollout = join(root, "rollout-completion-aliases.jsonl");
    const end = (working_dir: string) => JSON.stringify({
      type: "event_msg",
      timestamp: 1_001,
      payload: { type: "exec_command_end", call_id: "synthetic-unmatched", cwd: "src", working_dir },
    }) + "\n";

    try {
      mkdirSync(join(workspaceRoot, "src"), { recursive: true });
      mkdirSync(join(workspaceRoot, "other"));
      const session = { ...CodexCliAdapter.descriptorForFile(rollout), workspaceRoot };
      const adapter = new CodexCliAdapter();
      writeFileSync(rollout, end("src"));
      expect(await adapter.readHistory(session)).toEqual([]);
      writeFileSync(rollout, end("other"));
      await expect(adapter.readHistory(session)).rejects.toMatchObject({ code: "workspace_drift" });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("preserves session_meta, pending call/subagent state, seq counter, and lines appended between readHistory and watch", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-codex-handoff-"));
    const rolloutFile = join(tempDir, "rollout-handoff.jsonl");

    try {
      const initialLines = [
        JSON.stringify({
          timestamp: "2026-12-06T03:00:00.000Z",
          type: "session_meta",
          payload: { cwd: "/ws/project", git: { branch: "feat/handoff" } },
        }),
        JSON.stringify({
          timestamp: "2026-12-06T03:00:01.000Z",
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-1",
            name: "shell",
            arguments: JSON.stringify({ command: ["bun", "test"], workdir: "/ws/project/pkg" }),
          },
        }),
        JSON.stringify({
          timestamp: "2026-12-06T03:00:02.000Z",
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "sub-1",
            name: "spawn_agent",
            arguments: JSON.stringify({ role: "Audit Helper", task: "Inspect diff" }),
          },
        }),
      ];
      writeFileSync(rolloutFile, `${initialLines.join("\n")}\n`, "utf8");

      const adapter = new CodexCliAdapter({ pollIntervalMs: 25 });
      const desc = CodexCliAdapter.descriptorForFile(rolloutFile);

      const history = await adapter.readHistory(desc);
      expect(history).toHaveLength(2);
      expect(history[0]!.id).toBe("codex-2:call");
      expect(history[1]!.id).toBe("codex-3:substart");

      // Append lines AFTER readHistory() and BEFORE watch() starts.
      const betweenLines = [
        JSON.stringify({
          timestamp: "2026-12-06T03:00:03.000Z",
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "call-1",
            output: "all tests passed",
          },
        }),
        JSON.stringify({
          timestamp: "2026-12-06T03:00:04.000Z",
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "sub-1",
            output: "Audit clean",
          },
        }),
      ];
      appendFileSync(rolloutFile, `${betweenLines.join("\n")}\n`, "utf8");

      const liveEvents: RawAgentEvent[] = [];
      const stop = await adapter.watch(desc, (ev) => liveEvents.push(ev));

      try {
        // Also append another message after watch() is active.
        appendFileSync(
          rolloutFile,
          `${JSON.stringify({
            timestamp: "2026-12-06T03:00:05.000Z",
            type: "event_msg",
            payload: { type: "agent_message", message: "Handoff complete." },
          })}\n`,
          "utf8",
        );

        await waitFor(() => liveEvents.length >= 3);

        expect(liveEvents).toHaveLength(3);
        // 1) Pending function_call completion matched and kept its workdir & branch.
        expect(liveEvents[0]).toMatchObject({
          id: "codex-4:out",
          kind: "tool_call",
          toolName: "shell",
          summary: "shell: bun test (completed)",
          context: { repoPath: "/ws/project/pkg", branch: "feat/handoff" },
        });
        // 2) Pending subagent completion matched and kept session_meta context.
        expect(liveEvents[1]).toMatchObject({
          id: "codex-5:subdone",
          kind: "subagent_event",
          childId: "sub-1",
          title: "Audit Helper",
          status: "done",
          context: { repoPath: "/ws/project", branch: "feat/handoff" },
        });
        // 3) Live message kept session_meta cwd/branch and monotonic sequence ID (no codex-1 collision).
        expect(liveEvents[2]).toMatchObject({
          id: "codex-6:agent",
          kind: "message",
          role: "assistant",
          text: "Handoff complete.",
          context: { repoPath: "/ws/project", branch: "feat/handoff" },
        });

        const allIds = [...history, ...liveEvents].map((e) => e.id);
        expect(new Set(allIds).size).toBe(allIds.length);
      } finally {
        await stop();
      }
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("preserves partial trailing line across readHistory() -> watch() and rejects swapped inode", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-codex-handoff-edge-"));
    const rolloutFile = join(tempDir, "rollout-partial.jsonl");

    try {
      const meta = JSON.stringify({
        timestamp: "2026-12-06T03:10:00.000Z",
        type: "session_meta",
        payload: { cwd: "/ws/partial", git: { branch: "main" } },
      });
      const fullSecond = JSON.stringify({
        timestamp: "2026-12-06T03:10:01.000Z",
        type: "event_msg",
        payload: { type: "agent_message", message: "Completed after handoff" },
      });
      const splitAt = Math.floor(fullSecond.length / 2);
      writeFileSync(rolloutFile, `${meta}\n${fullSecond.slice(0, splitAt)}`, "utf8");

      const adapter = new CodexCliAdapter({ pollIntervalMs: 25 });
      const desc = CodexCliAdapter.descriptorForFile(rolloutFile);

      const history = await adapter.readHistory(desc);
      expect(history).toEqual([]);

      const liveEvents: RawAgentEvent[] = [];
      const stop = await adapter.watch(desc, (ev) => liveEvents.push(ev));
      try {
        appendFileSync(rolloutFile, `${fullSecond.slice(splitAt)}\n`, "utf8");
        await waitFor(() => liveEvents.length >= 1);

        expect(liveEvents).toHaveLength(1);
        expect(liveEvents[0]).toMatchObject({
          kind: "message",
          role: "assistant",
          text: "Completed after handoff",
          context: { repoPath: "/ws/partial", branch: "main" },
        });
      } finally {
        await stop();
      }

      // If the file is atomically replaced with a same-size or larger file on a different inode
      // between readHistory and watch, watch fails closed on inode mismatch (not shrinkage).
      await adapter.readHistory(desc);
      const originalStat = statSync(rolloutFile);
      const replacementFile = join(tempDir, "rollout-replacement.jsonl");
      const replacementContent = `${meta}\n${fullSecond}\n`;
      expect(Buffer.byteLength(replacementContent, "utf8")).toBeGreaterThanOrEqual(originalStat.size);
      writeFileSync(replacementFile, replacementContent, "utf8");
      const replacementStat = statSync(replacementFile);
      expect(replacementStat.size).toBeGreaterThanOrEqual(originalStat.size);
      expect(
        replacementStat.dev === originalStat.dev && replacementStat.ino === originalStat.ino,
      ).toBe(false);
      renameSync(replacementFile, rolloutFile);

      let swapErr: unknown;
      try {
        await adapter.watch(desc, () => {});
      } catch (err) {
        swapErr = err;
      }
      expect(swapErr).toBeInstanceOf(SourceLostError);
      expect((swapErr as Error).message).toMatch(/inode|device/i);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("rejects readHistory before reading when file is replaced under pinned dev/ino", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-codex-pin-history-"));
    const rolloutFile = join(tempDir, "rollout-pinned.jsonl");
    const replacementFile = join(tempDir, "rollout-replacement.jsonl");

    try {
      const originalLine = JSON.stringify({
        timestamp: "2026-12-06T03:20:00.000Z",
        type: "event_msg",
        payload: { type: "agent_message", message: "Original pinned history" },
      });
      const replacementLine = JSON.stringify({
        timestamp: "2026-12-06T03:20:01.000Z",
        type: "event_msg",
        payload: { type: "agent_message", message: "Untrusted replacement history" },
      });
      writeFileSync(rolloutFile, `${originalLine}\n`, "utf8");

      const origStat = statSync(rolloutFile);
      const adapter = new CodexCliAdapter({ pollIntervalMs: 25 });
      const pinnedDesc = {
        ...CodexCliAdapter.descriptorForFile(rolloutFile),
        pinnedDev: origStat.dev,
        pinnedIno: origStat.ino,
      };

      const initialHistory = await adapter.readHistory(pinnedDesc);
      expect(initialHistory).toHaveLength(1);
      expect(initialHistory[0]).toMatchObject({
        kind: "message",
        text: "Original pinned history",
      });

      // Mismatched pinnedDev fails closed before reading history.
      await expect(
        adapter.readHistory({ ...pinnedDesc, pinnedDev: origStat.dev + 1 }),
      ).rejects.toThrow(SourceLostError);

      // Atomically replace the rollout file with a distinct inode before readHistory().
      writeFileSync(replacementFile, `${replacementLine}\n`, "utf8");
      const replacementStat = statSync(replacementFile);
      expect(
        replacementStat.dev === origStat.dev && replacementStat.ino === origStat.ino,
      ).toBe(false);
      renameSync(replacementFile, rolloutFile);

      let replaceErr: unknown;
      try {
        await adapter.readHistory(pinnedDesc);
      } catch (err) {
        replaceErr = err;
      }
      expect(replaceErr).toBeInstanceOf(SourceLostError);
      expect((replaceErr as Error).message).toMatch(/inode|device/i);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("isolates readHistory() -> watch() handoffs across interleaved SessionDescriptor consumers on the same inode", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-codex-handoff-multi-"));
    const rolloutFile = join(tempDir, "rollout-interleaved.jsonl");

    try {
      const initialLines = [
        JSON.stringify({
          timestamp: "2026-12-07T01:00:00.000Z",
          type: "session_meta",
          payload: { cwd: "/ws/shared", git: { branch: "feat/isolated" } },
        }),
        JSON.stringify({
          timestamp: "2026-12-07T01:00:01.000Z",
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-1",
            name: "shell",
            arguments: JSON.stringify({ command: ["bun", "test"], workdir: "/ws/shared/pkg-a" }),
          },
        }),
      ];
      writeFileSync(rolloutFile, `${initialLines.join("\n")}\n`, "utf8");

      const adapter = new CodexCliAdapter({ pollIntervalMs: 25 });
      const sessionA = CodexCliAdapter.descriptorForFile(rolloutFile);
      const sessionB = CodexCliAdapter.descriptorForFile(rolloutFile);

      const historyA = await adapter.readHistory(sessionA);
      expect(historyA).toHaveLength(1);
      expect(historyA[0]!.id).toBe("codex-2:call");

      // Append records AFTER sessionA.readHistory() and BEFORE sessionB.readHistory().
      const betweenLines = [
        JSON.stringify({
          timestamp: "2026-12-07T01:00:02.000Z",
          type: "event_msg",
          payload: { type: "agent_message", message: "Arrived between A and B" },
        }),
        JSON.stringify({
          timestamp: "2026-12-07T01:00:03.000Z",
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-2",
            name: "shell",
            arguments: JSON.stringify({ command: ["bun", "run", "lint"], workdir: "/ws/shared/pkg-b" }),
          },
        }),
      ];
      appendFileSync(rolloutFile, `${betweenLines.join("\n")}\n`, "utf8");

      const historyB = await adapter.readHistory(sessionB);
      expect(historyB).toHaveLength(3);
      expect(historyB.map((e) => e.id)).toEqual(["codex-2:call", "codex-3:agent", "codex-4:call"]);

      const liveA: RawAgentEvent[] = [];
      const liveB: RawAgentEvent[] = [];
      const stopA = await adapter.watch(sessionA, (ev) => liveA.push(ev));
      const stopB = await adapter.watch(sessionB, (ev) => liveB.push(ev));

      try {
        await waitFor(() => liveA.length >= 2);

        // Append completions after both watchers are active to verify both kept their own parser state.
        const completionLines = [
          JSON.stringify({
            timestamp: "2026-12-07T01:00:04.000Z",
            type: "response_item",
            payload: {
              type: "function_call_output",
              call_id: "call-1",
              output: "pkg-a ok",
            },
          }),
          JSON.stringify({
            timestamp: "2026-12-07T01:00:05.000Z",
            type: "response_item",
            payload: {
              type: "function_call_output",
              call_id: "call-2",
              output: "pkg-b ok",
            },
          }),
        ];
        appendFileSync(rolloutFile, `${completionLines.join("\n")}\n`, "utf8");

        await waitFor(() => liveA.length >= 4 && liveB.length >= 2);

        expect(liveA).toHaveLength(4);
        expect(liveA[0]).toMatchObject({
          id: "codex-3:agent",
          kind: "message",
          role: "assistant",
          text: "Arrived between A and B",
          context: { repoPath: "/ws/shared", branch: "feat/isolated" },
        });
        expect(liveA[1]).toMatchObject({
          id: "codex-4:call",
          kind: "tool_call",
          toolName: "shell",
          context: { repoPath: "/ws/shared/pkg-b", branch: "feat/isolated" },
        });
        expect(liveA[2]).toMatchObject({
          id: "codex-5:out",
          kind: "tool_call",
          toolName: "shell",
          summary: "shell: bun test (completed)",
          context: { repoPath: "/ws/shared/pkg-a", branch: "feat/isolated" },
        });
        expect(liveA[3]).toMatchObject({
          id: "codex-6:out",
          kind: "tool_call",
          toolName: "shell",
          summary: "shell: bun run lint (completed)",
          context: { repoPath: "/ws/shared/pkg-b", branch: "feat/isolated" },
        });

        // Consumer B must NOT duplicate the between-records and must keep its own parser state.
        expect(liveB).toHaveLength(2);
        expect(liveB[0]).toMatchObject({
          id: "codex-5:out",
          kind: "tool_call",
          toolName: "shell",
          summary: "shell: bun test (completed)",
          context: { repoPath: "/ws/shared/pkg-a", branch: "feat/isolated" },
        });
        expect(liveB[1]).toMatchObject({
          id: "codex-6:out",
          kind: "tool_call",
          toolName: "shell",
          summary: "shell: bun run lint (completed)",
          context: { repoPath: "/ws/shared/pkg-b", branch: "feat/isolated" },
        });

        const idsA = [...historyA, ...liveA].map((e) => e.id);
        const idsB = [...historyB, ...liveB].map((e) => e.id);
        expect(new Set(idsA).size).toBe(idsA.length);
        expect(new Set(idsB).size).toBe(idsB.length);
      } finally {
        await stopA();
        await stopB();
      }
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("consumes pending handoff on explicit startOffset watch so a later ordinary watch does not replay it", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "peekfeed-codex-handoff-explicit-"));
    const rolloutFile = join(tempDir, "rollout-explicit-offset.jsonl");

    try {
      const initialLines = [
        JSON.stringify({
          timestamp: "2026-12-07T01:10:00.000Z",
          type: "session_meta",
          payload: { cwd: "/ws/explicit", git: { branch: "feat/explicit" } },
        }),
        JSON.stringify({
          timestamp: "2026-12-07T01:10:01.000Z",
          type: "event_msg",
          payload: { type: "agent_message", message: "History message" },
        }),
      ];
      writeFileSync(rolloutFile, `${initialLines.join("\n")}\n`, "utf8");

      const adapter = new CodexCliAdapter({ pollIntervalMs: 25 });
      const sessionA = CodexCliAdapter.descriptorForFile(rolloutFile);

      const history = await adapter.readHistory(sessionA);
      expect(history).toHaveLength(1);
      expect(history[0]).toMatchObject({
        id: "codex-2:agent",
        kind: "message",
        text: "History message",
      });

      // Append a record that would be replayed if the stale handoff survived an explicit-offset watch.
      appendFileSync(
        rolloutFile,
        `${JSON.stringify({
          timestamp: "2026-12-07T01:10:02.000Z",
          type: "event_msg",
          payload: { type: "agent_message", message: "Between history and explicit watch" },
        })}\n`,
        "utf8",
      );

      // Watch with explicit startOffset on sessionA: must bypass AND clear the pending handoff.
      sessionA.startOffset = 0;
      const explicitEvents: RawAgentEvent[] = [];
      const stopExplicit = await adapter.watch(sessionA, (ev) => explicitEvents.push(ev));
      try {
        await waitFor(() => explicitEvents.length >= 2);
        expect(explicitEvents).toHaveLength(2);
        expect(explicitEvents.map((e) => (e.kind === "message" ? e.text : ""))).toEqual([
          "History message",
          "Between history and explicit watch",
        ]);
      } finally {
        await stopExplicit();
      }

      // Subsequent ordinary watch without startOffset must start fresh at EOF, NOT replay the stale handoff.
      sessionA.startOffset = undefined;
      const ordinaryEvents: RawAgentEvent[] = [];
      const stopOrdinary = await adapter.watch(sessionA, (ev) => ordinaryEvents.push(ev));
      try {
        appendFileSync(
          rolloutFile,
          `${JSON.stringify({
            timestamp: "2026-12-07T01:10:03.000Z",
            type: "event_msg",
            payload: { type: "agent_message", message: "Live after ordinary watch" },
          })}\n`,
          "utf8",
        );

        await waitFor(() => ordinaryEvents.length >= 1);
        expect(ordinaryEvents).toHaveLength(1);
        expect(ordinaryEvents[0]).toMatchObject({
          id: "codex-1:agent",
          kind: "message",
          role: "assistant",
          text: "Live after ordinary watch",
        });
        expect(ordinaryEvents[0]!.context?.repoPath).toBeUndefined();
        expect(ordinaryEvents[0]!.context?.branch).toBeUndefined();
      } finally {
        await stopOrdinary();
      }
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});

describe("PathSourceBlocklist .t3/worktrees & dot-segment bypass hardening", () => {
  const blocklist = new PathSourceBlocklist({
    extraDenyPatterns: ["**/private-vault/**"],
  });

  test("blocks denied parent directories prefixing .t3/worktrees and nested/short worktree paths", () => {
    const blocked = [
      "/home/alice/.ssh/.t3/worktrees/proj/branch/key.txt",
      "/home/alice/.t3/userdata/.t3/worktrees/proj/branch/tokens.txt",
      "/home/alice/.claude/.t3/worktrees/proj/branch/notes.txt",
      "/home/alice/.gemini/.t3/worktrees/proj/branch/brain.md",
      "/home/alice/.codex/.t3/worktrees/proj/branch/rollout.jsonl",
      "/home/alice/private-vault/.t3/worktrees/proj/branch/secret.ts",
      "~/.ssh/.t3/worktrees/proj/branch/key.txt",
      String.raw`C:\Users\alice\.ssh\.t3\worktrees\proj\branch\key.txt`,
      "/home/alice/.t3/worktrees/a/b/.t3/worktrees/c/d/x.ts",
      "/home/alice/.t3/worktrees/.t3/worktrees/c/d/x.ts",
      "/home/alice/.t3/worktrees",
      "/home/alice/.t3/worktrees/onlyone",
      "/home/alice/.t3/worktrees/single-file.txt",
      "/home/alice/.t3/worktrees/./secret.txt",
      "/home/alice/.t3/worktrees/./.",
      "/home/alice/.t3/worktrees/myrepo/.",
      "/home/alice/.t3/worktrees/myrepo/feat-demo/.t3",
      "/home/alice/.t3/worktrees/myrepo/feat-demo/.env",
      "/home/alice/.t3/worktrees/myrepo/feat-demo/../../../userdata/state.json",
    ];

    for (const candidate of blocked) {
      expect(blocklist.isBlockedPath(candidate)).toBe(true);
    }
  });

  test("blocks trailing /. and interior /./ dot-segment bypasses while keeping .. traversal blocked", () => {
    const blocked = [
      ".env/.",
      "/repo/.env/.",
      "/repo/.env/./.",
      "sub/./.env",
      "./.env/.",
      "config/credentials.json/.",
      "/home/alice/credentials.json/./",
      String.raw`C:\repo\.env\.`,
      "~/.ssh/.",
      "~/./.ssh/id_rsa/.",
      "/home/alice/.ssh/../foo",
      "/home/alice/.claude/../bar.ts",
      "/home/alice/.t3/worktrees/myrepo/feat-demo/.env/.",
    ];

    for (const candidate of blocked) {
      expect(blocklist.isBlockedPath(candidate)).toBe(true);
    }

    expect(blocklist.containsBlockedPathReference("cat .env/.")).toBe(true);
    expect(blocklist.containsBlockedPathReference("cat config/credentials.json/.")).toBe(true);
  });

  test("still allows valid T3 worktree project files and normal paths", () => {
    const allowed = [
      "/home/alice/.t3/worktrees/myrepo/feat-demo/src/app.ts",
      "/home/alice/.t3/worktrees/myrepo/feat-demo",
      ".t3/worktrees/myrepo/feat-demo/src/index.ts",
      String.raw`C:\Users\alice\.t3\worktrees\myrepo\feat-demo\src\app.ts`,
      "/home/alice/.t3/worktrees/myrepo/feat-demo/./src/./app.ts",
      "/repo/src/index.ts",
      "./src/app.ts",
    ];

    for (const candidate of allowed) {
      expect(blocklist.isBlockedPath(candidate)).toBe(false);
    }
  });

  test("preserves anchored custom extraDenyPatterns against absolute .t3/worktrees paths while enforcing outer ancestor blocks", () => {
    const anchoredBlocklist = new PathSourceBlocklist({
      extraDenyPatterns: ["project/branch/private/**"],
    });

    expect(
      anchoredBlocklist.isBlockedPath("/home/alice/.t3/worktrees/project/branch/private/secret.txt"),
    ).toBe(true);
    expect(
      anchoredBlocklist.isBlockedPath("/home/alice/.t3/worktrees/project/branch/private"),
    ).toBe(true);
    expect(
      anchoredBlocklist.isBlockedPath(
        String.raw`C:\Users\alice\.t3\worktrees\project\branch\private\secret.txt`,
      ),
    ).toBe(true);
    expect(
      anchoredBlocklist.isBlockedPath(".t3/worktrees/project/branch/private/secret.txt"),
    ).toBe(true);

    // Outer denied ancestors still stay blocked even for non-private paths inside the worktree.
    expect(
      anchoredBlocklist.isBlockedPath("/home/alice/.ssh/.t3/worktrees/project/branch/src/app.ts"),
    ).toBe(true);
    expect(
      anchoredBlocklist.isBlockedPath(
        "/home/alice/.t3/userdata/.t3/worktrees/project/branch/src/app.ts",
      ),
    ).toBe(true);

    // Non-matching paths inside the worktree remain allowed.
    expect(
      anchoredBlocklist.isBlockedPath("/home/alice/.t3/worktrees/project/branch/src/app.ts"),
    ).toBe(false);
    expect(
      anchoredBlocklist.isBlockedPath(
        "/home/alice/.t3/worktrees/other-project/branch/private/note.txt",
      ),
    ).toBe(false);
  });
});
