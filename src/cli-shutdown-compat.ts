import type { TransportHandle, TransportTeardownError } from "./transport/types.ts";
import { sanitizeTerminalText } from "./tui/host-tui.ts";

export interface GetterShareCleanupTargets {
  abortStartup?: () => void;
  waitForPendingTransport?: () => Promise<void>;
  getPendingTransportCleanup?: () => (() => Promise<void>) | undefined;
  clearPendingTransportCleanup?: () => void;
  getRemoveHostMetadata: () => (() => void) | undefined;
  clearRemoveHostMetadata: () => void;
  stopSidecars: () => void;
  getAdapterStops: () => Array<() => Promise<void> | void>;
  setAdapterStops: (remaining: Array<() => Promise<void> | void>) => void;
  getTransportHandle: () => TransportHandle | undefined;
  clearTransportHandle: () => void;
  closeGuestSidecar: () => Promise<void>;
  closeHostServer: () => Promise<void>;
}

function isTransportTeardownFailure(err: unknown): err is TransportTeardownError {
  return (
    typeof err === "object" &&
    err !== null &&
    (err as { teardownFailed?: unknown }).teardownFailed === true
  );
}

export interface TransportStartupTracker {
  readonly signal: AbortSignal;
  start(
    startFn: (
      signal: AbortSignal,
      onSpawnedCleanup: (cleanup: () => Promise<void>) => void,
    ) => Promise<TransportHandle>,
  ): Promise<TransportHandle>;
  abortStartup(reason?: Error): void;
  waitForPendingStart(): Promise<void>;
  getPendingTransportCleanup(): (() => Promise<void>) | undefined;
  clearPendingTransportCleanup(): void;
  getTransportHandle(): TransportHandle | undefined;
  clearTransportHandle(): void;
}

/**
 * Tracks an in-flight transport startup so shutdown can abort it, await its internal teardown,
 * and retain a callable retry handle if startup teardown fails before a TransportHandle exists.
 */
export function createTransportStartupTracker(): TransportStartupTracker {
  const abortController = new AbortController();
  let transportHandle: TransportHandle | undefined;
  let pendingTransportStart: Promise<void> | undefined;
  let pendingTransportCleanup: (() => Promise<void>) | undefined;

  return {
    get signal() {
      return abortController.signal;
    },
    abortStartup(reason = new Error("Share startup interrupted")) {
      if (!abortController.signal.aborted) {
        abortController.abort(reason);
      }
    },
    waitForPendingStart() {
      return pendingTransportStart ?? Promise.resolve();
    },
    getPendingTransportCleanup() {
      return pendingTransportCleanup;
    },
    clearPendingTransportCleanup() {
      pendingTransportCleanup = undefined;
    },
    getTransportHandle() {
      return transportHandle;
    },
    clearTransportHandle() {
      transportHandle = undefined;
    },
    async start(startFn) {
      let attemptCleanup: (() => Promise<void>) | undefined;
      const onSpawnedCleanup = (cleanup: () => Promise<void>) => {
        attemptCleanup = cleanup;
        pendingTransportCleanup = cleanup;
      };
      const startPromise = startFn(abortController.signal, onSpawnedCleanup);
      const tracked = startPromise.then(
        (handle) => {
          if (!transportHandle) {
            transportHandle = handle;
          }
          if (pendingTransportCleanup === attemptCleanup) {
            pendingTransportCleanup = undefined;
          }
        },
        (err) => {
          if (isTransportTeardownFailure(err)) {
            const retryFn =
              typeof err.retryCleanup === "function" ? err.retryCleanup : attemptCleanup;
            pendingTransportCleanup = retryFn ?? (() => Promise.reject(err));
            throw err;
          }
          if (pendingTransportCleanup === attemptCleanup) {
            pendingTransportCleanup = undefined;
          }
        },
      );
      // Observe `tracked` so a startup teardown failure without a concurrent shutdown never
      // emits an unhandled promise rejection.
      tracked.catch(() => {});
      pendingTransportStart = tracked;
      try {
        const handle = await startPromise;
        transportHandle = handle;
        if (pendingTransportCleanup === attemptCleanup) {
          pendingTransportCleanup = undefined;
        }
        return handle;
      } finally {
        if (pendingTransportStart === tracked) {
          pendingTransportStart = undefined;
        }
      }
    },
  };
}

/**
 * Attempts every teardown step (startup abort, host metadata cleanup, sidecar termination,
 * pending transport teardown, adapter stops, tunnel transport close, and both HTTP listeners)
 * using settlement so one failure never skips remaining cleanups. Retains failed cleanups for
 * retry and propagates any failure.
 */
export async function cleanupShareResourcesWithGetters(targets: GetterShareCleanupTargets): Promise<void> {
  const errors: Error[] = [];
  const pushError = (err: unknown) => {
    errors.push(err instanceof Error ? err : new Error(String(err)));
  };

  if (targets.abortStartup) {
    try {
      targets.abortStartup();
    } catch (err) {
      pushError(err);
    }
  }

  const removeMeta = targets.getRemoveHostMetadata();
  if (removeMeta) {
    try {
      removeMeta();
      targets.clearRemoveHostMetadata();
    } catch (err) {
      pushError(err);
    }
  }

  try {
    targets.stopSidecars();
  } catch (err) {
    pushError(err);
  }

  let pendingStartFailed = false;
  if (targets.waitForPendingTransport) {
    try {
      await targets.waitForPendingTransport();
    } catch (err) {
      pendingStartFailed = true;
      pushError(err);
    }
  }

  const stops = targets.getAdapterStops();
  const transport = targets.getTransportHandle();
  const pendingTransportCleanup =
    !transport && !pendingStartFailed ? targets.getPendingTransportCleanup?.() : undefined;

  const [adapterResults, transportResult, pendingCleanupResult, guestResult, hostResult] =
    await Promise.all([
      Promise.allSettled(stops.map((stop) => Promise.resolve().then(() => stop()))),
      transport
        ? Promise.resolve()
            .then(() => transport.close())
            .then(
              () => ({ status: "fulfilled" as const }),
              (reason) => ({ status: "rejected" as const, reason }),
            )
        : Promise.resolve({ status: "fulfilled" as const }),
      pendingTransportCleanup
        ? Promise.resolve()
            .then(() => pendingTransportCleanup())
            .then(
              () => ({ status: "fulfilled" as const }),
              (reason) => ({ status: "rejected" as const, reason }),
            )
        : Promise.resolve({ status: "fulfilled" as const }),
      Promise.resolve()
        .then(() => targets.closeGuestSidecar())
        .then(
          () => ({ status: "fulfilled" as const }),
          (reason) => ({ status: "rejected" as const, reason }),
        ),
      Promise.resolve()
        .then(() => targets.closeHostServer())
        .then(
          () => ({ status: "fulfilled" as const }),
          (reason) => ({ status: "rejected" as const, reason }),
        ),
    ]);

  const remainingStops: Array<() => Promise<void> | void> = [];
  for (let i = 0; i < adapterResults.length; i += 1) {
    const result = adapterResults[i]!;
    if (result.status === "rejected") {
      remainingStops.push(stops[i]!);
      pushError(result.reason);
    }
  }
  targets.setAdapterStops(remainingStops);

  if (transportResult.status === "fulfilled") {
    if (transport) {
      targets.clearTransportHandle();
    }
  } else {
    pushError(transportResult.reason);
  }

  if (pendingCleanupResult.status === "fulfilled") {
    if (pendingTransportCleanup) {
      targets.clearPendingTransportCleanup?.();
    }
  } else {
    pushError(pendingCleanupResult.reason);
  }

  if (guestResult.status === "rejected") {
    pushError(guestResult.reason);
  }
  if (hostResult.status === "rejected") {
    pushError(hostResult.reason);
  }

  if (errors.length === 1) {
    throw errors[0]!;
  }
  if (errors.length > 1) {
    throw new AggregateError(
      errors,
      `Teardown failed: ${errors.map((e) => e.message).join("; ")}`,
    );
  }
}

/**
 * Coordinates idempotent shutdown while resetting the in-flight guard on failure so a subsequent
 * call or signal can retry teardown instead of silently dropping it.
 */
export function createShutdownHandler(options: {
  beforeCleanup?: () => void;
  cleanup: () => Promise<void>;
  onSuccess?: () => void;
  onFailure?: (error: Error) => void;
}): () => Promise<void> {
  let inFlight: Promise<void> | undefined;
  let completed = false;

  return () => {
    if (completed) {
      return Promise.resolve();
    }
    if (inFlight) {
      return inFlight;
    }
    const attempt = (async () => {
      const errors: Error[] = [];
      const pushError = (err: unknown) => {
        errors.push(err instanceof Error ? err : new Error(String(err)));
      };
      try {
        options.beforeCleanup?.();
      } catch (err) {
        pushError(err);
      }
      try {
        await options.cleanup();
      } catch (err) {
        pushError(err);
      }
      if (errors.length === 1) {
        throw errors[0]!;
      }
      if (errors.length > 1) {
        throw new AggregateError(
          errors,
          `Shutdown failed: ${errors.map((e) => e.message).join("; ")}`,
        );
      }
      completed = true;
      options.onSuccess?.();
    })().catch((err) => {
      const error = err instanceof Error ? err : new Error(String(err));
      if (inFlight === attempt) {
        inFlight = undefined;
      }
      options.onFailure?.(error);
      throw error;
    });
    inFlight = attempt;
    return attempt;
  };
}

/**
 * Wraps a shutdown handler so fire-and-forget callbacks (signal handlers, timers, TUI keys)
 * never trigger unhandled promise rejections while keeping retryability intact.
 */
export function createSafeShutdownTrigger(shutdown: () => Promise<void>): () => void {
  const trigger = () => {
    void shutdown().catch(() => {
      // Failure is logged and recorded via onFailure / process.exitCode = 1; guard resets so retry works.
    });
  };
  Object.defineProperty(trigger, Symbol.for("peekfeed.selfCoordinatedShutdownTrigger"), {
    value: true,
    enumerable: false,
  });
  return trigger;
}

export interface SignalTarget {
  on(event: "SIGINT" | "SIGTERM", listener: () => void): unknown;
  off(event: "SIGINT" | "SIGTERM", listener: () => void): unknown;
}

export interface ShareShutdownControllerOptions {
  beforeCleanup?: () => void;
  cleanup: () => Promise<void>;
  isAborted: () => boolean;
  signalTarget?: SignalTarget;
  onExit?: (code: number) => void;
  onSetExitCode?: (code: number) => void;
  onErrorLog?: (message: string) => void;
  keepaliveIntervalMs?: number;
}

export interface ShareShutdownController {
  readonly shutdown: () => Promise<void>;
  readonly triggerShutdown: () => void;
  readonly installSignals: () => void;
  readonly detachSignals: () => void;
  readonly hasUnconfirmedTeardown: () => boolean;
  readonly handleStartupError: (err: unknown) => Promise<{ rethrow: boolean }>;
  readonly handlePostStartupAbort: () => Promise<void>;
}

/**
 * Coordinates SIGINT/SIGTERM lifecycle, retryable teardown, and startup-error cleanup so
 * signal handlers and the retained tunnel cleanup handle are NEVER discarded while tunnel
 * termination remains unconfirmed.
 */
export function createShareShutdownController(
  options: ShareShutdownControllerOptions,
): ShareShutdownController {
  const signalTarget = options.signalTarget ?? process;
  const onExit = options.onExit ?? ((code: number) => process.exit(code));
  const onSetExitCode =
    options.onSetExitCode ??
    ((code: number) => {
      process.exitCode = code;
    });
  const onErrorLog = options.onErrorLog ?? ((message: string) => console.error(message));
  const keepaliveIntervalMs = options.keepaliveIntervalMs ?? 60_000;

  let signalsInstalled = false;
  let startupFailed = false;
  let startupErrorCleanupActive = false;
  let unconfirmedTeardown = false;
  let lastShutdownAttempt: Promise<void> | undefined;
  let keepaliveTimer: ReturnType<typeof setInterval> | undefined;

  const clearKeepalive = () => {
    if (keepaliveTimer !== undefined) {
      clearInterval(keepaliveTimer);
      keepaliveTimer = undefined;
    }
  };

  const ensureKeepalive = () => {
    if (keepaliveTimer === undefined && keepaliveIntervalMs > 0) {
      keepaliveTimer = setInterval(() => {}, keepaliveIntervalMs);
    }
  };

  const detachSignals = () => {
    if (!signalsInstalled) {
      return;
    }
    signalsInstalled = false;
    signalTarget.off("SIGINT", triggerShutdown);
    signalTarget.off("SIGTERM", triggerShutdown);
  };

  const shutdown = createShutdownHandler({
    beforeCleanup: options.beforeCleanup,
    cleanup: options.cleanup,
    onSuccess: () => {
      unconfirmedTeardown = false;
      clearKeepalive();
      detachSignals();
      if (!startupErrorCleanupActive) {
        onExit(startupFailed ? 1 : 0);
      }
    },
    onFailure: (error) => {
      unconfirmedTeardown = true;
      onSetExitCode(1);
      ensureKeepalive();
      if (!startupErrorCleanupActive) {
        onErrorLog(
          `[peekfeed] Shutdown cleanup failed: ${sanitizeTerminalText(error.message)}`,
        );
      }
    },
  });

  const triggerShutdown = createSafeShutdownTrigger(() => {
    const attempt = shutdown();
    lastShutdownAttempt = attempt;
    return attempt;
  });

  const installSignals = () => {
    if (signalsInstalled) {
      return;
    }
    signalsInstalled = true;
    signalTarget.on("SIGINT", triggerShutdown);
    signalTarget.on("SIGTERM", triggerShutdown);
  };

  const handleStartupError = async (err: unknown): Promise<{ rethrow: boolean }> => {
    if (options.isAborted()) {
      await (lastShutdownAttempt ?? shutdown()).catch(() => {
        // Failure is logged and recorded via onFailure / exitCode = 1; signals remain installed for retry.
      });
      return { rethrow: false };
    }

    startupFailed = true;
    startupErrorCleanupActive = true;
    let cleanupErr: unknown;
    let cleanupFailed = false;
    try {
      const attempt = shutdown();
      lastShutdownAttempt = attempt;
      await attempt;
    } catch (caught) {
      cleanupFailed = true;
      cleanupErr = caught;
    } finally {
      startupErrorCleanupActive = false;
    }

    if (!cleanupFailed) {
      // Teardown is confirmed and signals were detached in onSuccess; caller may rethrow startup error.
      return { rethrow: true };
    }

    // Teardown remains unconfirmed: keep SIGINT/SIGTERM installed and keep the event loop alive
    // so a subsequent signal/retry can invoke the retained tunnel cleanup handle instead of
    // propagating to main() -> process.exit(1) and stranding a detached tunnel.
    const baseMsg = err instanceof Error ? err.message : String(err);
    const cleanupMsg = cleanupErr instanceof Error ? cleanupErr.message : String(cleanupErr);
    onSetExitCode(1);
    ensureKeepalive();
    onErrorLog(
      `[peekfeed] Error: ${sanitizeTerminalText(baseMsg)}\nCleanup failed: ${sanitizeTerminalText(cleanupMsg)}\n[peekfeed] Tunnel cleanup is still pending; send SIGINT or SIGTERM to retry teardown.`,
    );
    return { rethrow: false };
  };

  const handlePostStartupAbort = async (): Promise<void> => {
    await (lastShutdownAttempt ?? shutdown()).catch(() => {
      // Failure is logged and recorded via onFailure / exitCode = 1; signals remain installed for retry.
    });
  };

  return {
    shutdown,
    triggerShutdown,
    installSignals,
    detachSignals,
    hasUnconfirmedTeardown: () => unconfirmedTeardown,
    handleStartupError,
    handlePostStartupAbort,
  };
}
