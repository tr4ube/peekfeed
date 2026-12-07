export type TransportMode = "local_tunnel" | "e2e_relay";

export interface TransportHandle {
  readonly mode: TransportMode;
  readonly publicUrl: string;
  close(): Promise<void>;
}

export interface PendingTransportHandle {
  close: () => Promise<void>;
}

export interface TransportTeardownError extends Error {
  teardownFailed?: boolean;
  retryCleanup?: () => Promise<void>;
  pendingHandle?: PendingTransportHandle;
  teardownError?: unknown;
}

export type TransportErrorWithPendingHandle = Error & {
  pendingHandle?: PendingTransportHandle;
  teardownError?: unknown;
  teardownFailed?: boolean;
  retryCleanup?: () => Promise<void>;
};

export interface TransportStartOptions {
  localPort: number;
  streamId: string;
  expectedLocalPort?: number;
  /** Optional abort signal to cancel and tear down an in-flight startup. */
  signal?: AbortSignal;
  /**
   * Invoked as soon as a child process is spawned so callers retain a callable
   * retry handle if startup abort/failure teardown rejects before a handle is returned.
   */
  onSpawnedCleanup?: (cleanup: () => Promise<void>) => void | Promise<void>;
  /**
   * Optional callback invoked as soon as the underlying tunnel process is spawned,
   * before startup finishes, so callers can register cleanup immediately.
   */
  onPendingHandle?: (handle: PendingTransportHandle) => void | Promise<void>;
}

/**
 * Pluggable transport contract so v0 can ship with a local host sidecar + ephemeral
 * HTTPS/WSS tunnel (e.g. Cloudflare Quick Tunnel) and later support an E2E-encrypted
 * WebSocket relay without changing the SharedStream protocol.
 */
export interface StreamTransportAdapter {
  readonly mode: TransportMode;
  start(options: TransportStartOptions): Promise<TransportHandle>;
}
