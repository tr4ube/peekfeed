export type TransportMode = "local_tunnel" | "e2e_relay";

export class TunnelTerminationError extends Error {
  readonly code = "TUNNEL_TERMINATION_FAILED" as const;
  readonly retryClose?: () => Promise<void>;
  readonly pendingHandle?: PendingTransportHandle;
  readonly teardownError?: unknown;
  constructor(
    message: string,
    options?: {
      cause?: unknown;
      retryClose?: () => Promise<void>;
      pendingHandle?: PendingTransportHandle;
      teardownError?: unknown;
    },
  ) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "TunnelTerminationError";
    if (options?.retryClose) {
      this.retryClose = options.retryClose;
    }
    if (options?.pendingHandle) {
      this.pendingHandle = options.pendingHandle;
    } else if (options?.retryClose) {
      this.pendingHandle = { close: options.retryClose };
    }
    if (options?.teardownError !== undefined) {
      this.teardownError = options.teardownError;
    }
  }
}

export interface TransportHandle {
  readonly mode: TransportMode;
  readonly publicUrl: string;
  close(): Promise<void>;
}

export interface PendingTransportHandle {
  close: () => Promise<void>;
}

export type TransportErrorWithPendingHandle = Error & {
  pendingHandle?: PendingTransportHandle;
  teardownError?: unknown;
};

export interface TransportStartOptions {
  localPort: number;
  streamId: string;
  /** Optional abort signal to cancel and tear down an in-flight startup. */
  signal?: AbortSignal;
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
