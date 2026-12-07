export type TransportMode = "local_tunnel" | "e2e_relay";

export class TunnelTerminationError extends Error {
  readonly code = "TUNNEL_TERMINATION_FAILED" as const;
  readonly retryClose?: () => Promise<void>;
  constructor(
    message: string,
    options?: { cause?: unknown; retryClose?: () => Promise<void> },
  ) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "TunnelTerminationError";
    if (options?.retryClose) {
      this.retryClose = options.retryClose;
    }
  }
}

export interface TransportHandle {
  readonly mode: TransportMode;
  readonly publicUrl: string;
  close(): Promise<void>;
}

/**
 * Pluggable transport contract so v0 can ship with a local host sidecar + ephemeral
 * HTTPS/WSS tunnel (e.g. Cloudflare Quick Tunnel) and later support an E2E-encrypted
 * WebSocket relay without changing the SharedStream protocol.
 */
export interface StreamTransportAdapter {
  readonly mode: TransportMode;
  start(options: { localPort: number; streamId: string; signal?: AbortSignal }): Promise<TransportHandle>;
}
