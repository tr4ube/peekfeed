export type TransportMode = "local_tunnel" | "e2e_relay";

export interface TransportHandle {
  readonly mode: TransportMode;
  readonly publicUrl: string;
  close(): Promise<void>;
}

export interface TransportStartOptions {
  localPort: number;
  streamId: string;
  /** Optional abort signal to cancel and tear down an in-flight startup. */
  signal?: AbortSignal;
  /**
   * Optional callback invoked synchronously as soon as the underlying tunnel process is spawned,
   * before startup finishes, so callers can register cleanup immediately.
   */
  onPendingHandle?: (handle: { close: () => Promise<void> }) => void;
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
