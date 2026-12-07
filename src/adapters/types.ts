import type { PublisherKind, RawAgentEvent } from "../core/model.ts";
import type { FileStatId } from "./stat-id.ts";

export interface SessionDescriptor {
  kind: PublisherKind;
  sessionId: string;
  title?: string;
  cwd?: string;
  startedAt?: number;
  updatedAt?: number;
  sourceLocation: string;
  /** Optional pinned device/inode identity verified via exact 64-bit fstat on the open fd. */
  pinnedDev?: FileStatId;
  pinnedIno?: FileStatId;
  /** Optional starting byte offset when resuming right after a bounded history read. */
  startOffset?: number;
  /** Optional workspace root; when set, adapters enforce record-level containment before emitting any event. */
  workspaceRoot?: string;
}

export interface PublisherAdapter {
  readonly kind: PublisherKind;
  discoverSessions(): Promise<SessionDescriptor[]>;
  /**
   * Read historical events (for `cutoff: { mode: "all" }` + pre-share redaction preview).
   */
  readHistory(session: SessionDescriptor): Promise<RawAgentEvent[]>;
  /**
   * Stream new events in real time; returns an unsubscribe/stop handle.
   */
  watch(
    session: SessionDescriptor,
    onEvent: (event: RawAgentEvent) => void,
    onError?: (error: Error) => void,
  ): Promise<() => Promise<void> | void>;
}
