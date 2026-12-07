import type { ProjectedStreamEvent, SubagentStatus, SubagentTrack } from "./model.ts";

export interface SubagentRawIdentifiers {
  childId?: string;
  parentEventId?: string;
  parentChildId?: string;
}

interface MutableSubagentNode {
  childId: string;
  parentEventId: string;
  parentChildId?: string;
  rawChildId: string;
  rawParentEventId: string;
  rawParentChildId?: string;
  title: string;
  status: SubagentStatus;
  touchedFiles: Set<string>;
  finalSummary?: string;
  startedAt: number;
  updatedAt: number;
}

export class SubagentTracker {
  private readonly nodes = new Map<string, MutableSubagentNode>();

  applyProjectedEvent(event: ProjectedStreamEvent, rawIdentifiers?: SubagentRawIdentifiers): void {
    if (event.kind !== "subagent_summary") {
      return;
    }

    const { payload, ts } = event;
    const existing = this.nodes.get(payload.childId);

    if (!existing) {
      this.nodes.set(payload.childId, {
        childId: payload.childId,
        parentEventId: payload.parentEventId,
        parentChildId: payload.parentChildId,
        rawChildId: rawIdentifiers?.childId ?? payload.childId,
        rawParentEventId: rawIdentifiers?.parentEventId ?? payload.parentEventId,
        rawParentChildId:
          payload.parentChildId !== undefined
            ? (rawIdentifiers?.parentChildId ?? payload.parentChildId)
            : undefined,
        title: payload.title,
        status: payload.status,
        touchedFiles: new Set(payload.touchedFiles),
        finalSummary: payload.summary,
        startedAt: ts,
        updatedAt: ts,
      });
      return;
    }

    existing.title = payload.title || existing.title;
    existing.status = payload.status;
    existing.updatedAt = Math.max(existing.updatedAt, ts);
    for (const filePath of payload.touchedFiles) {
      existing.touchedFiles.add(filePath);
    }
    if (payload.summary !== undefined) {
      existing.finalSummary = payload.summary;
    }
  }

  getCanonicalRawParentEventId(parentEventId: string): string | undefined {
    for (const node of this.nodes.values()) {
      if (node.parentEventId === parentEventId || node.rawParentEventId === parentEventId) {
        return node.rawParentEventId;
      }
    }
    return undefined;
  }

  getCanonicalRawChildId(childId: string): string | undefined {
    const direct = this.nodes.get(childId);
    if (direct) {
      return direct.rawChildId;
    }
    for (const node of this.nodes.values()) {
      if (node.rawChildId === childId) {
        return node.rawChildId;
      }
      if (node.parentChildId === childId || node.rawParentChildId === childId) {
        return node.rawParentChildId;
      }
    }
    return undefined;
  }

  rescrub(
    redact: (text: string) => string,
    redactId: (id: string) => string = redact,
    redactEventId: (id: string) => string = redactId,
  ): Map<string, string> {
    const idMap = new Map<string, string>();
    const rebuilt = new Map<string, MutableSubagentNode>();
    for (const node of this.nodes.values()) {
      const nextChildId = redactId(node.rawChildId);
      if (nextChildId !== node.childId) {
        idMap.set(node.childId, nextChildId);
      }
      const nextParentChildId =
        node.rawParentChildId !== undefined ? redactId(node.rawParentChildId) : undefined;
      if (
        node.parentChildId !== undefined &&
        nextParentChildId !== undefined &&
        nextParentChildId !== node.parentChildId
      ) {
        idMap.set(node.parentChildId, nextParentChildId);
      }
      const nextParentEventId = redactEventId(node.rawParentEventId);
      const nextTitle = redact(node.title);
      const nextFinalSummary =
        node.finalSummary !== undefined ? redact(node.finalSummary) : undefined;
      const nextFiles = new Set<string>();
      for (const filePath of node.touchedFiles) {
        nextFiles.add(redact(filePath));
      }

      const existing = rebuilt.get(nextChildId);
      if (!existing) {
        rebuilt.set(nextChildId, {
          childId: nextChildId,
          parentEventId: nextParentEventId,
          parentChildId: nextParentChildId,
          rawChildId: node.rawChildId,
          rawParentEventId: node.rawParentEventId,
          rawParentChildId: node.rawParentChildId,
          title: nextTitle,
          status: node.status,
          touchedFiles: nextFiles,
          finalSummary: nextFinalSummary,
          startedAt: node.startedAt,
          updatedAt: node.updatedAt,
        });
      } else {
        existing.startedAt = Math.min(existing.startedAt, node.startedAt);
        for (const filePath of nextFiles) {
          existing.touchedFiles.add(filePath);
        }
        if (node.updatedAt >= existing.updatedAt) {
          existing.title = nextTitle || existing.title;
          existing.status = node.status;
          existing.updatedAt = node.updatedAt;
          existing.rawChildId = node.rawChildId;
          existing.parentChildId = nextParentChildId;
          existing.rawParentChildId = node.rawParentChildId;
          existing.parentEventId = nextParentEventId;
          existing.rawParentEventId = node.rawParentEventId;
          if (nextFinalSummary !== undefined) {
            existing.finalSummary = nextFinalSummary;
          }
        }
      }
    }
    this.nodes.clear();
    for (const [k, v] of rebuilt) {
      this.nodes.set(k, v);
    }
    return idMap;
  }

  remapChildIds(remapId: (id: string) => string): void {
    const rebuilt = new Map<string, MutableSubagentNode>();
    for (const node of this.nodes.values()) {
      const nextChildId = remapId(node.rawChildId);
      const nextParentChildId =
        node.rawParentChildId !== undefined ? remapId(node.rawParentChildId) : undefined;
      const existing = rebuilt.get(nextChildId);
      if (!existing) {
        rebuilt.set(nextChildId, {
          ...node,
          childId: nextChildId,
          parentChildId: nextParentChildId,
          touchedFiles: new Set(node.touchedFiles),
        });
      } else {
        existing.startedAt = Math.min(existing.startedAt, node.startedAt);
        for (const filePath of node.touchedFiles) {
          existing.touchedFiles.add(filePath);
        }
        if (node.updatedAt >= existing.updatedAt) {
          existing.title = node.title || existing.title;
          existing.status = node.status;
          existing.updatedAt = node.updatedAt;
          existing.rawChildId = node.rawChildId;
          existing.parentChildId = nextParentChildId;
          existing.rawParentChildId = node.rawParentChildId;
          if (node.finalSummary !== undefined) {
            existing.finalSummary = node.finalSummary;
          }
        }
      }
    }
    this.nodes.clear();
    for (const [k, v] of rebuilt) {
      this.nodes.set(k, v);
    }
  }

  getTrack(childId: string): SubagentTrack | undefined {
    const node = this.nodes.get(childId);
    if (!node) {
      return undefined;
    }
    return this.toSnapshot(node, []);
  }

  listFlat(): SubagentTrack[] {
    return Array.from(this.nodes.values())
      .sort((a, b) => a.startedAt - b.startedAt)
      .map((node) => this.toSnapshot(node, []));
  }

  getTree(): SubagentTrack[] {
    const childrenByParent = new Map<string, MutableSubagentNode[]>();
    const roots: MutableSubagentNode[] = [];

    for (const node of this.nodes.values()) {
      if (node.parentChildId && this.nodes.has(node.parentChildId)) {
        const list = childrenByParent.get(node.parentChildId) ?? [];
        list.push(node);
        childrenByParent.set(node.parentChildId, list);
      } else {
        roots.push(node);
      }
    }

    const build = (node: MutableSubagentNode): SubagentTrack => {
      const childNodes = (childrenByParent.get(node.childId) ?? []).sort(
        (a, b) => a.startedAt - b.startedAt,
      );
      return this.toSnapshot(node, childNodes.map(build));
    };

    return roots.sort((a, b) => a.startedAt - b.startedAt).map(build);
  }

  private toSnapshot(node: MutableSubagentNode, children: SubagentTrack[]): SubagentTrack {
    return {
      childId: node.childId,
      parentEventId: node.parentEventId,
      parentChildId: node.parentChildId,
      title: node.title,
      status: node.status,
      touchedFiles: Array.from(node.touchedFiles).sort(),
      finalSummary: node.finalSummary,
      startedAt: node.startedAt,
      updatedAt: node.updatedAt,
      children,
    };
  }
}
