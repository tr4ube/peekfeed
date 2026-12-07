import type { ProjectedStreamEvent, SubagentStatus, SubagentTrack } from "./model.ts";

const VALID_SUBAGENT_STATUSES = new Set<SubagentStatus>(["running", "done", "failed"]);

function safeSubagentStatus(value: unknown): SubagentStatus {
  return typeof value === "string" && VALID_SUBAGENT_STATUSES.has(value as SubagentStatus)
    ? (value as SubagentStatus)
    : "running";
}

export const MAX_SUBAGENT_TREE_DEPTH = 64;
export const MAX_TREE_DEPTH = MAX_SUBAGENT_TREE_DEPTH;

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
  private readonly parentEventIdToRaw = new Map<string, string>();
  private readonly rawParentEventIdToRaw = new Map<string, string>();
  private readonly rawChildIdToRaw = new Map<string, string>();
  private readonly parentChildIdToRaw = new Map<string, string>();
  private readonly rawParentChildIdToRaw = new Map<string, string>();

  applyProjectedEvent(event: ProjectedStreamEvent, rawIdentifiers?: SubagentRawIdentifiers): void {
    if (event.kind !== "subagent_summary") {
      return;
    }

    const { payload, ts } = event;
    const existing = this.nodes.get(payload.childId);

    if (!existing) {
      const node: MutableSubagentNode = {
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
        status: safeSubagentStatus(payload.status),
        touchedFiles: new Set(payload.touchedFiles),
        finalSummary: payload.summary,
        startedAt: ts,
        updatedAt: ts,
      };
      this.nodes.set(payload.childId, node);
      this.indexNode(node);
      return;
    }

    existing.title = payload.title || existing.title;
    existing.status = safeSubagentStatus(payload.status);
    if (Number.isFinite(ts)) {
      existing.updatedAt = Number.isFinite(existing.updatedAt) ? Math.max(existing.updatedAt, ts) : ts;
    }
    for (const filePath of payload.touchedFiles) {
      existing.touchedFiles.add(filePath);
    }
    if (payload.summary !== undefined) {
      existing.finalSummary = payload.summary;
    }
  }

  getCanonicalRawParentEventId(parentEventId: string): string | undefined {
    return (
      this.parentEventIdToRaw.get(parentEventId) ??
      this.rawParentEventIdToRaw.get(parentEventId)
    );
  }

  getCanonicalRawChildId(childId: string): string | undefined {
    const direct = this.nodes.get(childId);
    if (direct) {
      return direct.rawChildId;
    }
    return (
      this.parentChildIdToRaw.get(childId) ??
      this.rawChildIdToRaw.get(childId) ??
      this.rawParentChildIdToRaw.get(childId)
    );
  }

  hasProjectedChildId(childId: string): boolean {
    return this.nodes.has(childId) || this.parentChildIdToRaw.has(childId);
  }

  private indexNode(node: MutableSubagentNode): void {
    if (!this.parentEventIdToRaw.has(node.parentEventId)) {
      this.parentEventIdToRaw.set(node.parentEventId, node.rawParentEventId);
    }
    if (!this.rawParentEventIdToRaw.has(node.rawParentEventId)) {
      this.rawParentEventIdToRaw.set(node.rawParentEventId, node.rawParentEventId);
    }
    if (!this.rawChildIdToRaw.has(node.rawChildId)) {
      this.rawChildIdToRaw.set(node.rawChildId, node.rawChildId);
    }
    if (node.rawParentChildId !== undefined) {
      if (node.parentChildId !== undefined && !this.parentChildIdToRaw.has(node.parentChildId)) {
        this.parentChildIdToRaw.set(node.parentChildId, node.rawParentChildId);
      }
      if (!this.rawParentChildIdToRaw.has(node.rawParentChildId)) {
        this.rawParentChildIdToRaw.set(node.rawParentChildId, node.rawParentChildId);
      }
    }
  }

  private rebuildIndexes(): void {
    this.parentEventIdToRaw.clear();
    this.rawParentEventIdToRaw.clear();
    this.rawChildIdToRaw.clear();
    this.parentChildIdToRaw.clear();
    this.rawParentChildIdToRaw.clear();
    for (const node of this.nodes.values()) {
      this.indexNode(node);
    }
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
          status: safeSubagentStatus(node.status),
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
          existing.status = safeSubagentStatus(node.status);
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
    this.rebuildIndexes();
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
    this.rebuildIndexes();
  }

  getCount(): number {
    return this.nodes.size;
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

  getTree(maxDepth = MAX_SUBAGENT_TREE_DEPTH): SubagentTrack[] {
    const effectiveMaxDepth =
      Number.isFinite(maxDepth) && maxDepth >= 1 ? Math.floor(maxDepth) : MAX_SUBAGENT_TREE_DEPTH;
    const compareNodes = (a: MutableSubagentNode, b: MutableSubagentNode): number =>
      a.startedAt - b.startedAt || (a.childId < b.childId ? -1 : a.childId > b.childId ? 1 : 0);

    const childrenByParent = new Map<string, MutableSubagentNode[]>();
    const roots: MutableSubagentNode[] = [];

    for (const node of this.nodes.values()) {
      if (
        node.parentChildId &&
        node.parentChildId !== node.childId &&
        this.nodes.has(node.parentChildId)
      ) {
        const list = childrenByParent.get(node.parentChildId) ?? [];
        list.push(node);
        childrenByParent.set(node.parentChildId, list);
      } else {
        roots.push(node);
      }
    }

    const visited = new Set<string>();
    const ancestors = new Set<string>();

    const flattenSubtreeInto = (
      startNode: MutableSubagentNode,
      targetChildren: SubagentTrack[],
    ): void => {
      const flatStack: MutableSubagentNode[] = [startNode];
      while (flatStack.length > 0) {
        const cur = flatStack.pop()!;
        if (visited.has(cur.childId)) {
          continue;
        }
        visited.add(cur.childId);
        targetChildren.push(this.toSnapshot(cur, []));
        const nextChildren = (childrenByParent.get(cur.childId) ?? [])
          .filter((child) => !visited.has(child.childId))
          .sort(compareNodes);
        for (let i = nextChildren.length - 1; i >= 0; i -= 1) {
          flatStack.push(nextChildren[i]!);
        }
      }
    };

    const build = (root: MutableSubagentNode): SubagentTrack[] => {
      if (effectiveMaxDepth <= 1) {
        const flat: SubagentTrack[] = [];
        flattenSubtreeInto(root, flat);
        return flat;
      }

      interface BuildFrame {
        node: MutableSubagentNode;
        depth: number;
        childNodes: MutableSubagentNode[];
        nextChildIndex: number;
        builtChildren: SubagentTrack[];
      }

      const makeFrame = (node: MutableSubagentNode, depth: number): BuildFrame => {
        visited.add(node.childId);
        ancestors.add(node.childId);
        const childNodes = (childrenByParent.get(node.childId) ?? [])
          .filter((child) => !ancestors.has(child.childId) && !visited.has(child.childId))
          .sort(compareNodes);
        return {
          node,
          depth,
          childNodes,
          nextChildIndex: 0,
          builtChildren: [],
        };
      };

      const stack: BuildFrame[] = [];
      try {
        stack.push(makeFrame(root, 1));
        while (stack.length > 0) {
          const top = stack[stack.length - 1]!;
          if (top.nextChildIndex < top.childNodes.length) {
            const nextChild = top.childNodes[top.nextChildIndex]!;
            top.nextChildIndex += 1;
            if (ancestors.has(nextChild.childId) || visited.has(nextChild.childId)) {
              continue;
            }
            const childDepth = top.depth + 1;
            if (childDepth >= effectiveMaxDepth) {
              flattenSubtreeInto(nextChild, top.builtChildren);
            } else {
              stack.push(makeFrame(nextChild, childDepth));
            }
            continue;
          }
          stack.pop();
          ancestors.delete(top.node.childId);
          const snapshot = this.toSnapshot(top.node, top.builtChildren);
          if (stack.length === 0) {
            return [snapshot];
          }
          stack[stack.length - 1]!.builtChildren.push(snapshot);
        }
        return [this.toSnapshot(root, [])];
      } finally {
        ancestors.clear();
      }
    };

    const topLevel: Array<{ node: MutableSubagentNode; tracks: SubagentTrack[] }> = [];
    for (const root of roots.sort(compareNodes)) {
      if (!visited.has(root.childId)) {
        topLevel.push({ node: root, tracks: build(root) });
      }
    }

    if (visited.size < this.nodes.size) {
      const remaining = Array.from(this.nodes.values())
        .filter((node) => !visited.has(node.childId))
        .sort(compareNodes);

      for (const node of remaining) {
        if (visited.has(node.childId)) {
          continue;
        }
        const path: MutableSubagentNode[] = [];
        const pathIndex = new Map<string, number>();
        let cur: MutableSubagentNode | undefined = node;
        let cycleRoot: MutableSubagentNode = node;

        while (cur && !visited.has(cur.childId)) {
          const existingIdx = pathIndex.get(cur.childId);
          if (existingIdx !== undefined) {
            cycleRoot = path[existingIdx]!;
            for (let i = existingIdx + 1; i < path.length; i += 1) {
              const candidate = path[i]!;
              if (compareNodes(candidate, cycleRoot) < 0) {
                cycleRoot = candidate;
              }
            }
            break;
          }
          pathIndex.set(cur.childId, path.length);
          path.push(cur);
          cur =
            cur.parentChildId && cur.parentChildId !== cur.childId
              ? this.nodes.get(cur.parentChildId)
              : undefined;
        }

        if (!visited.has(cycleRoot.childId)) {
          topLevel.push({ node: cycleRoot, tracks: build(cycleRoot) });
        }
      }
    }

    topLevel.sort((a, b) => compareNodes(a.node, b.node));
    return topLevel.flatMap((entry) => entry.tracks);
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
