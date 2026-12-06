import type { ProjectedStreamEvent, SubagentStatus, SubagentTrack } from "./model.ts";

interface MutableSubagentNode {
  childId: string;
  parentEventId: string;
  parentChildId?: string;
  title: string;
  status: SubagentStatus;
  touchedFiles: Set<string>;
  finalSummary?: string;
  startedAt: number;
  updatedAt: number;
}

export class SubagentTracker {
  private readonly nodes = new Map<string, MutableSubagentNode>();

  applyProjectedEvent(event: ProjectedStreamEvent): void {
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
    const build = (node: MutableSubagentNode): SubagentTrack => {
      visited.add(node.childId);
      const childNodes = (childrenByParent.get(node.childId) ?? []).sort(
        (a, b) => a.startedAt - b.startedAt,
      );
      const children: SubagentTrack[] = [];
      for (const child of childNodes) {
        if (!visited.has(child.childId)) {
          children.push(build(child));
        }
      }
      return this.toSnapshot(node, children);
    };

    const result: SubagentTrack[] = [];
    for (const root of roots.sort((a, b) => a.startedAt - b.startedAt)) {
      if (!visited.has(root.childId)) {
        result.push(build(root));
      }
    }

    if (visited.size < this.nodes.size) {
      const remaining = Array.from(this.nodes.values())
        .filter((node) => !visited.has(node.childId))
        .sort((a, b) => a.startedAt - b.startedAt);
      for (const candidate of remaining) {
        if (visited.has(candidate.childId)) {
          continue;
        }
        const path: MutableSubagentNode[] = [];
        const seenIndex = new Map<string, number>();
        let curr: MutableSubagentNode | undefined = candidate;
        let cycleRoot = candidate;
        while (curr && !visited.has(curr.childId)) {
          const existingIdx = seenIndex.get(curr.childId);
          if (existingIdx !== undefined) {
            const cycleNodes = path.slice(existingIdx);
            cycleRoot = cycleNodes.reduce((earliest, n) =>
              n.startedAt < earliest.startedAt ? n : earliest,
            );
            break;
          }
          seenIndex.set(curr.childId, path.length);
          path.push(curr);
          curr =
            curr.parentChildId && curr.parentChildId !== curr.childId
              ? this.nodes.get(curr.parentChildId)
              : undefined;
        }
        if (!visited.has(cycleRoot.childId)) {
          result.push(build(cycleRoot));
        }
      }
      result.sort((a, b) => a.startedAt - b.startedAt);
    }

    return result;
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
