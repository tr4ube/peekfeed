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

  rescrub(redact: (text: string) => string): void {
    for (const node of this.nodes.values()) {
      node.title = redact(node.title);
      if (node.finalSummary !== undefined) {
        node.finalSummary = redact(node.finalSummary);
      }
      const nextFiles = new Set<string>();
      for (const filePath of node.touchedFiles) {
        nextFiles.add(redact(filePath));
      }
      node.touchedFiles = nextFiles;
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
