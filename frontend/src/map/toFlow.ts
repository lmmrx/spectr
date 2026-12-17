import { MarkerType, type Edge, type Node } from "@xyflow/react";
import { DEVICE_TYPE_ORDER, REL_LABELS } from "../lib";
import type { TopoEdge, TopoNode, Topology } from "../types";

export interface DeviceNodeData extends Record<string, unknown> {
  device: TopoNode;
  connected: boolean;
}

export interface EvidenceEdgeData extends Record<string, unknown> {
  edge: TopoEdge;
}

const ROW_ORDER = DEVICE_TYPE_ORDER;
const COL_W = 200;
const ROW_H = 130;
const PER_ROW = 8;

/** Draws exactly the edges the API returned. It never adds edges of its own. */
export function toFlow(topo: Topology, opts: { hideUnconnected: boolean }): { nodes: Node<DeviceNodeData>[]; edges: Edge<EvidenceEdgeData>[] } {
  const ids = new Set(topo.nodes.map((n) => String(n.id)));
  const validEdges = topo.edges.filter((e) => ids.has(String(e.source)) && ids.has(String(e.target)));
  const connected = new Set(validEdges.flatMap((e) => [String(e.source), String(e.target)]));

  const nodes: Node<DeviceNodeData>[] = [];
  const place = (n: TopoNode, x: number, y: number) =>
    nodes.push({ id: String(n.id), type: "device", position: { x, y }, data: { device: n, connected: connected.has(String(n.id)) } });

  // Connected devices: layered by hop depth from devices with no incoming edge.
  const depth = layerDepths(topo.nodes.filter((n) => connected.has(String(n.id))).map((n) => String(n.id)), validEdges);
  const layers = new Map<number, TopoNode[]>();
  for (const n of topo.nodes) {
    const d = depth.get(String(n.id));
    if (d !== undefined) layers.set(d, [...(layers.get(d) ?? []), n]);
  }
  const widest = Math.max(0, ...[...layers.values()].map((l) => l.length));
  let row = 0;
  for (const d of [...layers.keys()].sort((a, b) => a - b)) {
    const members = layers.get(d)!.sort(byClassThenLabel);
    const offset = ((widest - members.length) * COL_W) / 2;
    members.forEach((n, i) => place(n, offset + i * COL_W, row * ROW_H));
    row++;
  }

  // Unconnected devices: grid below, grouped by class. Their position means nothing.
  if (!opts.hideUnconnected) {
    if (row > 0) row += 0.5;
    const rest = topo.nodes.filter((n) => !connected.has(String(n.id))).sort(byClassThenLabel);
    rest.forEach((n, i) => place(n, (i % PER_ROW) * COL_W, (row + Math.floor(i / PER_ROW)) * ROW_H));
  }

  const edges: Edge<EvidenceEdgeData>[] = validEdges.map((e) => ({
    id: `e-${e.id}`,
    source: String(e.source),
    target: String(e.target),
    data: { edge: e },
    label: edgeLabel(e),
    ariaLabel: `${REL_LABELS[e.relationship_type] ?? e.relationship_type}, ${e.verification_state}, evidence from ${e.evidence_source}`,
    style: edgeStyle(e),
    className: `edge-${e.verification_state}`,
    markerEnd: e.relationship_type === "wireless_association" ? undefined : { type: MarkerType.ArrowClosed },
  }));

  return { nodes, edges };
}

function byClassThenLabel(a: TopoNode, b: TopoNode): number {
  const ca = ROW_ORDER.indexOf(a.device_class);
  const cb = ROW_ORDER.indexOf(b.device_class);
  return (ca === -1 ? ROW_ORDER.length : ca) - (cb === -1 ? ROW_ORDER.length : cb) || a.label.localeCompare(b.label);
}

/** BFS depth from roots (no incoming edges). Cycles fall back to depth 0 roots. */
function layerDepths(ids: string[], edges: TopoEdge[]): Map<string, number> {
  const incoming = new Map(ids.map((id) => [id, 0]));
  const out = new Map<string, string[]>(ids.map((id) => [id, []]));
  for (const e of edges) {
    const s = String(e.source), t = String(e.target);
    out.get(s)?.push(t);
    incoming.set(t, (incoming.get(t) ?? 0) + 1);
  }
  const depth = new Map<string, number>();
  const visit = (roots: string[]) => {
    const queue = roots.filter((r) => !depth.has(r));
    queue.forEach((r) => depth.set(r, 0));
    while (queue.length) {
      const cur = queue.shift()!;
      for (const nxt of out.get(cur) ?? []) {
        if (!depth.has(nxt)) {
          depth.set(nxt, depth.get(cur)! + 1);
          queue.push(nxt);
        }
      }
    }
  };
  visit(ids.filter((id) => incoming.get(id) === 0));
  for (const id of ids) if (!depth.has(id)) visit([id]); // nodes only reachable through cycles
  return depth;
}

function edgeLabel(e: TopoEdge): string {
  return `${REL_LABELS[e.relationship_type] ?? e.relationship_type} · ${e.verification_state}`;
}

const REL_COLOR: Record<string, string> = {
  physical_link: "var(--edge-physical)",
  wireless_association: "var(--edge-wireless)",
  logical: "var(--edge-logical)",
  inferred: "var(--edge-inferred)",
  unknown: "var(--edge-inferred)",
};

/** Colour encodes relationship type; line pattern encodes verification. Labels say both in words. */
export function edgeStyle(e: TopoEdge): Record<string, string | number> {
  const dash: Record<string, string | undefined> = { verified: undefined, unverified: "8 5", stale: "2 5", contradicted: "1 6" };
  return {
    stroke: e.verification_state === "contradicted" ? "var(--bad)" : (REL_COLOR[e.relationship_type] ?? "var(--edge-inferred)"),
    strokeWidth: e.verification_state === "verified" ? 2.5 : 1.75,
    strokeDasharray: dash[e.verification_state] ?? "",
    opacity: e.verification_state === "stale" ? 0.6 : 1,
  };
}
