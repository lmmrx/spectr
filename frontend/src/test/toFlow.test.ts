import { describe, expect, it } from "vitest";
import { DEMO_TOPOLOGY, demoEdgeDetail } from "../map/demoTopology";
import { edgeStyle, toFlow } from "../map/toFlow";
import { normalizeCidr } from "../lib";
import type { TopoEdge, Topology } from "../types";
import { node } from "./mockApi";

function edge(id: number, source: number, target: number, extra: Partial<TopoEdge> = {}): TopoEdge {
  return {
    id, source, target, relationship_type: "physical_link", verification_state: "verified", confidence: 0.9,
    evidence_source: "lldp", observed_at: "2026-10-28T10:00:00+00:00", explanation: "", supporting_evidence: 1,
    contradicting_evidence: 0, first_observed: "2026-10-28T10:00:00+00:00", is_demo: false, ...extra,
  };
}

const base: Omit<Topology, "nodes" | "edges"> = { hidden_edges_without_evidence: 0, stale_after_hours: 72, notice: "" };

describe("toFlow", () => {
  it("never invents edges: same-subnet devices stay unconnected", () => {
    const topo: Topology = { ...base, nodes: [node(1, "a"), node(2, "b"), node(3, "c")], edges: [] };
    const flow = toFlow(topo, { hideUnconnected: false });
    expect(flow.nodes).toHaveLength(3);
    expect(flow.edges).toHaveLength(0);
    expect(flow.nodes.every((n) => !n.data.connected)).toBe(true);
  });

  it("draws exactly the API's edges and drops edges to unknown nodes", () => {
    const topo: Topology = { ...base, nodes: [node(1, "a"), node(2, "b")], edges: [edge(10, 1, 2), edge(11, 1, 99)] };
    const flow = toFlow(topo, { hideUnconnected: false });
    expect(flow.edges.map((e) => e.id)).toEqual(["e-10"]);
  });

  it("can hide unconnected devices", () => {
    const topo: Topology = { ...base, nodes: [node(1, "a"), node(2, "b"), node(3, "c")], edges: [edge(10, 1, 2)] };
    expect(toFlow(topo, { hideUnconnected: true }).nodes.map((n) => n.id).sort()).toEqual(["1", "2"]);
  });

  it("labels every edge with type and verification in words", () => {
    const topo: Topology = {
      ...base,
      nodes: [node(1, "a"), node(2, "b")],
      edges: [edge(10, 1, 2, { verification_state: "stale", relationship_type: "wireless_association" })],
    };
    const [e] = toFlow(topo, { hideUnconnected: false }).edges;
    expect(e!.label).toBe("Wireless association · stale");
    expect(e!.ariaLabel).toContain("evidence from lldp");
  });

  it("styles verification states distinctly", () => {
    const styles = (["verified", "unverified", "stale", "contradicted"] as const).map(
      (s) => edgeStyle(edge(1, 1, 2, { verification_state: s })).strokeDasharray,
    );
    expect(new Set(styles).size).toBe(4);
    expect(edgeStyle(edge(1, 1, 2, { verification_state: "contradicted" })).stroke).toBe("var(--bad)");
  });

  it("places nodes deterministically without overlap", () => {
    const nodes = Array.from({ length: 20 }, (_, i) => node(i + 1, `n${i}`));
    const flow = toFlow({ ...base, nodes, edges: [] }, { hideUnconnected: false });
    const keys = flow.nodes.map((n) => `${n.position.x},${n.position.y}`);
    expect(new Set(keys).size).toBe(20);
    expect(toFlow({ ...base, nodes, edges: [] }, { hideUnconnected: false }).nodes.map((n) => n.position)).toEqual(
      flow.nodes.map((n) => n.position),
    );
  });
});

describe("demo data", () => {
  it("is fully marked as demo and every edge has evidence", () => {
    expect(DEMO_TOPOLOGY.nodes.every((n) => n.is_demo && String(n.id).startsWith("demo-"))).toBe(true);
    for (const e of DEMO_TOPOLOGY.edges) {
      expect(e.is_demo).toBe(true);
      expect(demoEdgeDetail(String(e.id))!.evidence.length).toBeGreaterThan(0);
    }
  });
});

describe("normalizeCidr", () => {
  it.each([
    ["192.168.10.77/24", "192.168.10.0/24", 256],
    [" 10.0.0.0/22 ", "10.0.0.0/22", 1024],
    ["172.16.5.9/32", "172.16.5.9/32", 1],
  ])("%s -> %s", (input, cidr, count) => {
    expect(normalizeCidr(input)).toEqual({ cidr, count });
  });
  it.each(["192.168.1.0", "300.1.1.0/24", "1.2.3.4/33", "fe80::/64", "1.2.3.4/24; rm"])("rejects %s", (s) => {
    expect(normalizeCidr(s)).toBeNull();
  });
});
