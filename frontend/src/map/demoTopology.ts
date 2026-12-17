// ILLUSTRATIVE DEMO DATA. Not observed on any network. Shown only when the
// operator switches on "Show demo data", always with a banner, and never
// written to the database. Used to show what evidence-backed edges look like.
import type { EdgeDetail, TopoEdge, TopoNode, Topology } from "../types";

const T = "2026-01-01T09:00:00+00:00";
const OLD = "2025-12-20T09:00:00+00:00";

function node(id: string, label: string, device_class: string, ip: string, vendor: string | null = null): TopoNode {
  return {
    id, label, ip, mac: null, hostname: label, vendor, device_class, class_confidence: 0.4,
    identity_basis: "mac", identity_note: "Demo device.", last_seen: T, is_demo: true,
  };
}

const nodes: TopoNode[] = [
  node("demo-core", "demo-core-switch", "network_equipment", "10.0.0.1", "Example Networks"),
  node("demo-f1", "demo-floor1-switch", "network_equipment", "10.0.1.2", "Example Networks"),
  node("demo-f2", "demo-floor2-switch", "network_equipment", "10.0.2.2", "Example Networks"),
  node("demo-ap1", "demo-ap-101", "network_equipment", "10.0.1.10", "Example Networks"),
  node("demo-ap2", "demo-ap-201", "network_equipment", "10.0.2.10", "Example Networks"),
  node("demo-prn", "demo-printer", "printer", "10.0.1.50"),
  node("demo-c1", "demo-laptop", "client_device", "10.0.9.21"),
  node("demo-c2", "demo-phone", "client_device", "10.0.9.22"),
  node("demo-u1", "demo-unknown-host", "unknown", "10.0.9.40"),
];

type DemoEdge = TopoEdge & { evidence: EdgeDetail["evidence"] };

function edge(
  id: string, source: string, target: string, rel: TopoEdge["relationship_type"], state: TopoEdge["verification_state"],
  src: string, confidence: number, explanation: string, details: Record<string, unknown>, supports = true,
): DemoEdge {
  const at = state === "stale" ? OLD : T;
  return {
    id, source, target, relationship_type: rel, verification_state: state, confidence, evidence_source: src,
    observed_at: at, explanation, supporting_evidence: 1, contradicting_evidence: supports ? 0 : 1,
    first_observed: OLD, is_demo: true,
    evidence: [
      ...(supports ? [] : [{ id: `${id}-x`, evidence_source: src, observed_at: T, supports: false, scan_job_id: null, details: { note: "Neighbour no longer reported" } }]),
      { id: `${id}-1`, evidence_source: src, observed_at: supports ? at : OLD, supports: true, scan_job_id: null, details },
    ],
  };
}

const demoEdges: DemoEdge[] = [
  edge("demo-e1", "demo-core", "demo-f1", "physical_link", "verified", "lldp", 0.9, "Directly observed by lldp.", { local_port: "Te1/0/1", remote_port: "Te1/1/1" }),
  edge("demo-e2", "demo-core", "demo-f2", "physical_link", "stale", "cdp", 0.45, "Last confirmed by cdp more than 72 hours ago.", { local_port: "Te1/0/2" }),
  edge("demo-e3", "demo-f1", "demo-ap1", "physical_link", "verified", "lldp", 0.9, "Directly observed by lldp.", { local_port: "Gi1/0/10" }),
  edge("demo-e4", "demo-f2", "demo-ap2", "physical_link", "unverified", "manual", 0.6, "Documented by an operator; not directly observed.", { note: "From cabling sheet" }),
  edge("demo-e5", "demo-ap1", "demo-c1", "wireless_association", "verified", "controller", 0.85, "Directly observed by controller.", { ssid: "Staff" }),
  edge("demo-e6", "demo-ap2", "demo-c2", "wireless_association", "contradicted", "controller", 0.1, "Most recent controller data no longer shows this client on this AP.", { ssid: "Staff" }, false),
  edge("demo-e7", "demo-f1", "demo-prn", "inferred", "unverified", "snmp_fdb", 0.35, "Relationship type 'inferred' is never treated as verified.", { note: "MAC seen in switch forwarding table" }),
];

export const DEMO_TOPOLOGY: Topology = {
  nodes,
  edges: demoEdges.map(({ evidence: _e, ...rest }) => rest),
  hidden_edges_without_evidence: 0,
  stale_after_hours: 72,
  notice: "Illustrative demo data. Not observed on your network.",
};

export function demoEdgeDetail(id: string): EdgeDetail | undefined {
  const e = demoEdges.find((d) => d.id === id);
  if (!e) return undefined;
  const byId = (nid: string | number) => nodes.find((n) => n.id === nid)!;
  return { ...e, source_device: byId(e.source), target_device: byId(e.target) };
}
