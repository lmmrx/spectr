import {
  Background,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useMemo, useState } from "react";
import { Switch } from "react-aria-components";
import { ApiError, api } from "../api";
import { EdgeDetailView } from "../components/EdgeDetailView";
import { Badge, DefList, ErrorBox, Loading, Notice, PageHeader } from "../components/ui";
import { demoEdgeDetail, DEMO_TOPOLOGY } from "../map/demoTopology";
import { toFlow, type DeviceNodeData, type EvidenceEdgeData } from "../map/toFlow";
import { CLASS_LABELS, IDENTITY_LABELS, fmtTime, pct, useApi } from "../lib";
import type { EdgeDetail, TopoNode } from "../types";

function DeviceNode({ data }: NodeProps<Node<DeviceNodeData>>) {
  const d = data.device;
  return (
    <div className={`flow-node cls-${d.device_class} ${d.is_demo ? "is-demo" : ""} ${data.connected ? "" : "unconnected"}`}>
      <Handle type="target" position={Position.Top} isConnectable={false} />
      <div className="flow-node-title">{d.label}</div>
      <div className="flow-node-sub">{d.ip ?? "no IP"}</div>
      <div className="flow-node-sub">
        {CLASS_LABELS[d.device_class] ?? d.device_class}
        {d.identity_basis !== "mac" && " · unconfirmed"}
      </div>
      {d.is_demo && <div className="flow-node-demo">DEMO</div>}
      <Handle type="source" position={Position.Bottom} isConnectable={false} />
    </div>
  );
}

const nodeTypes = { device: DeviceNode };

type Selection = { kind: "node"; node: TopoNode } | { kind: "edge"; id: string | number } | null;

export function NetworkMapPage({ initialDemo = false }: { initialDemo?: boolean }) {
  const [demo, setDemo] = useState(initialDemo);
  const [hideUnconnected, setHideUnconnected] = useState(false);
  const [sel, setSel] = useState<Selection>(null);
  const live = useApi(() => api.topology(), [], 15000);
  const topo = demo ? DEMO_TOPOLOGY : live.data;

  const flow = useMemo(() => (topo ? toFlow(topo, { hideUnconnected }) : null), [topo, hideUnconnected]);

  return (
    <>
      <PageHeader
        title="Network map"
        intro="Connections appear only when evidence supports them. Devices on the same subnet are not assumed to be connected."
        actions={
          <>
            <Switch isSelected={hideUnconnected} onChange={setHideUnconnected} className="switch">
              <span className="track" aria-hidden="true" />
              Hide devices without connections
            </Switch>
            <Switch
              isSelected={demo}
              onChange={(v) => {
                setDemo(v);
                setSel(null);
              }}
              className="switch"
            >
              <span className="track" aria-hidden="true" />
              Show demo data
            </Switch>
          </>
        }
      />
      {demo ? (
        <Notice tone="demo">
          <strong>Illustrative demo data.</strong> These devices and connections were not observed on your network. They only
          show how each kind of evidence is drawn.
        </Notice>
      ) : (
        live.data && (
          <Notice>
            {live.data.notice}
            {live.data.edges.length === 0 && live.data.nodes.length > 0 && (
              <> No evidence-backed connections exist yet, so {live.data.nodes.length} device(s) are shown unconnected.</>
            )}
          </Notice>
        )
      )}
      {!demo && <ErrorBox error={live.error} />}
      {!topo && !live.error && <Loading />}
      {flow && (
        <div className={sel ? "split map-split" : "map-split"}>
          <div className="map-wrap">
            {flow.nodes.length === 0 ? (
              <div className="map-empty">
                <p className="empty-title">{topo!.nodes.length === 0 ? "No devices yet" : "No connected devices"}</p>
                <p className="muted">
                  {topo!.nodes.length === 0 ? (
                    <>
                      Run an authorized scan from <a href="#/scans">Scans</a>.
                    </>
                  ) : (
                    "Turn off “Hide devices without connections” to see all devices."
                  )}
                </p>
              </div>
            ) : (
              <ReactFlow
                nodes={flow.nodes}
                edges={flow.edges}
                nodeTypes={nodeTypes}
                fitView
                minZoom={0.1}
                nodesDraggable
                nodesConnectable={false}
                edgesFocusable
                elementsSelectable
                onNodeClick={(_, n: Node<DeviceNodeData>) => setSel({ kind: "node", node: n.data.device })}
                onEdgeClick={(_, e: Edge<EvidenceEdgeData>) => e.data && setSel({ kind: "edge", id: e.data.edge.id })}
                proOptions={{ hideAttribution: false }}
                aria-label="Network map"
              >
                <Background gap={24} />
                <Controls showInteractive={false} />
                <MiniMap pannable zoomable bgColor="var(--surface-2)" maskColor="rgb(0 0 0 / 25%)" nodeColor="var(--muted)" />
              </ReactFlow>
            )}
          </div>
          {sel && (
            <aside className="panel" aria-label="Selection details">
              <div className="panel-head">
                <h2>{sel.kind === "node" ? "Device" : "Connection"}</h2>
                <button className="btn btn-ghost" onClick={() => setSel(null)} aria-label="Close details">
                  ×
                </button>
              </div>
              {sel.kind === "node" ? <NodeInfo node={sel.node} /> : <EdgeInfo id={sel.id} demo={demo} />}
            </aside>
          )}
        </div>
      )}
      <Legend />
    </>
  );
}

function NodeInfo({ node }: { node: TopoNode }) {
  return (
    <>
      {node.is_demo && <Badge tone="demo">Illustrative demo data</Badge>}
      <h3>{node.label}</h3>
      <DefList
        items={[
          ["IP", node.ip],
          ["MAC", node.mac ?? "Not visible"],
          ["Vendor", node.vendor],
          ["Class", `${CLASS_LABELS[node.device_class] ?? node.device_class} (${pct(node.class_confidence)})`],
          ["Identity", IDENTITY_LABELS[node.identity_basis] ?? node.identity_basis],
          ["Last seen", fmtTime(node.last_seen)],
        ]}
      />
      <p className="muted">{node.identity_note}</p>
      {!node.is_demo && (
        <p>
          <a href={`#/devices/${node.id}`}>Why this device appears →</a>
        </p>
      )}
    </>
  );
}

function EdgeInfo({ id, demo }: { id: string | number; demo: boolean }) {
  const live = useApi<EdgeDetail | undefined>(
    () => (demo ? Promise.resolve(demoEdgeDetail(String(id))) : api.edge(Number(id))),
    [id, demo],
  );
  if (live.error) return <ErrorBox error={live.error} />;
  if (!live.data) return live.loading ? <Loading /> : <ErrorBox error={new ApiError(404, "not_found", "Not found.")} />;
  return <EdgeDetailView edge={live.data} />;
}

function Legend() {
  return (
    <section className="legend" aria-label="Map legend">
      <h2 className="sr-only">Legend</h2>
      <div>
        <strong>Colour = relationship</strong>
        <span><i className="sw sw-physical" /> Physical link</span>
        <span><i className="sw sw-wireless" /> Wireless association</span>
        <span><i className="sw sw-logical" /> Logical</span>
        <span><i className="sw sw-inferred" /> Inferred / unknown</span>
      </div>
      <div>
        <strong>Line = verification</strong>
        <span><i className="ln ln-verified" /> Verified</span>
        <span><i className="ln ln-unverified" /> Unverified</span>
        <span><i className="ln ln-stale" /> Stale</span>
        <span><i className="ln ln-contradicted" /> Contradicted</span>
      </div>
      <p className="muted small">Every line's label states its type and verification in words. Select a line to see its evidence.</p>
    </section>
  );
}
