import { useState, type FormEvent } from "react";
import { Input, Label, TextField } from "react-aria-components";
import { ApiError, api } from "../api";
import type { TopoNode } from "../types";
import { EdgeDetailView } from "../components/EdgeDetailView";
import { Button, Card, Empty, ErrorBox, Loading, PageHeader, EdgeStateBadge } from "../components/ui";
import { REL_LABELS, fmtTime, navigate, pct, useApi } from "../lib";

export function EvidencePage({ selectedId }: { selectedId?: number }) {
  const topo = useApi(() => api.topology(), [], 15000);
  const names = new Map(topo.data?.nodes.map((n) => [n.id, n.label]) ?? []);

  return (
    <>
      <PageHeader
        title="Topology evidence"
        intro="Each connection on the map and the records that support or contradict it."
      />
      <ErrorBox error={topo.error} />
      {!topo.data && !topo.error && <Loading />}
      {topo.data && topo.data.edges.length === 0 && (
        <Empty title="No connection evidence yet">
          Evidence comes from sources that observe links directly, such as LLDP/CDP neighbour tables or a wireless controller's
          client list (planned for Phase 4), or from your own documentation below. Host discovery alone never creates
          connections.
        </Empty>
      )}
      {topo.data && topo.data.hidden_edges_without_evidence > 0 && (
        <p className="muted">{topo.data.hidden_edges_without_evidence} stored connection(s) have no evidence and are hidden.</p>
      )}
      {topo.data && topo.data.edges.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">From</th>
                <th scope="col">To</th>
                <th scope="col">Relationship</th>
                <th scope="col">Verification</th>
                <th scope="col">Confidence</th>
                <th scope="col">Source</th>
                <th scope="col">Last observed</th>
              </tr>
            </thead>
            <tbody>
              {topo.data.edges.map((e) => (
                <tr key={e.id} className={e.id === selectedId ? "selected" : ""}>
                  <td>
                    <a href={`#/evidence/${e.id}`}>{names.get(e.source) ?? e.source}</a>
                  </td>
                  <td>{names.get(e.target) ?? e.target}</td>
                  <td>{REL_LABELS[e.relationship_type]}</td>
                  <td>
                    <EdgeStateBadge state={e.verification_state} />
                  </td>
                  <td>{pct(e.confidence)}</td>
                  <td>{e.evidence_source}</td>
                  <td>{fmtTime(e.observed_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {selectedId !== undefined && <EdgePanel id={selectedId} />}
      <ManualEvidenceForm devices={topo.data?.nodes ?? []} onDone={topo.reload} />
    </>
  );
}

function ManualEvidenceForm({ devices, onDone }: { devices: TopoNode[]; onDone: () => void }) {
  const [src, setSrc] = useState("");
  const [dst, setDst] = useState("");
  const [rel, setRel] = useState("physical_link");
  const [supports, setSupports] = useState(true);
  const [note, setNote] = useState("");
  const [error, setError] = useState<ApiError>();
  const [ok, setOk] = useState<string>();
  const ready = src && dst && src !== dst && note.trim().length >= 3;
  const sorted = [...devices].sort((a, b) => a.label.localeCompare(b.label));

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(undefined);
    setOk(undefined);
    try {
      const edge = await api.addManualEvidence({
        source_device_id: Number(src), target_device_id: Number(dst), relationship_type: rel, supports, note,
      });
      setOk(`Recorded. The connection is now “${edge.verification_state}”.`);
      setNote("");
      onDone();
    } catch (err) {
      setError(err as ApiError);
    }
  }

  return (
    <Card title="Document a connection">
      <p className="muted small">
        Record what you know from a cabling sheet or a site visit. Manual evidence is always shown as <strong>unverified</strong>;
        only LLDP/CDP or controller data can verify a link. You can also record that a documented link no longer exists.
      </p>
      {devices.length < 2 ? (
        <p className="muted">At least two devices are needed.</p>
      ) : (
        <form className="form" onSubmit={submit}>
          <div className="form-row">
            <div>
              <label className="field-label" htmlFor="ev-src">From device</label>
              <select id="ev-src" className="select" value={src} onChange={(e) => setSrc(e.target.value)}>
                <option value="">Choose…</option>
                {sorted.map((d) => <option key={d.id} value={d.id}>{d.label} {d.ip ? `(${d.ip})` : ""}</option>)}
              </select>
            </div>
            <div>
              <label className="field-label" htmlFor="ev-dst">To device</label>
              <select id="ev-dst" className="select" value={dst} onChange={(e) => setDst(e.target.value)}>
                <option value="">Choose…</option>
                {sorted.filter((d) => String(d.id) !== src).map((d) => <option key={d.id} value={d.id}>{d.label} {d.ip ? `(${d.ip})` : ""}</option>)}
              </select>
            </div>
            <div>
              <label className="field-label" htmlFor="ev-rel">Relationship</label>
              <select id="ev-rel" className="select" value={rel} onChange={(e) => setRel(e.target.value)}>
                {Object.entries(REL_LABELS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
              </select>
            </div>
            <div>
              <label className="field-label" htmlFor="ev-sup">Evidence</label>
              <select id="ev-sup" className="select" value={supports ? "1" : "0"} onChange={(e) => setSupports(e.target.value === "1")}>
                <option value="1">Supports this connection</option>
                <option value="0">Contradicts it (no longer connected)</option>
              </select>
            </div>
          </div>
          <TextField value={note} onChange={setNote} isRequired maxLength={500}>
            <Label>Source of this information</Label>
            <Input placeholder="e.g. Cabling sheet, floor 2 IDF, port 14" />
          </TextField>
          <ErrorBox error={error} />
          {ok && <p role="status" className="ok-text">{ok}</p>}
          <Button type="submit" variant="primary" isDisabled={!ready}>Record evidence</Button>
        </form>
      )}
    </Card>
  );
}

function EdgePanel({ id }: { id: number }) {
  const d = useApi(() => api.edge(id), [id]);
  return (
    <Card title={`Connection #${id}`} actions={<Button variant="ghost" onPress={() => navigate("/evidence")}>Close</Button>}>
      <ErrorBox error={d.error} />
      {d.data && <EdgeDetailView edge={d.data} />}
    </Card>
  );
}
