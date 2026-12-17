import { useState } from "react";
import { api } from "../api";
import { Badge, Card, Empty, ErrorBox, Loading, PageHeader } from "../components/ui";
import { fmtTime, useApi } from "../lib";

const TONE = { success: "ok", denied: "warn", error: "bad" } as const;

const ACTION_FILTERS = [
  ["", "All actions"],
  ["scope.", "Scopes"],
  ["scan.", "Scans"],
  ["monitoring.", "Monitoring"],
  ["topology.", "Topology evidence"],
  ["device.", "Device edits"],
  ["data.", "Export and erase"],
  ["retention.", "Retention"],
] as const;

export function AuditPage() {
  const [action, setAction] = useState("");
  const [outcome, setOutcome] = useState("");
  const audit = useApi(() => api.audit(500, 0, action || undefined, outcome || undefined), [action, outcome], 10000);
  const st = useApi(() => api.status(), []);
  return (
    <>
      <PageHeader title="Security & audit" intro="Every scope change, scan request and refusal is recorded here." />
      {st.data && (
        <Card title="Security posture">
          <ul className="plain">
            <li>Listening on {st.data.bind_host} only. Remote access is {st.data.remote_access ? "on" : "off"}.</li>
            <li>Scheduled scanning is {st.data.scheduled_scanning ? "on" : "off"}. No scan runs without an operator.</li>
            <li>
              Reachability monitoring is {st.data.monitoring_enabled ? "on" : "off"}. It pauses automatically whenever SPECTR
              starts.
            </li>
            <li>Public-range scanning is {st.data.limits.allow_public_targets ? "allowed" : "blocked"}.</li>
            <li>Service checks are {st.data.limits.service_scan_enabled ? "enabled" : "disabled"}.</li>
            <li>No network-equipment credentials are stored (integrations are not implemented yet).</li>
          </ul>
        </Card>
      )}
      <div className="toolbar">
        <div>
          <label className="field-label" htmlFor="audit-action">Action</label>
          <select id="audit-action" className="select" value={action} onChange={(e) => setAction(e.target.value)}>
            {ACTION_FILTERS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
        </div>
        <div>
          <label className="field-label" htmlFor="audit-outcome">Outcome</label>
          <select id="audit-outcome" className="select" value={outcome} onChange={(e) => setOutcome(e.target.value)}>
            <option value="">Any</option>
            <option value="success">Success</option>
            <option value="denied">Denied</option>
            <option value="error">Error</option>
          </select>
        </div>
        {audit.data && <span className="muted">{audit.data.total} event(s)</span>}
      </div>
      <ErrorBox error={audit.error} />
      {!audit.data && !audit.error && <Loading />}
      {audit.data?.items.length === 0 && <Empty title={action || outcome ? "No matching events" : "No audit events yet"} />}
      {audit.data && audit.data.items.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">When</th>
                <th scope="col">Actor</th>
                <th scope="col">Action</th>
                <th scope="col">Target</th>
                <th scope="col">Outcome</th>
                <th scope="col">Details</th>
              </tr>
            </thead>
            <tbody>
              {audit.data.items.map((e) => (
                <tr key={e.id}>
                  <td>{fmtTime(e.occurred_at)}</td>
                  <td>{e.actor}</td>
                  <td>
                    <code className="mono">{e.action}</code>
                  </td>
                  <td>{e.target ?? "—"}</td>
                  <td>
                    <Badge tone={TONE[e.outcome] ?? "neutral"}>{e.outcome}</Badge>
                  </td>
                  <td className="small">
                    {Object.entries(e.details)
                      .filter(([k]) => k !== "nmap_args")
                      .map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : String(v)}`)
                      .join(" · ")}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
