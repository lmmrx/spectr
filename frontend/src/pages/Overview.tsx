import { api } from "../api";
import { Card, DefList, ErrorBox, Loading, Notice, PageHeader, ScanBadge } from "../components/ui";
import { CLASS_LABELS, IDENTITY_LABELS, fmtTime, useApi } from "../lib";
import { ChangeText } from "./Devices";
import { QuickDiscover } from "../components/QuickDiscover";

export function OverviewPage() {
  const ov = useApi(() => api.overview(), [], 5000);
  const st = useApi(() => api.status(), []);
  const o = ov.data;

  return (
    <>
      <PageHeader
        title="Overview"
        intro="Everything here comes from this installation's own database. Nothing is estimated."
        actions={<QuickDiscover />}
      />
      {st.data && <Notice>{st.data.visibility_notice}</Notice>}
      <ErrorBox error={ov.error} />
      {!o && !ov.error && <Loading />}
      {o && (
        <>
          {o.approved_scopes === 0 && (
            <Card title="Getting started">
              <p>
                Press <strong>Discover devices</strong> to scan the network this computer is connected to. You will see the exact
                range and confirm it first. SPECTR never scans on its own.
              </p>
              <p className="muted small">
                Only scan networks you own or have written permission for. For other ranges, use{" "}
                <a href="#/scopes">Approved scopes</a> and <a href="#/scans">Scans</a>.
              </p>
            </Card>
          )}
          <div className="stat-grid">
            <Stat label="Devices observed" value={o.devices_total} />
            <Stat label="Approved scopes" value={o.approved_scopes} />
            <Stat label="Scans run" value={o.scans_total} />
            <Stat
              label="Evidence-backed connections"
              value={Object.values(o.edges_by_state).reduce((a, b) => a + b, 0)}
            />
          </div>
          <div className="grid-2">
            <Card title="Last scan">
              {o.last_scan ? (
                <DefList
                  items={[
                    ["Target", <a href={`#/scans/${o.last_scan.id}`}>{o.last_scan.target_cidr}</a>],
                    ["Status", <ScanBadge status={o.last_scan.status} complete={o.last_scan.results_complete} />],
                    ["Devices that answered", o.last_scan.hosts_seen],
                    ["Finished", fmtTime(o.last_scan.finished_at)],
                    ["Started by", o.last_scan.initiated_by],
                  ]}
                />
              ) : (
                <p className="muted">No scans yet.</p>
              )}
              {o.active_scan && (
                <Notice>
                  Scan #{o.active_scan.id} of {o.active_scan.target_cidr} is {o.active_scan.status}.{" "}
                  <a href="#/scans">View</a>
                </Notice>
              )}
            </Card>
            <Card title="How devices are identified">
              {o.devices_total === 0 ? (
                <p className="muted">No devices yet.</p>
              ) : (
                <Breakdown data={o.devices_by_identity} labels={IDENTITY_LABELS} />
              )}
              <p className="muted small">
                Devices without a visible MAC address are tracked by IP and may be different devices over time.
              </p>
            </Card>
            <RecentChanges />
            <Card title="Device types (best guesses)">
              {o.devices_total === 0 ? <p className="muted">No devices yet.</p> : <Breakdown data={o.devices_by_class} labels={CLASS_LABELS} />}
            </Card>
            <Card title="System">
              {st.data ? (
                <DefList
                  items={[
                    ["Listening on", `${st.data.bind_host} (this computer only)`],
                    ["Remote access", st.data.remote_access ? "Enabled" : "Disabled"],
                    ["Scheduled scanning", st.data.scheduled_scanning ? "Enabled" : "Disabled"],
                    ["Nmap", st.data.nmap.found ? `Found (${st.data.nmap.version ?? "unknown version"})` : "Not found"],
                    ["Largest scan allowed", `${st.data.limits.max_scan_addresses} addresses`],
                    ["Probe rate limit", `${st.data.limits.nmap_max_rate} packets/s`],
                  ]}
                />
              ) : (
                <ErrorBox error={st.error} />
              )}
            </Card>
          </div>
        </>
      )}
    </>
  );
}

function RecentChanges() {
  const ch = useApi(() => api.changes(8, false), [], 15000);
  return (
    <Card title="Recent device changes">
      <ErrorBox error={ch.error} />
      {ch.data && ch.data.items.length === 0 && <p className="muted">No changes recorded yet.</p>}
      {ch.data && ch.data.items.length > 0 && (
        <ul className="plain">
          {ch.data.items.map((c) => (
            <li key={c.id}>
              <a href={`#/devices/${c.device_id}`}>#{c.device_id}</a> <ChangeText change={c} />{" "}
              <span className="muted small">{fmtTime(c.changed_at)}</span>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

function Stat({ label, value }: { label: string; value: number }) {
  return (
    <div className="stat">
      <div className="stat-value">{value}</div>
      <div className="stat-label">{label}</div>
    </div>
  );
}

function Breakdown({ data, labels }: { data: Record<string, number>; labels: Record<string, string> }) {
  const total = Object.values(data).reduce((a, b) => a + b, 0) || 1;
  return (
    <ul className="breakdown">
      {Object.entries(data)
        .sort((a, b) => b[1] - a[1])
        .map(([k, v]) => (
          <li key={k}>
            <span>{labels[k] ?? k}</span>
            <span className="bar" aria-hidden="true">
              <span style={{ width: `${(v / total) * 100}%` }} />
            </span>
            <span className="num">{v}</span>
          </li>
        ))}
    </ul>
  );
}
