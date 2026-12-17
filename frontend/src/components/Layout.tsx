import type { ReactNode } from "react";
import { api } from "../api";
import { useApi } from "../lib";

const NAV: { path: string; label: string }[] = [
  { path: "", label: "Overview" },
  { path: "devices", label: "Devices" },
  { path: "map", label: "Network map" },
  { path: "map3d", label: "3D map" },
  { path: "scans", label: "Scans" },
  { path: "scopes", label: "Approved scopes" },
  { path: "evidence", label: "Topology evidence" },
  { path: "monitoring", label: "Monitoring" },
  { path: "sites", label: "Buildings & floors" },
  { path: "integrations", label: "Integrations" },
  { path: "data", label: "Data & privacy" },
  { path: "audit", label: "Security & audit" },
];

export function Layout({ current, children }: { current: string; children: ReactNode }) {
  const status = useApi(() => api.status(), [], 10000);
  const s = status.data;
  return (
    <div className="shell">
      <a className="skip" href="#main">
        Skip to content
      </a>
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true" />
          <span>SPECTR</span>
        </div>
        <nav aria-label="Main">
          <ul>
            {NAV.map((n) => (
              <li key={n.path}>
                <a href={`#/${n.path}`} aria-current={current === n.path ? "page" : undefined}>
                  {n.label}                </a>
              </li>
            ))}
          </ul>
        </nav>
        <div className="sidebar-foot" aria-live="polite">
          {status.error ? (
            <span className="dot dot-bad">Backend unreachable</span>
          ) : s ? (
            <>
              <span className="dot dot-ok">Local only · {s.bind_host}</span>
              <span className={`dot ${s.nmap.found ? "dot-ok" : "dot-warn"}`}>
                {s.nmap.found ? `Nmap ${s.nmap.version ?? ""}` : "Nmap not found"}
              </span>
              {s.active_scan_id !== null && <a className="dot dot-info" href="#/scans">Scan #{s.active_scan_id} running</a>}
              {s.monitoring_enabled && <a className="dot dot-info" href="#/monitoring">Monitoring on</a>}
            </>
          ) : null}
        </div>
      </aside>
      <main id="main" tabIndex={-1}>
        {children}
      </main>
    </div>
  );
}
