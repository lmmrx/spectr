import { Suspense, lazy, useEffect } from "react";
import { Layout } from "./components/Layout";
import { useRoute } from "./lib";
import { AuditPage } from "./pages/Audit";
import { DataPrivacyPage } from "./pages/DataPrivacy";
import { IntegrationsPage } from "./pages/Integrations";
// three.js is large: load the 3D page only when it is opened.
const Map3DPage = lazy(() => import("./pages/Map3D").then((m) => ({ default: m.Map3DPage })));
import { MonitoringPage } from "./pages/Monitoring";
import { DevicesPage } from "./pages/Devices";
import { EvidencePage } from "./pages/Evidence";
import { NetworkMapPage } from "./pages/NetworkMap";
import { SitesPage } from "./pages/Sites";
import { OverviewPage } from "./pages/Overview";
import { ScansPage } from "./pages/Scans";
import { ScopesPage } from "./pages/Scopes";

function idParam(s: string | undefined): number | undefined {
  if (!s || !/^\d{1,9}$/.test(s)) return undefined;
  return Number(s);
}

export function App() {
  const [section = "", sub] = useRoute();

  useEffect(() => {
    document.getElementById("main")?.focus({ preventScroll: true });
  }, [section]);

  let page;
  switch (section) {
    case "":
      page = <OverviewPage />;
      break;
    case "devices":
      page = <DevicesPage selectedId={idParam(sub)} />;
      break;
    case "map3d":
      page = (
        <Suspense fallback={<p className="muted" role="status">Loading the 3D map…</p>}>
          <Map3DPage buildingParam={idParam(sub)} />
        </Suspense>
      );
      break;
    case "map":
      page = <NetworkMapPage key={sub ?? ""} initialDemo={sub === "demo"} />;
      break;
    case "scans":
      page = <ScansPage selectedId={idParam(sub)} />;
      break;
    case "scopes":
      page = <ScopesPage />;
      break;
    case "evidence":
      page = <EvidencePage selectedId={idParam(sub)} />;
      break;
    case "audit":
      page = <AuditPage />;
      break;
    case "monitoring":
      page = <MonitoringPage />;
      break;
    case "data":
      page = <DataPrivacyPage />;
      break;
    case "integrations":
      page = <IntegrationsPage />;
      break;
    case "sites":
      page = <SitesPage />;
      break;
    default:
      page = (
        <p>
          Page not found. <a href="#/">Go to overview</a>
        </p>
      );
  }
  return <Layout current={section}>{page}</Layout>;
}
