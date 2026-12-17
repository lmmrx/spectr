// Minimal client for the local SPECTR API. Same-origin only; no third-party hosts.
import type {
  AuditEvent,
  Device,
  DeviceChange,
  DeviceDetail,
  DeviceMetrics,
  EdgeDetail,
  Integration,
  IntegrationKind,
  MonitoringStatus,
  NetInterface,
  Overview,
  Page,
  RetentionInfo,
  RetentionPolicy,
  LayoutSaveResult,
  ScanChanges,
  Scene3D,
  Sites,
  ScanJob,
  ScanPreview,
  Scope,
  SystemStatus,
  Topology,
} from "./types";

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
  ) {
    super(message);
  }
}

let csrfToken: string | null = null;
let bootstrapping: Promise<void> | null = null;

async function bootstrap(): Promise<void> {
  if (!bootstrapping) {
    bootstrapping = (async () => {
      const r = await fetch("/api/session", { credentials: "same-origin" });
      if (!r.ok) throw new ApiError(r.status, "session_failed", "Could not start a session with the SPECTR backend.");
      const body = (await r.json()) as { csrf_token: string };
      csrfToken = body.csrf_token;
    })().finally(() => {
      bootstrapping = null;
    });
  }
  return bootstrapping;
}

/** Testing hook. */
export function resetSession(): void {
  csrfToken = null;
  bootstrapping = null;
}

async function request<T>(method: "GET" | "POST", path: string, body?: unknown, retry = true): Promise<T> {
  const r = await send(method, path, body, retry);
  return (await r.json()) as T;
}

async function send(method: "GET" | "POST", path: string, body?: unknown, retry = true): Promise<Response> {
  if (!csrfToken) await bootstrap();
  const headers: Record<string, string> = { Accept: "application/json" };
  if (method === "POST") {
    headers["Content-Type"] = "application/json";
    headers["X-CSRF-Token"] = csrfToken ?? "";
  }
  let r: Response;
  try {
    r = await fetch(path, {
      method,
      headers,
      credentials: "same-origin",
      body: method === "POST" ? JSON.stringify(body ?? {}) : undefined,
    });
  } catch {
    throw new ApiError(0, "unreachable", "The SPECTR backend is not reachable. Is it running on this computer?");
  }
  if (r.status === 401 && retry) {
    // Backend restarted: sessions are in memory. Re-bootstrap once.
    csrfToken = null;
    return send(method, path, body, false);
  }
  if (!r.ok) {
    let code = "http_error";
    let message = `Request failed (${r.status}).`;
    try {
      const err = (await r.json()) as { error?: { code: string; message: string } };
      if (err.error) ({ code, message } = err.error);
    } catch {
      /* non-JSON error body: keep generic message */
    }
    throw new ApiError(r.status, code, message);
  }
  return r;
}

/** Downloads a file response without navigating away. */
async function download(path: string, body: unknown): Promise<string> {
  const r = await send("POST", path, body);
  const disposition = r.headers.get("Content-Disposition") ?? "";
  const name = /filename="([A-Za-z0-9._-]+)"/.exec(disposition)?.[1] ?? "spectr-export";
  const url = URL.createObjectURL(await r.blob());
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return name;
}

const get = <T,>(path: string) => request<T>("GET", path);
const post = <T,>(path: string, body?: unknown) => request<T>("POST", path, body);

function qs(params: Record<string, string | number | undefined>): string {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") u.set(k, String(v));
  const s = u.toString();
  return s ? `?${s}` : "";
}

export const api = {
  status: () => get<SystemStatus>("/api/system/status"),
  overview: () => get<Overview>("/api/overview"),
  interfaces: () => get<NetInterface[]>("/api/interfaces"),
  scopes: () => get<Scope[]>("/api/scopes"),
  approveScope: (b: { cidr: string; confirm_cidr: string; label: string; notes?: string; operator_label?: string }) =>
    post<Scope>("/api/scopes", b),
  revokeScope: (id: number, operator_label?: string) => post<Scope>(`/api/scopes/${id}/revoke`, { operator_label }),
  previewScan: (b: { target: string; scan_type?: string; interface_name?: string }) =>
    post<ScanPreview>("/api/scans/preview", b),
  startScan: (b: { preview_token: string; confirmed_target: string; operator_label?: string }) =>
    post<ScanJob>("/api/scans", b),
  discover: (b: { interface?: string; operator_label?: string }) => post<ScanJob>("/api/scans/discover", b),
  cancelScan: (id: number) => post<ScanJob>(`/api/scans/${id}/cancel`, {}),
  scans: (limit = 50, offset = 0) => get<Page<ScanJob>>(`/api/scans${qs({ limit, offset })}`),
  scan: (id: number) => get<ScanJob>(`/api/scans/${id}`),
  devices: (q?: string, limit = 100, offset = 0, device_class?: string) =>
    get<Page<Device>>(`/api/devices${qs({ q, device_class, limit, offset })}`),
  setDeviceType: (id: number, device_class: string) => post<Device>(`/api/devices/${id}/type`, { device_class }),
  device: (id: number) => get<DeviceDetail>(`/api/devices/${id}`),
  topology: () => get<Topology>("/api/topology"),
  edge: (id: number) => get<EdgeDetail>(`/api/topology/edges/${id}`),
  audit: (limit = 100, offset = 0, action?: string, outcome?: string) =>
    get<Page<AuditEvent>>(`/api/audit${qs({ limit, offset, action, outcome })}`),

  // Phase 3
  scanChanges: (id: number) => get<ScanChanges>(`/api/scans/${id}/changes`),
  changes: (limit = 50, includeFirstSeen = true) =>
    get<Page<DeviceChange>>(`/api/changes${qs({ limit, include_first_seen: String(includeFirstSeen) })}`),
  monitoring: () => get<MonitoringStatus>("/api/monitoring"),
  setMonitoring: (b: { enabled: boolean; interval_seconds: number; failure_threshold: number; confirm?: string; operator_label?: string }) =>
    post<MonitoringStatus>("/api/monitoring/config", b),
  addMonitorTarget: (device_id: number) => post<MonitoringStatus>("/api/monitoring/targets", { device_id }),
  removeMonitorTarget: (device_id: number) => post<MonitoringStatus>(`/api/monitoring/targets/${device_id}/remove`, {}),
  checkNow: () => post<MonitoringStatus>("/api/monitoring/check-now", {}),
  deviceMetrics: (id: number, hours = 24) => get<DeviceMetrics>(`/api/devices/${id}/metrics${qs({ hours })}`),
  retention: () => get<RetentionInfo>("/api/data/retention"),
  setRetention: (policy: RetentionPolicy) => post<RetentionInfo>("/api/data/retention", { policy }),
  runRetention: () => post<{ deleted: Record<string, number> }>("/api/data/retention/run", {}),
  exportData: (b: { format: "json" | "csv"; sections: string[]; acknowledge_sensitive: boolean; operator_label?: string }) =>
    download("/api/data/export", b),
  eraseInventory: (confirm: string) => post<{ deleted: Record<string, number> }>("/api/data/erase", { confirm }),
  deleteDevice: (id: number) => post<{ deleted: number }>(`/api/devices/${id}/delete`, { confirm_device_id: id }),
  mergeDevice: (id: number, into: number) => post<{ device_id: number }>(`/api/devices/${id}/merge`, { into_device_id: into }),
  addManualEvidence: (b: {
    source_device_id: number;
    target_device_id: number;
    relationship_type: string;
    supports: boolean;
    note: string;
    operator_label?: string;
  }) => post<EdgeDetail>("/api/topology/evidence", b),

  // Phase 4
  integrations: () => get<{ kinds: IntegrationKind[]; items: Integration[]; notice: string }>("/api/integrations"),
  createIntegration: (b: { kind: string; name: string; endpoint: string; api_version: string; options: Record<string, unknown>; ca_file?: string | null }) =>
    post<Integration>("/api/integrations", b),
  setCredentials: (id: string, values: Record<string, string>) =>
    post<Integration>(`/api/integrations/${encodeURIComponent(id)}/credentials`, { values }),
  deleteCredentials: (id: string) => post<Integration>(`/api/integrations/${encodeURIComponent(id)}/credentials/delete`, {}),
  testIntegration: (id: string) => post<Integration>(`/api/integrations/${encodeURIComponent(id)}/test`, {}),
  enableIntegration: (id: string, read_only_confirmed: boolean) =>
    post<Integration>(`/api/integrations/${encodeURIComponent(id)}/enable`, { read_only_confirmed }),
  disableIntegration: (id: string) => post<Integration>(`/api/integrations/${encodeURIComponent(id)}/disable`, {}),
  collectIntegration: (id: string) => post<Integration>(`/api/integrations/${encodeURIComponent(id)}/collect`, {}),
  sites: () => get<Sites>("/api/sites"),
  createBuilding: (b: { name: string; floors: number; lowest_level: number; notes?: string }) => post<{ id: number }>("/api/sites/buildings", b),
  deleteBuilding: (id: number) => post<{ deleted: number }>(`/api/sites/buildings/${id}/delete`, {}),
  renameFloor: (id: number, name: string) => post<{ id: number }>(`/api/sites/floors/${id}`, { name }),
  assignFloor: (device_id: number, floor_id: number, notes?: string) => post<unknown>("/api/sites/assign", { device_id, floor_id, notes }),
  placeInRoom: (b: { device_id: number; floor_id: number; room: string; x: number; z: number; tentative?: boolean }) =>
    post<unknown>("/api/sites/assign", b),
  scene: (buildingId: number) => get<Scene3D>(`/api/sites/buildings/${buildingId}/scene`),
  getLayout: (buildingId: number) => get<{ layout: Record<string, unknown>; is_default: boolean }>(`/api/sites/buildings/${buildingId}/layout`),
  saveLayout: (buildingId: number, layout: unknown, force = false) =>
    post<LayoutSaveResult>(`/api/sites/buildings/${buildingId}/layout`, { layout, force }),
  applyTemplate: (buildingId: number, template: "home" | "apartment" | "open_plan", force = false) =>
    post<LayoutSaveResult>(`/api/sites/buildings/${buildingId}/layout/template`, { template, force }),
  unassignFloor: (device_id: number) => post<unknown>("/api/sites/unassign", { device_id }),
  deleteIntegration: (id: string) => post<{ deleted: string }>(`/api/integrations/${encodeURIComponent(id)}/delete`, {}),
};
