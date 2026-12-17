import { vi } from "vitest";

export type Handler = (init: RequestInit | undefined, url: string) => { status?: number; body: unknown } | undefined;

/**
 * Replaces fetch with an in-memory router. Unmatched URLs fail the test, and
 * any non-relative URL (a third-party host) throws, so tests also check that the
 * UI only talks to its own origin.
 */
export function mockFetch(routes: Record<string, Handler | unknown>) {
  const calls: { url: string; init?: RequestInit }[] = [];
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (!url.startsWith("/")) throw new Error(`external request blocked: ${url}`);
    calls.push({ url, init });
    const method = init?.method ?? "GET";
    const path = url.split("?")[0]!;
    const route = routes[`${method} ${path}`] ?? routes[path];
    if (route === undefined) {
      if (path === "/api/session") return json({ csrf_token: "csrf-1" });
      throw new Error(`unmocked request: ${method} ${url}`);
    }
    const isResponse = (r: unknown): r is { status: number; body: unknown } =>
      typeof r === "object" && r !== null && !Array.isArray(r) && "status" in r && "body" in r && Object.keys(r).length === 2;
    const res = typeof route === "function" ? (route as Handler)(init, url) : isResponse(route) ? route : { body: route };
    return json(res?.body ?? {}, res?.status ?? 200);
  });
  vi.stubGlobal("fetch", fn);
  return { fn, calls };
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

export const STATUS = {
  version: "0.2.0",
  bind_host: "127.0.0.1",
  remote_access: false,
  scheduled_scanning: false,
  nmap: { found: true, version: "7.95" },
  limits: {
    max_scan_addresses: 1024,
    scan_timeout_seconds: 900,
    nmap_max_rate: 50,
    nmap_host_timeout_seconds: 20,
    allow_public_targets: false,
    service_scan_enabled: false,
  },
  active_scan_id: null,
  visibility_notice: "SPECTR only reports devices that answered.",
};

export const PREVIEW = {
  preview_token: "tok-123456789012345678901234",
  expires_at: "2026-10-28T10:05:00+00:00",
  target: "192.168.10.0/24",
  address_count: 256,
  scan_type: "host_discovery",
  interface_name: "Ethernet",
  local_address: "192.168.10.50",
  scope: { id: 1, cidr: "192.168.10.0/24", label: "Staff LAN" },
  nmap_command: ["nmap", "-sn", "-T3", "--max-rate", "50", "-oX", "-", "192.168.10.0/24"],
  warnings: ["MAC addresses and vendors are only reported when Nmap runs with raw-packet privileges."],
  confirmation_instruction: "To start, type the target exactly: 192.168.10.0/24",
};

export const JOB = {
  id: 7,
  target_cidr: "192.168.10.0/24",
  scope_id: 1,
  scan_type: "host_discovery",
  status: "queued",
  results_complete: false,
  initiated_by: "admin",
  interface_name: "Ethernet",
  local_address: "192.168.10.50",
  address_count: 256,
  nmap_args: ["-sn", "192.168.10.0/24"],
  nmap_version: null,
  requested_at: "2026-10-28T10:00:00+00:00",
  started_at: null,
  finished_at: null,
  hosts_seen: 0,
  message: null,
};

export function node(id: number, label: string, extra: Record<string, unknown> = {}) {
  return {
    id, label, ip: `192.168.10.${id}`, mac: null, hostname: label, vendor: null, device_class: "unknown",
    class_confidence: 0, identity_basis: "ip_only", identity_note: "IP only.", last_seen: "2026-10-28T10:00:00+00:00",
    is_demo: false, ...extra,
  };
}
