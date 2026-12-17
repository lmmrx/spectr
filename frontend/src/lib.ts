import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import { ApiError } from "./api";

// ---------------------------------------------------------------- hash router
// Hash routing keeps the backend's static serving simple (no SPA fallback needed).

function subscribe(cb: () => void) {
  window.addEventListener("hashchange", cb);
  return () => window.removeEventListener("hashchange", cb);
}

export function useRoute(): string[] {
  const hash = useSyncExternalStore(subscribe, () => window.location.hash, () => "");
  const path = hash.replace(/^#\/?/, "");
  return path ? path.split("/").map(decodeURIComponent) : [];
}

export function navigate(path: string): void {
  window.location.hash = path.startsWith("/") ? path : `/${path}`;
}

// ---------------------------------------------------------------- data loading

interface Loaded<T> {
  data: T | undefined;
  error: ApiError | undefined;
  loading: boolean;
  reload: () => void;
}

export function useApi<T>(fn: () => Promise<T>, deps: unknown[], pollMs?: number): Loaded<T> {
  const [data, setData] = useState<T>();
  const [error, setError] = useState<ApiError>();
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);
  const fnRef = useRef(fn);
  fnRef.current = fn;

  useEffect(() => {
    let alive = true;
    setLoading(true);
    fnRef
      .current()
      .then((d) => {
        if (!alive) return;
        setData(d);
        setError(undefined);
      })
      .catch((e: unknown) => {
        if (!alive) return;
        setError(e instanceof ApiError ? e : new ApiError(0, "client_error", "Unexpected error."));
      })
      .finally(() => alive && setLoading(false));
    return () => {
      alive = false;
    };
  }, [...deps, tick]); // the caller lists what the fetch depends on

  useEffect(() => {
    if (!pollMs) return;
    const id = window.setInterval(() => setTick((t) => t + 1), pollMs);
    return () => window.clearInterval(id);
  }, [pollMs]);

  const reload = useCallback(() => setTick((t) => t + 1), []);
  return { data, error, loading, reload };
}

// ---------------------------------------------------------------- formatting

export function fmtTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function pct(n: number): string {
  return `${Math.round(n * 100)}%`;
}

/** Same keys and order as the backend's DEVICE_TYPES. */
export const CLASS_LABELS: Record<string, string> = {
  router: "Router / gateway",
  access_point: "Wireless access point",
  switch: "Network switch",
  network_equipment: "Network equipment",
  nas: "Storage / server",
  printer: "Printer",
  camera: "Camera / video recorder",
  tv_media: "TV / streaming / speaker",
  game_console: "Game console",
  iot: "Smart-home / IoT device",
  computer: "Computer",
  phone: "Phone or tablet",
  client_device: "Personal device",
  unknown: "Unknown",
};

export const DEVICE_TYPE_ORDER = Object.keys(CLASS_LABELS);

export const IDENTITY_LABELS: Record<string, string> = {
  mac: "MAC address",
  ip_hostname: "IP + hostname (unconfirmed)",
  ip_only: "IP only (unconfirmed)",
};

export const REL_LABELS: Record<string, string> = {
  physical_link: "Physical link",
  wireless_association: "Wireless association",
  logical: "Logical relationship",
  inferred: "Inferred",
  unknown: "Unknown",
};

/**
 * Client-side IPv4 CIDR normalization, used only to show the operator what
 * they are about to approve. The backend remains the authority.
 */
export function normalizeCidr(text: string): { cidr: string; count: number } | null {
  const m = /^\s*(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})\s*$/.exec(text);
  if (!m) return null;
  const octets = m.slice(1, 5).map(Number);
  const prefix = Number(m[5]);
  if (octets.some((o) => o > 255) || prefix > 32) return null;
  const ip = octets.reduce((acc, o) => (acc << 8) + o, 0) >>> 0;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const net = (ip & mask) >>> 0;
  const parts = [24, 16, 8, 0].map((s) => (net >>> s) & 255);
  return { cidr: `${parts.join(".")}/${prefix}`, count: 2 ** (32 - prefix) };
}
