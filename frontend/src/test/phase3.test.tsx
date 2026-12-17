import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { ReachabilityCharts } from "../components/ReachabilityCharts";
import { STATUS, mockFetch } from "./mockApi";

const MON = {
  enabled: false,
  interval_seconds: 300,
  failure_threshold: 3,
  paused_reason: null,
  next_check_at: null,
  last_cycle: null,
  limits: { max_targets: 256, min_interval_seconds: 60 },
  enable_phrase: "ENABLE",
  targets: [
    { device_id: 1, label: "core-sw1", ip: "192.168.10.1", identity_basis: "mac", in_scope: true, state: "reachable",
      consecutive_failures: 0, last_rtt_ms: 1.2, last_checked_at: "2026-10-28T10:00:00+00:00", added_by: "a", added_at: "2026-10-28T09:00:00+00:00" },
    { device_id: 2, label: "printer", ip: "192.168.10.50", identity_basis: "ip_only", in_scope: true, state: "unreachable",
      consecutive_failures: 4, last_rtt_ms: null, last_checked_at: "2026-10-28T10:00:00+00:00", added_by: "a", added_at: "2026-10-28T09:00:00+00:00" },
  ],
};

function go(hash: string) {
  window.location.hash = hash;
}

describe("monitoring page", () => {
  it("requires typing ENABLE before turning on checks, and never says offline", async () => {
    const user = userEvent.setup();
    const { calls } = mockFetch({
      "/api/system/status": STATUS,
      "GET /api/monitoring": MON,
      "POST /api/monitoring/config": { ...MON, enabled: true },
    });
    go("#/monitoring");
    const { container } = render(<App />);
    expect(await screen.findByText("Unreachable")).toBeInTheDocument();
    expect(screen.getByText(/may be off, asleep, moved, or blocked/)).toBeInTheDocument();
    expect(container.textContent).not.toMatch(/\boffline\b(?! )/i);

    await user.click(screen.getByRole("button", { name: "Turn on checks…" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/probes to 2 device/)).toBeInTheDocument();
    const turnOn = within(dialog).getByRole("button", { name: "Turn on" });
    expect(turnOn).toBeDisabled();
    await user.type(within(dialog).getByLabelText(/Type ENABLE/), "enable");
    expect(turnOn).toBeDisabled();
    await user.clear(within(dialog).getByLabelText(/Type ENABLE/));
    await user.type(within(dialog).getByLabelText(/Type ENABLE/), "ENABLE");
    await user.click(turnOn);
    await waitFor(() => expect(calls.some((c) => c.url === "/api/monitoring/config")).toBe(true));
    const body = JSON.parse(String(calls.find((c) => c.url === "/api/monitoring/config")!.init!.body));
    expect(body).toMatchObject({ enabled: true, confirm: "ENABLE", interval_seconds: 300 });
  });

  it("cannot be turned on with no monitored devices", async () => {
    mockFetch({ "/api/system/status": STATUS, "GET /api/monitoring": { ...MON, targets: [] } });
    go("#/monitoring");
    render(<App />);
    expect(await screen.findByText("No devices are monitored")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Turn on checks…" })).toBeDisabled();
  });
});

describe("reachability charts", () => {
  it("summarises checks, encodes misses by shape, and offers a table view", async () => {
    mockFetch({
      "/api/devices/5/metrics": {
        hours: 24, monitored: true, state: "reachable",
        points: [
          { at: "2026-10-28T09:00:00+00:00", reachable: 1, rtt_ms: 2.5 },
          { at: "2026-10-28T09:05:00+00:00", reachable: 0, rtt_ms: null },
          { at: "2026-10-28T09:10:00+00:00", reachable: 1, rtt_ms: 3.5 },
        ],
      },
    });
    const { container } = render(<ReachabilityCharts deviceId={5} />);
    expect(await screen.findByText(/A missed check does not mean the device is offline/)).toBeInTheDocument();
    expect(container.querySelector(".chart-summary")).toHaveTextContent("Answered 2 of 3 checks");
    const rects = [...container.querySelectorAll("svg.strip rect")];
    expect(rects.map((r) => r.getAttribute("height"))).toEqual(["32", "10", "32"]);
    expect(rects[1]!.querySelector("title")!.textContent).toContain("no answer");
    expect(screen.getByRole("img", { name: "2 answered and 1 missed checks" })).toBeInTheDocument();
    const rows = within(container.querySelector(".table-view")!).getAllByRole("row");
    expect(rows).toHaveLength(4);
  });

  it("asks the API for the chosen range", async () => {
    const user = userEvent.setup();
    const { calls } = mockFetch({ "/api/devices/5/metrics": { hours: 24, monitored: true, state: null, points: [] } });
    render(<ReachabilityCharts deviceId={5} />);
    expect(await screen.findByText("No monitoring checks in this period.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "7 days" }));
    await waitFor(() => expect(calls.some((c) => c.url.includes("hours=168"))).toBe(true));
  });
});

describe("data & privacy", () => {
  it("export needs the sensitivity acknowledgement", async () => {
    const user = userEvent.setup();
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: () => "blob:x", revokeObjectURL: () => {} }));
    const { calls } = mockFetch({
      "/api/system/status": STATUS,
      "/api/data/retention": { policy: { observations_days: 180, metrics_days: 30, changes_days: 365, scan_jobs_days: 365, stale_devices_days: 90, audit_days: 365 }, last_run: null, notes: "" },
      "POST /api/data/export": { ok: true },
    });
    go("#/data");
    render(<App />);
    await user.click(await screen.findByRole("button", { name: "Export…" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/Anyone\s+with the file learns the layout/)).toBeInTheDocument();
    const dl = within(dialog).getByRole("button", { name: "Download" });
    expect(dl).toBeDisabled();
    await user.click(within(dialog).getByRole("checkbox"));
    await user.click(dl);
    await waitFor(() => expect(calls.some((c) => c.url === "/api/data/export")).toBe(true));
    const body = JSON.parse(String(calls.find((c) => c.url === "/api/data/export")!.init!.body));
    expect(body).toMatchObject({ acknowledge_sensitive: true, format: "json", sections: ["devices"] });
  });

  it("erase needs the exact phrase", async () => {
    const user = userEvent.setup();
    mockFetch({
      "/api/system/status": STATUS,
      "/api/data/retention": { policy: { observations_days: 180, metrics_days: 30, changes_days: 365, scan_jobs_days: 365, stale_devices_days: 90, audit_days: 365 }, last_run: null, notes: "" },
    });
    go("#/data");
    render(<App />);
    await user.click(await screen.findByRole("button", { name: "Erase inventory…" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText(/Type ERASE INVENTORY/), "erase inventory");
    expect(within(dialog).getByRole("button", { name: "Erase" })).toBeDisabled();
  });
});

describe("device actions", () => {
  it("delete requires typing the device number", async () => {
    const user = userEvent.setup();
    const device = {
      id: 12, identity_basis: "ip_only", display_name: null, mac: null, mac_randomized: false, hostname: "pc", vendor: null,
      device_class: "unknown", class_confidence: 0, class_reason: null, last_ip: "192.168.10.12",
      first_seen: "2026-10-28T10:00:00+00:00", last_seen: "2026-10-28T10:00:00+00:00", is_demo: false,
    };
    mockFetch({
      "/api/system/status": STATUS,
      "/api/devices": { total: 1, limit: 500, offset: 0, items: [device] },
      "/api/devices/12": { ...device, identity_note: "", why_listed: "", ip_history: [], observations: [], changes: [
        { id: 1, device_id: 12, scan_job_id: 3, changed_at: "2026-10-28T10:00:00+00:00", change_type: "ip_changed", old_value: "192.168.10.5", new_value: "192.168.10.12" },
      ], monitored: false },
    });
    go("#/devices/12");
    render(<App />);
    expect(await screen.findByText(/IP changed/)).toHaveTextContent("IP changed 192.168.10.5 → 192.168.10.12");
    await user.click(screen.getByRole("button", { name: "Delete…" }));
    const dialog = await screen.findByRole("dialog");
    const del = within(dialog).getByRole("button", { name: "Delete device" });
    await user.type(within(dialog).getByLabelText("Type 12 to confirm"), "13");
    expect(del).toBeDisabled();
    await user.clear(within(dialog).getByLabelText("Type 12 to confirm"));
    await user.type(within(dialog).getByLabelText("Type 12 to confirm"), "12");
    expect(del).toBeEnabled();
  });
});

describe("audit filters", () => {
  it("sends the selected filters to the API", async () => {
    const user = userEvent.setup();
    const { calls } = mockFetch({ "/api/system/status": STATUS, "/api/audit": { total: 0, limit: 500, offset: 0, items: [] } });
    go("#/audit");
    render(<App />);
    await user.selectOptions(await screen.findByLabelText("Action"), "monitoring.");
    await user.selectOptions(screen.getByLabelText("Outcome"), "denied");
    await waitFor(() => expect(calls.some((c) => c.url.includes("action=monitoring.") && c.url.includes("outcome=denied"))).toBe(true));
    expect(await screen.findByText("No matching events")).toBeInTheDocument();
  });
});
