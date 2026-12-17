import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { App } from "../App";
import { ConfirmScanDialog } from "../pages/Scans";
import { JOB, PREVIEW, STATUS, mockFetch, node } from "./mockApi";

const EMPTY_PAGE = { total: 0, limit: 100, offset: 0, items: [] };

function go(hash: string) {
  window.location.hash = hash;
}

describe("scan confirmation", () => {
  it("keeps Start disabled until the exact target is typed, then sends the token", async () => {
    const user = userEvent.setup();
    const { calls } = mockFetch({ "POST /api/scans": { ...JOB } });
    let started = 0;
    render(<ConfirmScanDialog preview={PREVIEW} onClose={() => {}} onStarted={() => started++} />);
    const dialog = screen.getByRole("dialog");
    const startBtn = within(dialog).getByRole("button", { name: "Start scan" });
    expect(startBtn).toBeDisabled();

    await user.type(within(dialog).getByLabelText("Type 192.168.10.0/24"), "192.168.10.0/23");
    expect(startBtn).toBeDisabled();
    await user.clear(within(dialog).getByLabelText("Type 192.168.10.0/24"));
    await user.type(within(dialog).getByLabelText("Type 192.168.10.0/24"), "192.168.10.0/24");
    expect(startBtn).toBeEnabled();
    await user.click(startBtn);

    await waitFor(() => expect(started).toBe(1));
    const post = calls.find((c) => c.url === "/api/scans")!;
    expect(JSON.parse(String(post.init!.body))).toMatchObject({
      preview_token: PREVIEW.preview_token,
      confirmed_target: "192.168.10.0/24",
    });
  });

  it("shows the exact command and warnings in the preview before confirmation", async () => {
    const user = userEvent.setup();
    mockFetch({
      "/api/system/status": STATUS,
      "/api/scans": EMPTY_PAGE,
      "/api/interfaces": [],
      "/api/scopes": [{ id: 1, cidr: "192.168.10.0/24", label: "Staff LAN", scope_status: "approved" }],
      "POST /api/scans/preview": PREVIEW,
    });
    go("#/scans");
    render(<App />);
    await user.type(await screen.findByLabelText("Target range"), "192.168.10.0/24");
    await user.click(screen.getByRole("button", { name: "Review scan" }));
    const preview = await screen.findByLabelText("Scan preview");
    expect(within(preview).getByText(PREVIEW.nmap_command.join(" "))).toBeInTheDocument();
    expect(within(preview).getByText(/raw-packet privileges/)).toBeInTheDocument();
    expect(within(preview).getByText("Ethernet")).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("explains an unapproved target", async () => {
    const user = userEvent.setup();
    mockFetch({
      "/api/system/status": STATUS,
      "/api/scans": EMPTY_PAGE,
      "/api/interfaces": [],
      "/api/scopes": [],
      "POST /api/scans/preview": { status: 400, body: { error: { code: "not_approved", message: "10.9.9.0/24 is not inside any approved scope." } } },
    });
    go("#/scans");
    render(<App />);
    await user.type(await screen.findByLabelText("Target range"), "10.9.9.0/24");
    await user.click(screen.getByRole("button", { name: "Review scan" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("not inside any approved scope");
    expect(screen.getByRole("link", { name: "Go to Approved scopes" })).toBeInTheDocument();
  });
});

describe("scope approval", () => {
  it("requires typed confirmation of the normalized range and the permission checkbox", async () => {
    const user = userEvent.setup();
    const { calls } = mockFetch({
      "/api/system/status": STATUS,
      "/api/scopes": [],
      "/api/interfaces": [],
      "POST /api/scopes": { id: 1, cidr: "192.168.10.0/24" },
    });
    go("#/scopes");
    render(<App />);
    const submit = await screen.findByRole("button", { name: "Approve range" });
    await user.type(screen.getByLabelText(/Range \(CIDR\)/), "192.168.10.77/24");
    expect(screen.getByText(/256 addresses/)).toBeInTheDocument();
    await user.type(screen.getByLabelText(/Type the range again/), "192.168.10.77/24");
    await user.type(screen.getByLabelText(/^Label/), "Staff LAN");
    await user.click(screen.getByRole("checkbox"));
    expect(submit).toBeDisabled(); // confirmation must be the normalized form
    await user.clear(screen.getByLabelText(/Type the range again/));
    await user.type(screen.getByLabelText(/Type the range again/), "192.168.10.0/24");
    expect(submit).toBeEnabled();
    await user.click(submit);
    await screen.findByText("Approved 192.168.10.0/24.");
    const body = JSON.parse(String(calls.find((c) => c.init?.method === "POST")!.init!.body));
    expect(body).toMatchObject({ cidr: "192.168.10.77/24", confirm_cidr: "192.168.10.0/24", label: "Staff LAN" });
  });
});

describe("network map", () => {
  it("shows devices without inventing connections and explains why", async () => {
    mockFetch({
      "/api/system/status": STATUS,
      "/api/topology": {
        nodes: [node(1, "core-sw1"), node(2, "frontdesk-pc")],
        edges: [],
        hidden_edges_without_evidence: 0,
        stale_after_hours: 72,
        notice: "Devices on the same subnet are not assumed to be connected.",
      },
    });
    go("#/map");
    const { container } = render(<App />);
    expect(await screen.findByText(/No evidence-backed connections exist yet/)).toBeInTheDocument();
    await waitFor(() => expect(container.querySelectorAll(".react-flow__node")).toHaveLength(2));
    expect(container.querySelectorAll(".react-flow__edge")).toHaveLength(0);
  });

  it("labels demo data clearly when switched on", async () => {
    const user = userEvent.setup();
    mockFetch({
      "/api/system/status": STATUS,
      "/api/topology": { nodes: [], edges: [], hidden_edges_without_evidence: 0, stale_after_hours: 72, notice: "" },
    });
    go("#/map");
    const { container } = render(<App />);
    expect(await screen.findByText("No devices yet")).toBeInTheDocument();
    await user.click(screen.getByRole("switch", { name: "Show demo data" }));
    expect(screen.getByText("Illustrative demo data.")).toBeInTheDocument();
    await waitFor(() => expect(container.querySelectorAll(".flow-node.is-demo").length).toBeGreaterThan(0));
    expect(container.querySelectorAll(".flow-node:not(.is-demo)")).toHaveLength(0);
  });
});

describe("untrusted data", () => {
  it("renders hostile hostnames as text, never as HTML", async () => {
    const evil = '<img src=x onerror="window.__pwned=1">';
    mockFetch({
      "/api/system/status": STATUS,
      "/api/devices": {
        ...EMPTY_PAGE,
        total: 1,
        items: [{
          id: 1, identity_basis: "ip_only", display_name: null, mac: null, mac_randomized: false, hostname: evil,
          vendor: "<b>v</b>", device_class: "unknown", class_confidence: 0, class_reason: null, last_ip: "192.168.10.5",
          first_seen: "2026-10-28T10:00:00+00:00", last_seen: "2026-10-28T10:00:00+00:00", is_demo: false,
        }],
      },
    });
    go("#/devices");
    const { container } = render(<App />);
    expect(await screen.findByText(evil)).toBeInTheDocument();
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("b")).toBeNull();
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
  });
});

describe("buildings & floors", () => {
  const SITES = {
    buildings: [{
      id: 1, name: "Main building", notes: null,
      floors: [
        { id: 13, level: 3, name: "Floor 3", notes: null,
          infrastructure: [{ device_id: 5, label: "AP-301", ip: "192.168.10.30", assigned_by: "admin", assigned_at: "2026-10-28T10:00:00+00:00", notes: "corridor" }],
          estimated_clients: [{ device_id: 9, label: "phone", ip: "192.168.10.101", via_ap: "AP-301", observed_at: "2026-10-28T10:00:00+00:00" }] },
        { id: 12, level: 2, name: "Floor 2", notes: null, infrastructure: [], estimated_clients: [] },
      ],
    }],
    assignable_devices: [{ id: 5, label: "AP-301", ip: "192.168.10.30", assigned: true }, { id: 6, label: "AP-201", ip: "192.168.10.20", assigned: false }],
    estimate_note: "Estimated.",
  };

  it("lists floors top first, labels clients as estimated, and places equipment", async () => {
    const user = userEvent.setup();
    const { calls } = mockFetch({ "/api/system/status": STATUS, "GET /api/sites": SITES, "POST /api/sites/assign": {} });
    go("#/sites");
    render(<App />);
    const stack = await screen.findByRole("list", { name: /top floor first/ });
    expect(within(stack).getAllByRole("listitem")[0]).toHaveTextContent("Floor 3");
    expect(screen.getByText(/never guessed from IP addresses or signal strength/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "1 client(s), estimated" }));
    expect(screen.getByText("estimated")).toBeInTheDocument();
    expect(screen.getByText(/via AP-301/)).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText("Access point or switch"), "6");
    await user.selectOptions(screen.getByLabelText("Floor"), "12");
    await user.click(screen.getByRole("button", { name: "Place on floor" }));
    await waitFor(() => expect(calls.some((c) => c.url === "/api/sites/assign")).toBe(true));
    expect(JSON.parse(String(calls.find((c) => c.url === "/api/sites/assign")!.init!.body))).toMatchObject({ device_id: 6, floor_id: 12 });
  });
});

describe("overview", () => {
  it("shows only API numbers and the getting-started steps when nothing is approved", async () => {
    mockFetch({
      "/api/system/status": STATUS,
      "/api/overview": {
        devices_total: 0, devices_by_identity: {}, devices_by_class: {}, approved_scopes: 0, scans_total: 0,
        last_scan: null, active_scan: null, edges_by_state: {},
      },
    });
    render(<App />);
    expect(await screen.findByText("Getting started")).toBeInTheDocument();
    expect(screen.getByText("No scans yet.")).toBeInTheDocument();
    expect(screen.getAllByText("0").length).toBeGreaterThanOrEqual(4);
  });
});
