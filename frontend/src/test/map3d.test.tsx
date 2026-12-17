import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { EngineCallbacks } from "../dollhouse/engine";
import { Map3DPage } from "../pages/Map3D";
import { STATUS, mockFetch } from "./mockApi";

// WebGL is not available in jsdom: replace the engine and capture its callbacks.
const engine = vi.hoisted(() => ({ cb: null as EngineCallbacks | null, scenes: [] as unknown[], placing: [] as (number | null)[] }));
vi.mock("../dollhouse/engine", () => ({
  Dollhouse: class {
    constructor(_host: HTMLElement, _mini: HTMLCanvasElement | null, cb: EngineCallbacks) { engine.cb = cb; }
    setScene(s: unknown) { engine.scenes.push(s); }
    setOptions() {}
    setPlacing(id: number | null) { engine.placing.push(id); }
    resetView() {}
    dispose() {}
  },
}));

const dev = (id: number, name: string, status: string, extra: Record<string, unknown> = {}) => ({
  id, ip: `192.168.10.${id}`, name, mac: null, mac_randomized: false, vendor: null, hostname: null, type: "router",
  type_label: "Router / gateway", type_confidence: 0.8, type_source: "auto", family: "network",
  category: status === "roaming" ? "roaming" : status === "unidentified" ? "unidentified" : "fixed", status,
  floor: null, floor_name: null, room: null, x: null, z: null, is_this_computer: false, last_seen: "2026-10-29T10:00:00Z", estimate: null, ...extra,
});

const SCENE = {
  building: { id: 1, name: "Home" },
  floors: [{ id: 11, level: 0, name: "Ground floor" }, { id: 12, level: 1, name: "Floor 1" }],
  layout: {
    house: { width: 12, depth: 9, wall_height: 1, wall_thickness: 0.12, storey_height: 2.7 },
    rooms: [{ id: "hall", floor: 0, name: "Hallway", x: 6, z: 3.5, w: 3, d: 5.5, material: "tile", assumed: true, rects: [] }],
    walls: [], doors: [], furniture: [], walk: [],
  },
  layout_is_default: false,
  devices: [
    dev(1, "Router / gateway", "unplaced"),
    dev(2, "Office PC", "placed", { floor: 0, floor_name: "Ground floor", room: "hall", x: 8, z: 5 }),
    dev(3, "Phone or tablet", "roaming", { mac_randomized: true, estimate: { floor: 1, floor_name: "Floor 1", observed_at: "2026-10-29T10:00:00Z" } }),
    dev(4, "Unknown", "unidentified"),
    dev(5, "Printer", "floor_only", { floor: 1, floor_name: "Floor 1" }),
  ],
  trays: { unplaced: [1], floor_only: [5], roaming: [3], unidentified: [4], elsewhere: [] },
  links: [],
  meta: { last_scan: "2026-10-29T10:00:00Z", schematic_note: "Schematic, not to scale.", assumed_note: "Dashed = assumed.", readings_note: "", links_note: "Only evidence-backed links." },
};
const SITES = { buildings: [{ id: 1, name: "Home", notes: null, floors: [] }], assignable_devices: [], estimate_note: "" };
const DETAIL = { ...dev(1, "Router", "unplaced"), identity_basis: "mac", display_name: null, class_reason: null, last_ip: "192.168.10.1",
  first_seen: "2026-10-29T10:00:00Z", is_demo: false, device_class: "router", class_confidence: 0.8,
  identity_note: "", why_listed: "", ip_history: [], observations: [], changes: [], monitored: false, location: null };

beforeEach(() => { engine.cb = null; engine.scenes = []; engine.placing = []; });

function setup(extra: Record<string, unknown> = {}) {
  return mockFetch({
    "/api/system/status": STATUS, "/api/sites": SITES, "/api/sites/buildings/1/scene": SCENE,
    "/api/devices/1": DETAIL, "/api/devices/3": { ...DETAIL, id: 3 }, ...extra,
  });
}

describe("3D map page", () => {
  it("lists every non-pinned device in exactly one tray and passes the scene to the engine", async () => {
    setup();
    render(<Map3DPage />);
    const trays = await screen.findByRole("complementary", { name: "Devices not pinned to a room" });
    await within(trays).findByText("Router / gateway");
    for (const name of ["Router / gateway", "Phone or tablet", "Unknown", "Printer · Floor 1"]) {
      expect(within(trays).getAllByText(name)).toHaveLength(1);
    }
    expect(within(trays).queryByText("Office PC")).not.toBeInTheDocument(); // placed: drawn in 3D, not in a tray
    expect(within(trays).getByText(/Floor 1 \(controller estimate\)/)).toBeInTheDocument();
    await waitFor(() => expect(engine.scenes).toHaveLength(1));
    expect(screen.getByText(/Schematic, not to scale/)).toBeInTheDocument();
  });

  it("places a fixed device where the operator clicks", async () => {
    const user = userEvent.setup();
    const { calls } = setup({ "POST /api/sites/assign": { ok: true } });
    render(<Map3DPage />);
    await user.click(await screen.findByRole("button", { name: "Place devices" }));
    await user.click(screen.getByRole("button", { name: /Router \/ gateway/ }));
    expect(engine.placing.at(-1)).toBe(1);
    await engine.cb!.onPlace(0, "hall", 8.4, 4.4);
    await waitFor(() => expect(calls.some((c) => c.url === "/api/sites/assign")).toBe(true));
    expect(JSON.parse(String(calls.find((c) => c.url === "/api/sites/assign")!.init!.body)))
      .toEqual({ device_id: 1, floor_id: 11, room: "hall", x: 8.4, z: 4.4, tentative: false });
    expect(await screen.findByRole("status")).toHaveTextContent("Placed");
  });

  it("never lets a roaming device be picked for placement", async () => {
    const user = userEvent.setup();
    setup();
    render(<Map3DPage />);
    await user.click(await screen.findByRole("button", { name: "Place devices" }));
    await user.click(screen.getByRole("button", { name: /Phone or tablet/ }));
    expect(engine.placing.filter((p) => p !== null)).toEqual([]);
  });

  it("shows the tour stop the engine reports, with no invented Wi-Fi reading", async () => {
    setup();
    render(<Map3DPage />);
    await screen.findByRole("button", { name: "Place devices" });
    engine.cb!.onStop({ index: 0, total: 3, roomId: "hall", roomName: "Hallway", floorName: "Ground floor", assumed: true });
    const panel = await screen.findByLabelText("Current tour stop");
    await waitFor(() => expect(panel).toHaveTextContent("Stop 1 / 3 · Hallway"));
    expect(panel).toHaveTextContent("none recorded");
    expect(within(panel).getByRole("button", { name: "Office PC" })).toBeInTheDocument();
  });

  it("asks before a layout change that would unplace devices, then applies with force", async () => {
    const user = userEvent.setup();
    let n = 0;
    const { calls } = setup({
      "POST /api/sites/buildings/1/layout/template": () => (++n === 1
        ? { status: 409, body: { error: { code: "placements_affected", message: "1 placed device(s) would lose their room position: Office PC." } } }
        : { body: { saved: true, rooms: 2, unplaced: 1, placements_imported: 0 } }),
    });
    render(<Map3DPage />);
    await user.click(await screen.findByRole("button", { name: "Layout…" }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Use open plan" }));
    expect(await within(dialog).findByText(/would lose their room position/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Apply anyway" }));
    await waitFor(() => expect(n).toBe(2));
    const bodies = calls.filter((c) => c.url.endsWith("/layout/template")).map((c) => JSON.parse(String(c.init!.body)));
    expect(bodies).toEqual([{ template: "open_plan", force: false }, { template: "open_plan", force: true }]);
    expect(within(dialog).getByRole("button", { name: "Use apartment (every floor)" })).toBeEnabled();
  });

  it("offers to create a building when there is none", async () => {
    setup({ "/api/sites": { ...SITES, buildings: [] } });
    render(<Map3DPage />);
    expect(await screen.findByText("Create a building to start")).toBeInTheDocument();
  });
});
