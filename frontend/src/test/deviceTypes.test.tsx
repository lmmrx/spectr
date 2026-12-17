import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { App } from "../App";
import { STATUS, mockFetch } from "./mockApi";

const PHONE = {
  id: 3, identity_basis: "mac", display_name: null, mac: "DA:A1:19:00:00:01", mac_randomized: true, hostname: "iphone-de-ana",
  vendor: null, device_class: "phone", class_confidence: 0.85, class_reason: "hostname “iphone-de-ana” looks like a phone/tablet name",
  class_source: "auto", last_ip: "192.168.10.30", first_seen: "2026-10-28T10:00:00+00:00", last_seen: "2026-10-28T10:00:00+00:00",
  is_demo: false,
};
const MANUAL = { ...PHONE, id: 4, hostname: "lobby-box", device_class: "camera", class_confidence: 1, class_source: "manual", class_reason: "Set by admin" };

describe("device types", () => {
  it("shows the type, how sure it is, and who set it; filter is sent to the API", async () => {
    const user = userEvent.setup();
    const { calls } = mockFetch({ "/api/system/status": STATUS, "/api/devices": { total: 2, limit: 500, offset: 0, items: [PHONE, MANUAL] } });
    window.location.hash = "#/devices";
    render(<App />);
    const table = await screen.findByRole("table");
    expect(within(table).getByText(/Phone or tablet/)).toBeInTheDocument();
    expect(within(table).getByText("(85% sure)")).toBeInTheDocument();
    expect(within(table).getByText("set by you")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Filter by device type"), "camera");
    await waitFor(() => expect(calls.some((c) => c.url.includes("device_class=camera"))).toBe(true));
  });

  it("explains the guess and lets the operator change it", async () => {
    const user = userEvent.setup();
    const detail = { ...PHONE, identity_note: "", why_listed: "", ip_history: [], observations: [], changes: [], monitored: false, location: null };
    const { calls } = mockFetch({
      "/api/system/status": STATUS,
      "/api/devices": { total: 1, limit: 500, offset: 0, items: [PHONE] },
      "/api/devices/3": detail,
      "POST /api/devices/3/type": { ...PHONE, device_class: "computer", class_source: "manual" },
    });
    window.location.hash = "#/devices/3";
    render(<App />);
    const panel = await screen.findByRole("complementary", { name: "Device details" });
    expect(await within(panel).findByText(/Why: hostname/)).toBeInTheDocument();
    const save = within(panel).getByRole("button", { name: "Save" });
    expect(save).toBeDisabled();
    await user.selectOptions(within(panel).getByLabelText("Change device type"), "computer");
    await user.click(save);
    await waitFor(() => expect(calls.some((c) => c.url === "/api/devices/3/type")).toBe(true));
    expect(JSON.parse(String(calls.find((c) => c.url === "/api/devices/3/type")!.init!.body))).toEqual({ device_class: "computer" });
  });
});
