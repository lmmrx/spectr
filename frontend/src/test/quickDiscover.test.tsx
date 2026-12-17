import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { QuickDiscover } from "../components/QuickDiscover";
import { JOB, STATUS, mockFetch } from "./mockApi";

const IFACE = {
  name: "Wi-Fi", is_up: true, address: "192.168.10.50", netmask: "255.255.255.0", network: "192.168.10.0/24",
  address_count: 256, mac: null, proposed_target: "192.168.10.0/24", proposal_notes: [],
};

describe("Discover devices button", () => {
  it("one click on Scan now starts discovery of the connected network, with no approval step", async () => {
    const user = userEvent.setup();
    const { calls } = mockFetch({ "/api/interfaces": [IFACE], "/api/system/status": STATUS, "POST /api/scans/discover": JOB });
    render(<QuickDiscover />);
    await user.click(screen.getByRole("button", { name: "Discover devices" }));
    const dialog = await screen.findByRole("dialog");
    expect(await within(dialog).findByText("192.168.10.0/24")).toBeInTheDocument();
    expect(within(dialog).queryByRole("checkbox")).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Scan now" }));
    await waitFor(() => expect(window.location.hash).toBe(`#/scans/${JOB.id}`));
    const post = calls.find((c) => c.url === "/api/scans/discover")!;
    expect(JSON.parse(String(post.init!.body))).toEqual({ interface: "Wi-Fi|192.168.10.50" });
    expect(calls.some((c) => c.url === "/api/scopes")).toBe(false);
  });

  it("nothing starts when Nmap is missing", async () => {
    const user = userEvent.setup();
    mockFetch({ "/api/interfaces": [IFACE], "/api/system/status": { ...STATUS, nmap: { found: false, version: null } } });
    render(<QuickDiscover />);
    await user.click(screen.getByRole("button", { name: "Discover devices" }));
    expect(await screen.findByText(/Nmap is not installed/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Scan now" })).toBeDisabled();
  });

  it("shows backend errors such as a scan already running", async () => {
    const user = userEvent.setup();
    mockFetch({
      "/api/interfaces": [IFACE], "/api/system/status": STATUS,
      "POST /api/scans/discover": { status: 409, body: { error: { code: "scan_busy", message: "A scan is already running." } } },
    });
    render(<QuickDiscover />);
    await user.click(screen.getByRole("button", { name: "Discover devices" }));
    await user.click(await screen.findByRole("button", { name: "Scan now" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("A scan is already running.");
  });

  it("does nothing until pressed", () => {
    const { calls } = mockFetch({});
    render(<QuickDiscover />);
    expect(calls).toHaveLength(0);
  });
});
