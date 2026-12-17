import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { App } from "../App";
import { STATUS, mockFetch } from "./mockApi";

const KIND = {
  kind: "meraki", title: "Cisco Meraki Dashboard", description: "Reads devices.", api_versions: ["v1"],
  default_endpoint: "https://api.meraki.com/api/v1",
  credential_fields: [{ key: "api_key", label: "API key (read-only admin)", kind: "secret", required: true, help: "", choices: [], default: null }],
  option_fields: [
    { key: "organization_id", label: "Organization ID", kind: "text", required: true, help: "", choices: [], default: null },
    { key: "include_clients", label: "Import clients and their AP association", kind: "bool", required: false, help: "Includes guest devices.", choices: [], default: false },
  ],
  probes_hotel_network: false, limitations: ["Requires outbound HTTPS."],
};

const ITEM = {
  id: "abc123", kind: "meraki", title: "Cisco Meraki Dashboard", name: "Hotel Meraki", endpoint: "https://api.meraki.com/api/v1",
  api_version: "v1", options: { organization_id: "1" }, ca_file: null, read_only_confirmed: false, enabled: false,
  verified_at: "2026-10-28T10:00:00+00:00", last_test: { ok: true, message: "Connected.", at: "2026-10-28T10:00:00+00:00" },
  last_collect: null, credential_set: true, credential_updated_at: "2026-10-28T09:00:00+00:00", credential_fields: ["api_key"],
  protection: "windows-dpapi", can_enable: false, missing_for_enable: ["confirmation that the account is read-only"],
};

function setup(items = [ITEM]) {
  window.location.hash = "#/integrations";
  return mockFetch({
    "/api/system/status": STATUS,
    "GET /api/integrations": { kinds: [KIND], items, notice: "Integrations are read-only." },
    "POST /api/integrations": { ...ITEM, id: "new1" },
    "POST /api/integrations/abc123/credentials": ITEM,
    "POST /api/integrations/abc123/enable": { ...ITEM, enabled: true },
  });
}

describe("integrations page", () => {
  it("never shows stored credentials and uses password fields", async () => {
    const user = userEvent.setup();
    const { calls } = setup();
    const { container } = render(<App />);
    expect(await screen.findByText(/Stored \(windows-dpapi\)/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Replace credentials…" }));
    const dialog = await screen.findByRole("dialog");
    const field = within(dialog).getByLabelText("API key (read-only admin)") as HTMLInputElement;
    expect(field.type).toBe("password");
    expect(field.value).toBe("");
    const save = within(dialog).getByRole("button", { name: "Save credentials" });
    expect(save).toBeDisabled();
    await user.type(field, "secret-value-123");
    await user.click(save);
    await waitFor(() => expect(calls.some((c) => c.url === "/api/integrations/abc123/credentials")).toBe(true));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(container.textContent).not.toContain("secret-value-123");
  });

  it("enable requires the read-only confirmation", async () => {
    const user = userEvent.setup();
    const { calls } = setup();
    render(<App />);
    expect(await screen.findByText(/Before enabling: confirmation that the account is read-only/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Enable…" }));
    const dialog = await screen.findByRole("dialog");
    const enable = within(dialog).getByRole("button", { name: "Enable" });
    expect(enable).toBeDisabled();
    await user.click(within(dialog).getByRole("checkbox"));
    await user.click(enable);
    await waitFor(() => expect(calls.some((c) => c.url === "/api/integrations/abc123/enable")).toBe(true));
    const body = JSON.parse(String(calls.find((c) => c.url === "/api/integrations/abc123/enable")!.init!.body));
    expect(body).toEqual({ read_only_confirmed: true });
  });

  it("adding an integration prefills the documented endpoint and saves it disabled", async () => {
    const user = userEvent.setup();
    const { calls } = setup([]);
    render(<App />);
    await user.selectOptions(await screen.findByLabelText("Product"), "meraki");
    expect((screen.getByLabelText(/Endpoint/) as HTMLInputElement).value).toBe("https://api.meraki.com/api/v1");
    expect(screen.getByText(/Includes guest devices/)).toBeInTheDocument();
    await user.type(screen.getByLabelText(/Organization ID/), "123456");
    await user.click(screen.getByRole("button", { name: "Save (stays disabled)" }));
    await waitFor(() => expect(calls.some((c) => c.url === "/api/integrations" && c.init?.method === "POST")).toBe(true));
    const body = JSON.parse(String(calls.find((c) => c.url === "/api/integrations" && c.init?.method === "POST")!.init!.body));
    expect(body).toMatchObject({ kind: "meraki", api_version: "v1", options: { organization_id: "123456", include_clients: false } });
  });
});
