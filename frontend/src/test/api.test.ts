import { describe, expect, it } from "vitest";
import { ApiError, api } from "../api";
import { mockFetch } from "./mockApi";

describe("api client", () => {
  it("bootstraps a session and sends the CSRF token only on mutations", async () => {
    const { calls } = mockFetch({ "GET /api/scopes": [], "POST /api/scopes": { id: 1 } });
    await api.scopes();
    await api.approveScope({ cidr: "192.168.10.0/24", confirm_cidr: "192.168.10.0/24", label: "x" });
    expect(calls[0]!.url).toBe("/api/session");
    const getHeaders = calls[1]!.init!.headers as Record<string, string>;
    const postHeaders = calls[2]!.init!.headers as Record<string, string>;
    expect(getHeaders["X-CSRF-Token"]).toBeUndefined();
    expect(postHeaders["X-CSRF-Token"]).toBe("csrf-1");
    expect(calls[2]!.init!.credentials).toBe("same-origin");
  });

  it("re-bootstraps once after a 401 (backend restarted)", async () => {
    let n = 0;
    const { calls } = mockFetch({
      "GET /api/devices": () => (++n === 1 ? { status: 401, body: { error: { code: "no_session", message: "x" } } } : { body: { total: 0, items: [] } }),
    });
    await expect(api.devices()).resolves.toMatchObject({ total: 0 });
    expect(calls.filter((c) => c.url === "/api/session")).toHaveLength(2);
  });

  it("surfaces backend error codes and messages", async () => {
    mockFetch({
      "POST /api/scans/preview": { status: 400, body: { error: { code: "not_approved", message: "Not inside any approved scope." } } },
    });
    const err = await api.previewScan({ target: "10.0.0.0/24" }).catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ status: 400, code: "not_approved", message: "Not inside any approved scope." });
  });

  it("encodes query parameters", async () => {
    const { calls } = mockFetch({ "GET /api/devices": { total: 0, items: [] } });
    await api.devices("a&b=c");
    expect(calls[1]!.url).toBe("/api/devices?q=a%26b%3Dc&limit=100&offset=0");
  });
});
