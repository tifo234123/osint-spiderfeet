import { describe, expect, it } from "vitest";
import { fetchTorHealth, resolveApiBaseUrl } from "@/lib/upstream";
import type { TorHealthStatus } from "@sentinelforge/shared-ts";

function respond(body: unknown, status = 200): typeof fetch {
  return async () =>
    new Response(typeof body === "string" ? body : JSON.stringify(body), {
      status,
      headers: { "content-type": "application/json" },
    });
}

const validTorHealth: TorHealthStatus = {
  enabled: true,
  status: "ok",
  bootstrap_progress: 100,
  socks_port: 9050,
  http_tunnel_port: 8080,
  active_circuits: 3,
  excluded_nodes: 2,
  newnym_cooldown_remaining_s: 0,
  clearnet_fallback_enabled: false,
  detail: "circuits established",
};

describe("fetchTorHealth", () => {
  it("calls the tor health path and returns the body", async () => {
    let called = "";
    const fetchImpl: typeof fetch = async (input) => {
      called = String(input);
      return respond(validTorHealth)(input);
    };
    const envelope = await fetchTorHealth("http://api:8000", fetchImpl);
    expect(called).toBe("http://api:8000/api/v1/tor/health");
    expect(envelope.ok).toBe(true);
    if (envelope.ok) expect(envelope.data).toEqual(validTorHealth);
  });

  it("reports an unconfigured base url without fetching", async () => {
    const envelope = await fetchTorHealth(null, () => {
      throw new Error("must not fetch");
    });
    expect(envelope).toMatchObject({ ok: false, error: { kind: "unconfigured" } });
  });

  it("maps a connection failure to unreachable without leaking the cause", async () => {
    const envelope = await fetchTorHealth("http://api:8000", async () => {
      throw new TypeError("getaddrinfo ENOTFOUND secret-tor.internal");
    });
    expect(envelope).toMatchObject({ ok: false, error: { kind: "unreachable" } });
    expect(JSON.stringify(envelope)).not.toContain("secret-tor");
  });

  it("maps a timeout", async () => {
    const envelope = await fetchTorHealth("http://api:8000", async () => {
      throw new DOMException("timed out", "TimeoutError");
    });
    expect(envelope).toMatchObject({ ok: false, error: { kind: "timeout" } });
  });

  it("maps a non-2xx answer to http with its status", async () => {
    const envelope = await fetchTorHealth("http://api:8000", respond({ error: {} }, 503));
    expect(envelope).toMatchObject({ ok: false, error: { kind: "http", http_status: 503 } });
  });

  it("rejects a body that is not JSON or not the contract", async () => {
    expect(await fetchTorHealth("http://api:8000", respond("<html>"))).toMatchObject({
      ok: false,
      error: { kind: "invalid" },
    });
    expect(await fetchTorHealth("http://api:8000", respond({ status: "ok" }))).toMatchObject({
      ok: false,
      error: { kind: "invalid" },
    });
  });

  it("accepts a bootstrapping response with progress", async () => {
    const bootstrapping = { ...validTorHealth, status: "bootstrapping" as const, bootstrap_progress: 67 };
    const envelope = await fetchTorHealth("http://api:8000", respond(bootstrapping));
    expect(envelope.ok).toBe(true);
    if (envelope.ok) expect(envelope.data.bootstrap_progress).toBe(67);
  });

  it("accepts a disabled tor response (enabled: false)", async () => {
    const disabled = { ...validTorHealth, enabled: false };
    const envelope = await fetchTorHealth("http://api:8000", respond(disabled));
    expect(envelope.ok).toBe(true);
    if (envelope.ok) expect(envelope.data.enabled).toBe(false);
  });

  it("accepts fractional newnym_cooldown_remaining_s values", async () => {
    const cooling = { ...validTorHealth, newnym_cooldown_remaining_s: 42.137 };
    const envelope = await fetchTorHealth("http://api:8000", respond(cooling));
    expect(envelope.ok).toBe(true);
    if (envelope.ok) expect(envelope.data.newnym_cooldown_remaining_s).toBe(42.137);
  });
});

describe("resolveApiBaseUrl (tor path uses same resolver)", () => {
  it("defaults to the local api and strips a trailing slash", () => {
    expect(resolveApiBaseUrl({})).toBe("http://127.0.0.1:8000");
    expect(resolveApiBaseUrl({ API_INTERNAL_URL: "http://api:8000/" })).toBe("http://api:8000");
  });

  it("rejects a non-http scheme and garbage", () => {
    expect(resolveApiBaseUrl({ API_INTERNAL_URL: "file:///etc/passwd" })).toBeNull();
    expect(resolveApiBaseUrl({ API_INTERNAL_URL: "not a url" })).toBeNull();
  });
});