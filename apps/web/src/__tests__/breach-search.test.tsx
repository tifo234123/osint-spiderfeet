import { afterEach, describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { NextRequest } from "next/server";
import { BreachSearchWorkspace } from "@/components/breach-search-workspace";
import { fetchBreaches, postBreachLookup, postPwnedPassword } from "@/lib/upstream";
import { GET as getBreachesRoute } from "@/app/api/breaches/route";
import { POST as postLookupRoute } from "@/app/api/breaches/lookup/route";
import { POST as postPwnedPasswordRoute } from "@/app/api/breaches/pwned-password/route";
import type {
  BreachHit,
  BreachListResponse,
  BreachLookupResponse,
  ProviderLookupStatus,
  PwnedPasswordResponse,
  StealerExposure,
} from "@sentinelforge/shared-ts";

const sampleProvider: ProviderLookupStatus = {
  provider: "hibp",
  status: "ok",
  breach_count: 1,
  latency_ms: 120.4,
  cached: false,
  detail: null,
};

const sampleHit: BreachHit = {
  source_provider: "hibp",
  external_key: "test-breach-123",
  name: "Test Breach",
  title: "Test Breach Title",
  domain: "example.com",
  breach_date: "2023-01-15",
  added_date: "2023-01-20T10:30:00Z",
  pwn_count: 100000,
  description: "",
  data_classes: ["Email addresses", "Passwords", "Names"],
  is_verified: true,
  is_sensitive: false,
  finding_type: "breach_exposure",
  industry: "Technology",
  password_risk: "High",
  references: ["https://example.com/breach"],
  evidence_document_id: "doc-abc123",
  finding_id: "finding-xyz789",
};

const sampleStealer: StealerExposure = {
  date_compromised: "2023-06-10",
  operating_system: "Windows 10",
  computer_name_redacted: "DESKTOP-***",
  total_corporate_services: 5,
  total_user_services: 12,
  antiviruses: ["Windows Defender"],
};

const sampleLookupResponse: BreachLookupResponse = {
  query: "test@example.com",
  query_type: "email",
  breached: true,
  breach_count: 1,
  stealer_count: 1,
  risk_score: 79.5,
  risk_label: "Critical",
  risk_breakdown: {
    breach_volume: 15.0,
    stealer_exposure: 35.0,
    sensitive_data_classes: 29.5,
    plaintext_password_risk: 0.0,
  },
  exposed_data_classes: ["Email addresses", "Passwords", "Names"],
  breaches: [sampleHit],
  stealers: [sampleStealer],
  providers: [sampleProvider],
  persisted: true,
  checked_at: "2026-11-27T19:00:00.000Z",
};

const sampleListResponse: BreachListResponse = {
  total: 1,
  items: [
    {
      id: "evt-1",
      source_provider: "hibp",
      external_key: "test-breach-123",
      name: "Test Breach",
      title: "Test Breach Title",
      domain: "example.com",
      breach_date: "2023-01-15",
      added_date: "2023-01-20T10:30:00Z",
      pwn_count: 100000,
      data_classes: ["Email addresses", "Passwords"],
      is_verified: true,
      is_sensitive: false,
      raw_document_id: "doc-abc123",
    },
  ],
};

const samplePwnedResponse: PwnedPasswordResponse = {
  pwned: true,
  count: 1042000,
  checked_prefix: "5BAA6",
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(typeof body === "string" ? body : JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("BreachSearchWorkspace SSR rendering", () => {
  it("renders search input, tabs, and empty state prompt", () => {
    const html = renderToStaticMarkup(<BreachSearchWorkspace />);
    expect(html).toContain('placeholder="Enter email or domain…"');
    expect(html).toContain("Breach Lookup");
    expect(html).toContain("Pwned Password");
    expect(html).toContain("History");
    expect(html).toContain("Enter an email or domain to begin");
  });

  it("prefills the input value when initialQuery is supplied", () => {
    const html = renderToStaticMarkup(<BreachSearchWorkspace initialQuery="test@example.com" />);
    expect(html).toContain('value="test@example.com"');
    expect(html).toContain("Search");
  });
});

describe("PR-04 upstream breach clients", () => {
  it("postBreachLookup posts query and options and validates BreachLookupResponse", async () => {
    const mockFetch = vi.fn<typeof fetch>(async () => jsonResponse(sampleLookupResponse));
    const envelope = await postBreachLookup(
      "http://api:8000",
      { query: "test@example.com", persist: false },
      mockFetch,
    );

    expect(mockFetch).toHaveBeenCalledTimes(1);
    const [url, init] = mockFetch.mock.calls[0] ?? [];
    expect(url).toBe("http://api:8000/api/v1/breaches/lookup");
    expect(init?.method).toBe("POST");
    expect(JSON.parse(String(init?.body))).toEqual({ query: "test@example.com", persist: false });
    expect(envelope.ok).toBe(true);
    if (envelope.ok) {
      expect(envelope.data.breached).toBe(true);
      expect(envelope.data.risk_score).toBe(79.5);
      expect(envelope.data.providers[0]?.latency_ms).toBe(120.4);
    }
  });

  it("postBreachLookup maps timeouts, network errors, and invalid payloads cleanly", async () => {
    const timeoutFetch = vi.fn<typeof fetch>(async () => {
      throw new DOMException("timed out", "TimeoutError");
    });
    expect(await postBreachLookup("http://api:8000", "test@example.com", timeoutFetch)).toMatchObject(
      { ok: false, error: { kind: "timeout" } },
    );

    const networkFetch = vi.fn<typeof fetch>(async () => {
      throw new TypeError("connect ECONNREFUSED internal-api.secret");
    });
    const failed = await postBreachLookup("http://api:8000", "test@example.com", networkFetch);
    expect(failed).toMatchObject({ ok: false, error: { kind: "unreachable" } });
    expect(JSON.stringify(failed)).not.toContain("internal-api.secret");

    const invalidFetch = vi.fn<typeof fetch>(async () => jsonResponse({ bad: true }));
    expect(await postBreachLookup("http://api:8000", "test@example.com", invalidFetch)).toMatchObject(
      { ok: false, error: { kind: "invalid" } },
    );
  });

  it("fetchBreaches calls /api/v1/breaches with optional query string", async () => {
    const mockFetch = vi.fn<typeof fetch>(async () => jsonResponse(sampleListResponse));
    const envelope = await fetchBreaches("http://api:8000", mockFetch, 5000, "?limit=10");

    expect(mockFetch).toHaveBeenCalledTimes(1);
    expect(mockFetch.mock.calls[0]?.[0]).toBe("http://api:8000/api/v1/breaches?limit=10");
    expect(envelope.ok).toBe(true);
    if (envelope.ok) {
      expect(envelope.data.total).toBe(1);
      expect(envelope.data.items[0]?.name).toBe("Test Breach");
    }
  });

  it("postPwnedPassword sends only SHA-1 prefix and suffix", async () => {
    const mockFetch = vi.fn<typeof fetch>(async () => jsonResponse(samplePwnedResponse));
    const suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";
    const envelope = await postPwnedPassword("http://api:8000", "5BAA6", suffix, mockFetch);

    expect(mockFetch).toHaveBeenCalledTimes(1);
    const [url, init] = mockFetch.mock.calls[0] ?? [];
    expect(url).toBe("http://api:8000/api/v1/breaches/pwned-password");
    expect(JSON.parse(String(init?.body))).toEqual({ sha1_prefix: "5BAA6", sha1_suffix: suffix });
    expect(envelope.ok).toBe(true);
    if (envelope.ok) {
      expect(envelope.data.pwned).toBe(true);
      expect(envelope.data.count).toBeGreaterThan(1000000);
    }
  });
});

describe("Next.js /api/breaches proxy route handlers", () => {
  it("POST /api/breaches/lookup returns ok:true envelope and forwards persist:false", async () => {
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(jsonResponse({ ...sampleLookupResponse, persisted: false }));

    const req = new NextRequest("http://localhost:3000/api/breaches/lookup", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ query: "test@example.com", persist: false }),
    });
    const res = await postLookupRoute(req);
    const body = (await res.json()) as { ok: boolean; data: BreachLookupResponse };

    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(body.ok).toBe(true);
    expect(body.data.query).toBe("test@example.com");
    expect(body.data.persisted).toBe(false);
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(JSON.parse(String(fetchSpy.mock.calls[0]?.[1]?.body))).toEqual({
      query: "test@example.com",
      persist: false,
    });
  });

  it("POST /api/breaches/lookup rejects empty query with HTTP 400", async () => {
    const req = new NextRequest("http://localhost:3000/api/breaches/lookup", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ query: "   " }),
    });
    const res = await postLookupRoute(req);
    const body = (await res.json()) as { ok: boolean; error: { kind: string } };
    expect(res.status).toBe(400);
    expect(body.ok).toBe(false);
    expect(body.error.kind).toBe("invalid");
  });

  it("GET /api/breaches returns ok:true envelope with no-store header", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(jsonResponse(sampleListResponse));

    const req = new NextRequest("http://localhost:3000/api/breaches?limit=5");
    const res = await getBreachesRoute(req);
    const body = (await res.json()) as { ok: boolean; data: BreachListResponse };

    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(body.ok).toBe(true);
    expect(body.data.total).toBe(1);
  });

  it("POST /api/breaches/pwned-password validates SHA-1 hex split and returns ok:true", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(jsonResponse(samplePwnedResponse));

    const badReq = new NextRequest("http://localhost:3000/api/breaches/pwned-password", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ sha1_prefix: "ZZZZZ", sha1_suffix: "1E4C9B93F3F0682250B6CF8331B7EE68FD8" }),
    });
    const badRes = await postPwnedPasswordRoute(badReq);
    expect(badRes.status).toBe(400);

    const goodReq = new NextRequest("http://localhost:3000/api/breaches/pwned-password", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        sha1_prefix: "5baa6",
        sha1_suffix: "1e4c9b93f3f0682250b6cf8331b7ee68fd8",
      }),
    });
    const goodRes = await postPwnedPasswordRoute(goodReq);
    const body = (await goodRes.json()) as { ok: boolean; data: PwnedPasswordResponse };
    expect(goodRes.status).toBe(200);
    expect(body.ok).toBe(true);
    expect(body.data.pwned).toBe(true);
    expect(body.data.checked_prefix).toBe("5BAA6");
  });
});
