import { describe, expect, it } from "vitest";
import { fetchSchemaStatus, fetchSystemStatus, resolveApiBaseUrl } from "@/lib/upstream";
import { systemStatus } from "./fixtures";

function respond(body: unknown, status = 200): typeof fetch {
  return async () =>
    new Response(typeof body === "string" ? body : JSON.stringify(body), {
      status,
      headers: { "content-type": "application/json" },
    });
}

describe("resolveApiBaseUrl", () => {
  it("defaults to the local api and strips a trailing slash", () => {
    expect(resolveApiBaseUrl({})).toBe("http://127.0.0.1:8000");
    expect(resolveApiBaseUrl({ API_INTERNAL_URL: "http://api:8000/" })).toBe("http://api:8000");
  });

  it("rejects a non-http scheme and garbage", () => {
    expect(resolveApiBaseUrl({ API_INTERNAL_URL: "file:///etc/passwd" })).toBeNull();
    expect(resolveApiBaseUrl({ API_INTERNAL_URL: "not a url" })).toBeNull();
  });
});

describe("fetchSystemStatus", () => {
  it("calls the status path and returns the body", async () => {
    let called = "";
    const fetchImpl: typeof fetch = async (input) => {
      called = String(input);
      return respond(systemStatus())(input);
    };
    const envelope = await fetchSystemStatus("http://api:8000", fetchImpl);
    expect(called).toBe("http://api:8000/api/v1/system/status");
    expect(envelope.ok).toBe(true);
  });

  it("reports an unconfigured base url without fetching", async () => {
    const envelope = await fetchSystemStatus(null, () => {
      throw new Error("must not fetch");
    });
    expect(envelope).toMatchObject({ ok: false, error: { kind: "unconfigured" } });
  });

  it("maps a connection failure to unreachable without leaking the cause", async () => {
    const envelope = await fetchSystemStatus("http://api:8000", async () => {
      throw new TypeError("getaddrinfo ENOTFOUND secret-host.internal");
    });
    expect(envelope).toMatchObject({ ok: false, error: { kind: "unreachable" } });
    expect(JSON.stringify(envelope)).not.toContain("secret-host");
  });

  it("maps a timeout", async () => {
    const envelope = await fetchSystemStatus("http://api:8000", async () => {
      throw new DOMException("timed out", "TimeoutError");
    });
    expect(envelope).toMatchObject({ ok: false, error: { kind: "timeout" } });
  });

  it("maps a non-2xx answer to http with its status", async () => {
    const envelope = await fetchSystemStatus("http://api:8000", respond({ error: {} }, 503));
    expect(envelope).toMatchObject({ ok: false, error: { kind: "http", http_status: 503 } });
  });

  it("rejects a body that is not JSON or not the contract", async () => {
    expect(await fetchSystemStatus("http://api:8000", respond("<html>"))).toMatchObject({
      ok: false,
      error: { kind: "invalid" },
    });
    expect(await fetchSystemStatus("http://api:8000", respond({ status: "ok" }))).toMatchObject({
      ok: false,
      error: { kind: "invalid" },
    });
  });
});

describe("fetchSchemaStatus", () => {
  const schema = { alembic_revision: "0008", tables: { users: 1 }, buckets: [] };

  it("calls the schema path and returns the body", async () => {
    let called = "";
    const fetchImpl: typeof fetch = async (input) => {
      called = String(input);
      return respond(schema)(input);
    };
    const envelope = await fetchSchemaStatus("http://api:8000", fetchImpl);
    expect(called).toBe("http://api:8000/api/v1/system/schema");
    expect(envelope).toMatchObject({ ok: true, data: schema });
  });

  it("names the schema endpoint on a 404", async () => {
    const envelope = await fetchSchemaStatus("http://api:8000", respond({}, 404));
    expect(envelope).toMatchObject({
      ok: false,
      error: { kind: "http", http_status: 404, message: "schema endpoint returned HTTP 404" },
    });
  });

  it("maps a connection failure to unreachable without leaking the cause", async () => {
    const envelope = await fetchSchemaStatus("http://api:8000", async () => {
      throw new TypeError("connect ECONNREFUSED 10.0.0.7:8000 api.internal");
    });
    expect(envelope).toMatchObject({ ok: false, error: { kind: "unreachable" } });
    expect(JSON.stringify(envelope)).not.toMatch(/10\.0\.0\.7|api\.internal/);
  });

  it("rejects a body that is not SchemaStatusResponse", async () => {
    const envelope = await fetchSchemaStatus(
      "http://api:8000",
      respond({ alembic_revision: "0008", tables: { users: -1 }, buckets: [] }),
    );
    expect(envelope).toMatchObject({
      ok: false,
      error: { kind: "invalid", message: "response does not match SchemaStatusResponse" },
    });
  });

  it("surfaces FastAPI detail on 409", async () => {
    const envelope = await fetchSchemaStatus(
      "http://api:8000",
      respond({ detail: "an active crawl job already exists for this source" }, 409),
    );
    expect(envelope.ok).toBe(false);
    if (!envelope.ok) {
      expect(envelope.error).toMatchObject({
        kind: "http",
        http_status: 409,
        message: "schema endpoint returned HTTP 409: an active crawl job already exists for this source",
      });
    }
  });

  it("redacts internal URLs and host:port in detail", async () => {
    const envelope = await fetchSchemaStatus(
      "http://api:8000",
      respond(
        { detail: "connection failed to http://secret-host.internal:8000 and 10.0.0.7:8000 api.internal" },
        503,
      ),
    );
    expect(envelope.ok).toBe(false);
    if (!envelope.ok) {
      expect(envelope.error.kind).toBe("http");
      expect(envelope.error.http_status).toBe(503);
      const msg = envelope.error.message;
      expect(msg).toContain("[URL]");
      expect(msg).toContain("[HOST:PORT]");
      expect(msg).not.toContain("secret-host.internal");
      expect(msg).not.toContain("10.0.0.7");
      expect(msg).not.toContain("api.internal");
    }
  });

  it("keeps default message for non-JSON error body", async () => {
    const envelope = await fetchSchemaStatus("http://api:8000", respond("<html>server error</html>", 500));
    expect(envelope.ok).toBe(false);
    if (!envelope.ok) {
      expect(envelope.error).toMatchObject({
        kind: "http",
        http_status: 500,
        message: "schema endpoint returned HTTP 500",
      });
    }
  });

  it("keeps default message for JSON without detail", async () => {
    const envelope = await fetchSchemaStatus("http://api:8000", respond({ error: "bad request" }, 400));
    expect(envelope.ok).toBe(false);
    if (!envelope.ok) {
      expect(envelope.error).toMatchObject({
        kind: "http",
        http_status: 400,
        message: "schema endpoint returned HTTP 400",
      });
    }
  });

  it("caps detail length at 200 chars", async () => {
    const longDetail = "x".repeat(250);
    const envelope = await fetchSchemaStatus("http://api:8000", respond({ detail: longDetail }, 422));
    expect(envelope.ok).toBe(false);
    if (!envelope.ok) {
      expect(envelope.error.message.length).toBeLessThanOrEqual("schema endpoint returned HTTP 422: ".length + 201);
      expect(envelope.error.message).toContain("…");
    }
  });

  it("extracts error.message from SentinelForge standard error envelope and redacts hostnames", async () => {
    const envelope = await fetchSchemaStatus(
      "http://api:8000",
      respond(
        { error: { message: "connection failed to http://secret-host.internal:8000 and 10.0.0.7:8000 api.internal" } },
        503,
      ),
    );
    expect(envelope.ok).toBe(false);
    if (!envelope.ok) {
      expect(envelope.error.kind).toBe("http");
      expect(envelope.error.http_status).toBe(503);
      const msg = envelope.error.message;
      expect(msg).toContain("[URL]");
      expect(msg).toContain("[HOST:PORT]");
      expect(msg).not.toContain("secret-host.internal");
      expect(msg).not.toContain("10.0.0.7");
      expect(msg).not.toContain("api.internal");
    }
  });

  it("prefers error.message over detail when both present", async () => {
    const envelope = await fetchSchemaStatus(
      "http://api:8000",
      respond(
        { detail: "fastapi detail", error: { message: "sentinelforge error message" } },
        400,
      ),
    );
    expect(envelope.ok).toBe(false);
    if (!envelope.ok) {
      expect(envelope.error.message).toContain("sentinelforge error message");
    }
  });
});

describe("PR-06 Scout upstream helpers", () => {
  const mockCandidate = {
    id: "cand-001",
    source_type: "paste_site",
    network_tier: "clearnet",
    canonical_url_or_handle: "https://example.com",
    discovered_via: "query" as const,
    discovery_query: "breach forum",
    reasoning: "Found via search",
    watch_term_hit_rate: 0.8,
    freshness_score: 0.9,
    link_centrality_score: 0.7,
    composite_score: 0.8,
    admission_threshold: 0.5,
    auto_scrape_eligible: false,
    status: "discovered" as const,
    tor_circuit_isolation_required: false,
    evidence_doc_ids: ["doc-1"],
    llm_run_id: "run-001",
    discovered_at: "2026-01-15T10:00:00+00:00",
  };

  const mockCandidateList = { total: 1, items: [mockCandidate] };
  const mockRun = {
    id: "run-001",
    task_type: "discovery" as const,
    provider: "anthropic" as const,
    model: "test-scout-model",
    effort: "medium" as const,
    prompt_tokens: 500,
    completion_tokens: 200,
    estimated_cost_usd: 0.003,
    latency_ms: 1500,
    attempts: 1,
    fallback_depth: 0,
    status: "succeeded",
    error_detail: null,
    created_at: "2026-01-15T10:00:00+00:00",
  };
  const mockRunList = { total: 1, items: [mockRun] };

  const discoverResponse = { task_id: "task-001", status: "queued" as const, tenant_id: "tenant-001", detail: null };
  const approveResponse = { candidate: mockCandidate, source: { id: "src-1", name: "Test", source_type: "paste_site" as const, network_tier: "clearnet" as const, canonical_url_or_handle: "https://example.com", politeness_delay_seconds: 30, max_circuits_per_source: 1, clearnet_fallback_allowed: true, tor_circuit_isolation_required: false, composite_score: 0.8, enabled: true, last_crawled_at: null, created_at: "2026-01-15T10:00:00+00:00" } };

  it("fetchScoutCandidates calls correct path with query params", async () => {
    let called = "";
    const fetchImpl: typeof fetch = async (input) => {
      called = String(input);
      return respond(mockCandidateList)(input);
    };
    const envelope = await (await import("@/lib/upstream")).fetchScoutCandidates("http://api:8000", fetchImpl, 5000, "?status=discovered&min_score=0.5");
    expect(called).toBe("http://api:8000/api/v1/scout/candidates?status=discovered&min_score=0.5");
    expect(envelope.ok).toBe(true);
  });

  it("postScoutDiscover calls correct path with payload", async () => {
    let called = "";
    let calledBody: unknown;
    const fetchImpl: typeof fetch = async (input, init) => {
      called = String(input);
      calledBody = init?.body ? JSON.parse(init.body as string) : undefined;
      return respond(discoverResponse)(input);
    };
    const { postScoutDiscover } = await import("@/lib/upstream");
    const envelope = await postScoutDiscover("http://api:8000", { include_seeds: true }, fetchImpl, 5000);
    expect(called).toBe("http://api:8000/api/v1/scout/discover");
    expect(calledBody).toEqual({ include_seeds: true });
    expect(envelope.ok).toBe(true);
  });

  it("approveScoutCandidate calls correct path with payload", async () => {
    let called = "";
    let calledBody: unknown;
    const fetchImpl: typeof fetch = async (input, init) => {
      called = String(input);
      calledBody = init?.body ? JSON.parse(init.body as string) : undefined;
      return respond(approveResponse)(input);
    };
    const { approveScoutCandidate } = await import("@/lib/upstream");
    const envelope = await approveScoutCandidate("http://api:8000", "cand-001", { name: "Test", politeness_delay_seconds: 30, max_circuits_per_source: 1, enabled: true }, fetchImpl, 5000);
    expect(called).toBe("http://api:8000/api/v1/scout/candidates/cand-001/approve");
    expect(calledBody).toEqual({ name: "Test", politeness_delay_seconds: 30, max_circuits_per_source: 1, enabled: true });
    expect(envelope.ok).toBe(true);
  });

  it("rejectScoutCandidate calls correct path", async () => {
    let called = "";
    const fetchImpl: typeof fetch = async (input) => {
      called = String(input);
      return respond(mockCandidate)(input);
    };
    const { rejectScoutCandidate } = await import("@/lib/upstream");
    const envelope = await rejectScoutCandidate("http://api:8000", "cand-001", { reason: "spam" }, fetchImpl, 5000);
    expect(called).toBe("http://api:8000/api/v1/scout/candidates/cand-001/reject");
    expect(envelope.ok).toBe(true);
  });

  it("quarantineScoutCandidate calls correct path", async () => {
    let called = "";
    const fetchImpl: typeof fetch = async (input) => {
      called = String(input);
      return respond(mockCandidate)(input);
    };
    const { quarantineScoutCandidate } = await import("@/lib/upstream");
    const envelope = await quarantineScoutCandidate("http://api:8000", "cand-001", { reason: "suspicious" }, fetchImpl, 5000);
    expect(called).toBe("http://api:8000/api/v1/scout/candidates/cand-001/quarantine");
    expect(envelope.ok).toBe(true);
  });

  it("fetchScoutRuns calls correct path", async () => {
    let called = "";
    const fetchImpl: typeof fetch = async (input) => {
      called = String(input);
      return respond(mockRunList)(input);
    };
    const { fetchScoutRuns } = await import("@/lib/upstream");
    const envelope = await fetchScoutRuns("http://api:8000", fetchImpl, 5000);
    expect(called).toBe("http://api:8000/api/v1/scout/runs");
    expect(envelope.ok).toBe(true);
  });
});
