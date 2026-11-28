import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { renderToString } from "react-dom/server";
import { SourcesWorkspace } from "@/components/sources-workspace";
import type { NextRequest } from "next/server";
import {
  isSourceCandidateRecord,
  isSourceCandidateListResponse,
  isCandidateApproveResponse,
  isScoutDiscoverResponse,
  isScoutRunRecord,
  isScoutRunListResponse,
  type SourceCandidateRecord,
  type SourceCandidateListResponse,
  type CandidateApproveResponse,
  type ScoutDiscoverResponse,
  type ScoutRunRecord,
  type ScoutRunListResponse,
} from "@sentinelforge/shared-ts";

const mockCandidateRecord = (overrides: Partial<Record<string, unknown>> = {}): SourceCandidateRecord => ({
  id: "cand-001",
  source_type: "paste_site",
  network_tier: "clearnet",
  canonical_url_or_handle: "https://example.com",
  discovered_via: "query",
  discovery_query: "breach forum",
  reasoning: "Found via search query matching watch terms",
  watch_term_hit_rate: 0.85,
  freshness_score: 0.9,
  link_centrality_score: 0.7,
  composite_score: 0.82,
  admission_threshold: 0.5,
  auto_scrape_eligible: false,
  status: "discovered",
  tor_circuit_isolation_required: false,
  evidence_doc_ids: ["doc-1", "doc-2"],
  llm_run_id: "run-001",
  discovered_at: "2026-01-15T10:00:00+00:00",
  ...overrides,
});

const mockCandidateListResponse = (candidates: SourceCandidateRecord[] = [mockCandidateRecord()]): SourceCandidateListResponse => ({
  total: candidates.length,
  items: candidates,
});

const mockCandidateApproveResponse = (overrides: Partial<Record<string, unknown>> = {}): CandidateApproveResponse => ({
  candidate: mockCandidateRecord(),
  source: {
    id: "src-001",
    name: "Test Source",
    source_type: "paste_site",
    network_tier: "clearnet",
    canonical_url_or_handle: "https://example.com",
    politeness_delay_seconds: 30,
    max_circuits_per_source: 1,
    clearnet_fallback_allowed: true,
    tor_circuit_isolation_required: false,
    composite_score: 0.82,
    enabled: true,
    last_crawled_at: null,
    created_at: "2026-01-15T10:00:00+00:00",
  },
  ...overrides,
});

const mockScoutDiscoverResponse = (overrides: Partial<Record<string, unknown>> = {}): ScoutDiscoverResponse => ({
  task_id: "task-001",
  status: "queued",
  tenant_id: "tenant-001",
  detail: null,
  ...overrides,
});

const mockScoutRunRecord = (overrides: Partial<Record<string, unknown>> = {}): ScoutRunRecord => ({
  id: "run-001",
  task_type: "discovery",
  provider: "anthropic",
  model: "test-scout-model",
  effort: "medium",
  prompt_tokens: 500,
  completion_tokens: 200,
  estimated_cost_usd: 0.003,
  latency_ms: 1500,
  attempts: 1,
  fallback_depth: 0,
  status: "succeeded",
  error_detail: null,
  created_at: "2026-01-15T10:00:00+00:00",
  ...overrides,
});

const mockScoutRunListResponse = (runs: ScoutRunRecord[] = [mockScoutRunRecord()]): ScoutRunListResponse => ({
  total: runs.length,
  items: runs,
});

describe("shared-ts PR-06 Scout type guards (additional)", () => {
  describe("isSourceCandidateRecord", () => {
    it("accepts a valid candidate record", () => {
      expect(isSourceCandidateRecord(mockCandidateRecord())).toBe(true);
    });

    it("accepts tor_onion candidate with isolation required", () => {
      const onionCandidate = mockCandidateRecord({
        network_tier: "tor_onion",
        tor_circuit_isolation_required: true,
        canonical_url_or_handle: "http://abcdef.onion",
      });
      expect(isSourceCandidateRecord(onionCandidate)).toBe(true);
    });

    it("rejects tor_onion without isolation required", () => {
      expect(isSourceCandidateRecord(mockCandidateRecord({ network_tier: "tor_onion", tor_circuit_isolation_required: false }))).toBe(false);
    });

    it("rejects discovered_via query with null discovery_query", () => {
      expect(isSourceCandidateRecord(mockCandidateRecord({ discovered_via: "query", discovery_query: null }))).toBe(false);
      expect(isSourceCandidateRecord(mockCandidateRecord({ discovered_via: "query", discovery_query: "" }))).toBe(false);
    });

    it("accepts discovered_via link_graph with null discovery_query", () => {
      expect(isSourceCandidateRecord(mockCandidateRecord({ discovered_via: "link_graph", discovery_query: null }))).toBe(true);
    });

    it("accepts discovered_via seed with null discovery_query", () => {
      expect(isSourceCandidateRecord(mockCandidateRecord({ discovered_via: "seed", discovery_query: null }))).toBe(true);
    });

    it("rejects auto_scrape_eligible true when composite_score < 0.5", () => {
      expect(isSourceCandidateRecord(mockCandidateRecord({ composite_score: 0.4, auto_scrape_eligible: true }))).toBe(false);
    });

    it("rejects auto_scrape_eligible true when status !== approved", () => {
      expect(isSourceCandidateRecord(mockCandidateRecord({ composite_score: 0.8, auto_scrape_eligible: true, status: "discovered" }))).toBe(false);
      expect(isSourceCandidateRecord(mockCandidateRecord({ composite_score: 0.8, auto_scrape_eligible: true, status: "pending_review" }))).toBe(false);
    });

    it("accepts auto_scrape_eligible true when composite_score >= 0.5 and status === approved", () => {
      expect(isSourceCandidateRecord(mockCandidateRecord({ composite_score: 0.8, auto_scrape_eligible: true, status: "approved" }))).toBe(true);
    });

    it("rejects status approved when composite_score < 0.5", () => {
      expect(isSourceCandidateRecord(mockCandidateRecord({ composite_score: 0.4, status: "approved" }))).toBe(false);
    });

    it("enforces admission_threshold === 0.5", () => {
      expect(isSourceCandidateRecord(mockCandidateRecord({ admission_threshold: 0.5 }))).toBe(true);
      expect(isSourceCandidateRecord(mockCandidateRecord({ admission_threshold: 0.6 }))).toBe(false);
    });
  });

  describe("isSourceCandidateListResponse", () => {
    it("accepts a valid list response", () => {
      expect(isSourceCandidateListResponse(mockCandidateListResponse())).toBe(true);
    });

    it("accepts empty list", () => {
      expect(isSourceCandidateListResponse({ total: 0, items: [] })).toBe(true);
    });

    it("rejects negative total", () => {
      expect(isSourceCandidateListResponse({ total: -1, items: [] })).toBe(false);
    });

    it("rejects non-array items", () => {
      expect(isSourceCandidateListResponse({ total: 1, items: "not-array" })).toBe(false);
    });

    it("rejects invalid items", () => {
      expect(isSourceCandidateListResponse({ total: 1, items: [{ id: "cand-1" }] })).toBe(false);
    });
  });

  describe("isCandidateApproveResponse", () => {
    it("accepts a valid approve response", () => {
      expect(isCandidateApproveResponse(mockCandidateApproveResponse())).toBe(true);
    });

    it("rejects invalid candidate", () => {
      expect(isCandidateApproveResponse({ ...mockCandidateApproveResponse(), candidate: { ...mockCandidateRecord(), composite_score: -1 } })).toBe(false);
    });

    it("rejects invalid source", () => {
      expect(isCandidateApproveResponse({ ...mockCandidateApproveResponse(), source: { id: "src-1" } })).toBe(false);
    });
  });

  describe("isScoutDiscoverResponse", () => {
    it("accepts a valid discover response with task_id", () => {
      expect(isScoutDiscoverResponse(mockScoutDiscoverResponse())).toBe(true);
    });

    it("accepts a valid discover response with null task_id", () => {
      expect(isScoutDiscoverResponse(mockScoutDiscoverResponse({ task_id: null }))).toBe(true);
    });

    it("accepts both status values", () => {
      expect(isScoutDiscoverResponse(mockScoutDiscoverResponse({ status: "queued" }))).toBe(true);
      expect(isScoutDiscoverResponse(mockScoutDiscoverResponse({ status: "unavailable" }))).toBe(true);
    });

    it("rejects invalid status", () => {
      expect(isScoutDiscoverResponse(mockScoutDiscoverResponse({ status: "running" }))).toBe(false);
    });

    it("requires non-empty tenant_id", () => {
      expect(isScoutDiscoverResponse(mockScoutDiscoverResponse({ tenant_id: "" }))).toBe(false);
    });
  });

  describe("isScoutRunRecord", () => {
    it("accepts a valid run record", () => {
      expect(isScoutRunRecord(mockScoutRunRecord())).toBe(true);
    });

    it("accepts all valid task types", () => {
      for (const taskType of ["architecture", "discovery", "extraction", "triage", "narrative", "review", "health_probe"] as const) {
        expect(isScoutRunRecord(mockScoutRunRecord({ task_type: taskType }))).toBe(true);
      }
    });

    it("accepts all valid providers", () => {
      for (const provider of ["anthropic", "nvidia", "gemini"] as const) {
        expect(isScoutRunRecord(mockScoutRunRecord({ provider }))).toBe(true);
      }
    });

    it("accepts all valid efforts", () => {
      for (const effort of ["low", "medium", "high"] as const) {
        expect(isScoutRunRecord(mockScoutRunRecord({ effort }))).toBe(true);
      }
    });

    it("rejects negative counters", () => {
      expect(isScoutRunRecord(mockScoutRunRecord({ prompt_tokens: -1 }))).toBe(false);
      expect(isScoutRunRecord(mockScoutRunRecord({ completion_tokens: -1 }))).toBe(false);
      expect(isScoutRunRecord(mockScoutRunRecord({ attempts: -1 }))).toBe(false);
      expect(isScoutRunRecord(mockScoutRunRecord({ fallback_depth: -1 }))).toBe(false);
    });

    it("rejects negative cost/latency", () => {
      expect(isScoutRunRecord(mockScoutRunRecord({ estimated_cost_usd: -1 }))).toBe(false);
      expect(isScoutRunRecord(mockScoutRunRecord({ latency_ms: -1 }))).toBe(false);
    });
  });

  describe("isScoutRunListResponse", () => {
    it("accepts a valid list response", () => {
      expect(isScoutRunListResponse(mockScoutRunListResponse())).toBe(true);
    });

    it("accepts empty list", () => {
      expect(isScoutRunListResponse({ total: 0, items: [] })).toBe(true);
    });

    it("rejects negative total", () => {
      expect(isScoutRunListResponse({ total: -1, items: [] })).toBe(false);
    });

    it("rejects non-array items", () => {
      expect(isScoutRunListResponse({ total: 1, items: "not-array" })).toBe(false);
    });

    it("rejects invalid items", () => {
      expect(isScoutRunListResponse({ total: 1, items: [{ id: "run-1" }] })).toBe(false);
    });
  });
});

describe("SourcesWorkspace component SSR rendering with Scout tabs", () => {
  it("renders without throwing and contains Scout tabs", () => {
    const mockFetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        ok: true,
        data: { total: 0, items: [] },
        fetched_at: new Date().toISOString(),
      }),
    });
    global.fetch = mockFetch;

    const html = renderToString(<SourcesWorkspace />);
    expect(html).toContain("Approved Crawl Sources");
    expect(html).toContain("Register Source");
    expect(html).toContain("Crawl Jobs Queue");
    expect(html).toContain("AI Scout Queue");
    expect(html).toContain("Discovery Runs");
    // Button is in hidden tab content, check for tab trigger instead
    expect(html).toContain('data-testid="tab-scout"');
  });
});

describe("Scout proxy routes", () => {
  const VALID_CANDIDATE_ID = "11111111-1111-4111-8111-111111111111";

  const mockRequest = (method: string, body?: unknown, url = "/api/scout/candidates"): NextRequest => {
    return {
      method,
      json: async () => body ?? {},
      nextUrl: new URL(url, "http://localhost"),
      headers: new Headers({ "content-type": "application/json" }),
      cookies: { get: () => undefined, getAll: () => [], has: () => false, set: () => {}, delete: () => {}, clear: () => {} },
      page: null,
      ua: "",
      url: url,
      clone: () => mockRequest(method, body, url),
      arrayBuffer: async () => new ArrayBuffer(0),
      blob: async () => new Blob(),
      formData: async () => new FormData(),
      text: async () => (body === undefined ? "" : typeof body === "string" ? body : JSON.stringify(body)),
      body: null,
      bodyUsed: false,
      signal: new AbortController().signal,
      cache: "no-store",
      credentials: "same-origin",
      destination: "",
      integrity: "",
      keepalive: false,
      mode: "cors",
      redirect: "follow",
      referrer: "",
      referrerPolicy: "",
    } as unknown as NextRequest;
  };

  const mockParams = (id: string) => Promise.resolve({ id });

  beforeEach(() => {
    vi.resetModules();
    vi.stubGlobal("fetch", vi.fn());
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  describe("GET /api/scout/candidates", () => {
    it("returns 200 with valid envelope", async () => {
      const mockData = mockCandidateListResponse();
      vi.mocked(global.fetch).mockResolvedValue({
        ok: true,
        json: async () => mockData,
      } as Response);

      const { GET } = await import("@/app/api/scout/candidates/route");
      const response = await GET(mockRequest("GET"));
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.ok).toBe(true);
      expect(data.data).toEqual(mockData);
      expect(response.headers.get("cache-control")).toBe("no-store");
    });

    it("returns 502 for invalid envelope", async () => {
      vi.mocked(global.fetch).mockResolvedValue({
        ok: true,
        json: async () => ({ total: -1, items: [] }),
      } as Response);

      const { GET } = await import("@/app/api/scout/candidates/route");
      const response = await GET(mockRequest("GET"));

      expect(response.status).toBe(502);
      expect(response.headers.get("cache-control")).toBe("no-store");
    });

    it("forwards safe query params", async () => {
      let calledUrl = "";
      vi.mocked(global.fetch).mockImplementation(async (input: RequestInfo | URL) => {
        calledUrl = input.toString();
        return {
          ok: true,
          json: async () => ({ total: 0, items: [] }),
        } as Response;
      });

      const { GET } = await import("@/app/api/scout/candidates/route");
      const request = mockRequest("GET", undefined, "/api/scout/candidates?status=discovered&network_tier=tor_onion&min_score=0.5&limit=10&offset=0");
      await GET(request);

      expect(calledUrl).toContain("status=discovered");
      expect(calledUrl).toContain("network_tier=tor_onion");
      expect(calledUrl).toContain("min_score=0.5");
      expect(calledUrl).toContain("limit=10");
      expect(calledUrl).toContain("offset=0");
    });
  });

  describe("POST /api/scout/discover", () => {
    it("returns 200 with valid envelope", async () => {
      const mockData = mockScoutDiscoverResponse();
      vi.mocked(global.fetch).mockResolvedValue({
        ok: true,
        json: async () => mockData,
      } as Response);

      const { POST } = await import("@/app/api/scout/discover/route");
      const request = mockRequest("POST", { include_seeds: true }, "/api/scout/discover");
      const response = await POST(request);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.ok).toBe(true);
      expect(data.data).toEqual(mockData);
      expect(response.headers.get("cache-control")).toBe("no-store");
    });

    it("accepts empty request body cleanly and defaults to empty object", async () => {
      const mockData = mockScoutDiscoverResponse();
      let forwardedBody: string | undefined;
      vi.mocked(global.fetch).mockImplementation(async (_input: RequestInfo | URL, init?: RequestInit) => {
        forwardedBody = typeof init?.body === "string" ? init.body : undefined;
        return {
          ok: true,
          json: async () => mockData,
        } as Response;
      });

      const { POST } = await import("@/app/api/scout/discover/route");
      const request = mockRequest("POST", undefined, "/api/scout/discover");
      const response = await POST(request);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.ok).toBe(true);
      expect(data.data).toEqual(mockData);
      expect(forwardedBody).toBe("{}");
      expect(response.headers.get("cache-control")).toBe("no-store");
    });

    it("returns 400 for invalid JSON", async () => {
      vi.mocked(global.fetch).mockResolvedValue({
        ok: true,
        json: async () => ({ task_id: null, status: "unavailable", tenant_id: "test", detail: "error" }),
      } as Response);

      const { POST } = await import("@/app/api/scout/discover/route");
      const request = mockRequest("POST", "{not-valid-json", "/api/scout/discover");
      const response = await POST(request);

      expect(response.status).toBe(400);
      expect(response.headers.get("cache-control")).toBe("no-store");
    });
  });

  describe("POST /api/scout/candidates/[id]/approve", () => {
    it("returns 201 with valid envelope", async () => {
      const mockData = mockCandidateApproveResponse();
      vi.mocked(global.fetch).mockResolvedValue({
        ok: true,
        json: async () => mockData,
      } as Response);

      const { POST } = await import("@/app/api/scout/candidates/[id]/approve/route");
      const request = mockRequest("POST", { name: "Test", politeness_delay_seconds: 30, max_circuits_per_source: 1, enabled: true }, `/api/scout/candidates/${VALID_CANDIDATE_ID}/approve`);
      const response = await POST(request, { params: mockParams(VALID_CANDIDATE_ID) });
      const data = await response.json();

      expect(response.status).toBe(201);
      expect(data.ok).toBe(true);
      expect(data.data).toEqual(mockData);
      expect(response.headers.get("cache-control")).toBe("no-store");
    });

    it("returns 400 for empty id", async () => {
      const { POST } = await import("@/app/api/scout/candidates/[id]/approve/route");
      const request = mockRequest("POST", {}, "/api/scout/candidates//approve");
      const response = await POST(request, { params: Promise.resolve({ id: "" }) });
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(response.headers.get("cache-control")).toBe("no-store");
      expect(data.ok).toBe(false);
      expect(data.error.kind).toBe("invalid");
    });

    it("returns 400 for invalid UUID id", async () => {
      const { POST } = await import("@/app/api/scout/candidates/[id]/approve/route");
      const request = mockRequest("POST", { name: "Test" }, "/api/scout/candidates/not-a-uuid/approve");
      const response = await POST(request, { params: mockParams("not-a-uuid") });
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(response.headers.get("cache-control")).toBe("no-store");
      expect(data.ok).toBe(false);
      expect(data.error.kind).toBe("invalid");
    });

    it("returns 400 for invalid JSON", async () => {
      vi.mocked(global.fetch).mockResolvedValue({
        ok: true,
        json: async () => mockCandidateRecord(),
      } as Response);

      const { POST } = await import("@/app/api/scout/candidates/[id]/approve/route");
      const request = mockRequest("POST", {}, `/api/scout/candidates/${VALID_CANDIDATE_ID}/approve`);
      request.json = async () => { throw new Error("invalid json"); };
      const response = await POST(request, { params: mockParams(VALID_CANDIDATE_ID) });

      expect(response.status).toBe(400);
    });
  });

  describe("POST /api/scout/candidates/[id]/reject", () => {
    it("returns 200 with valid envelope", async () => {
      const mockData = mockCandidateRecord();
      vi.mocked(global.fetch).mockResolvedValue({
        ok: true,
        json: async () => mockData,
      } as Response);

      const { POST } = await import("@/app/api/scout/candidates/[id]/reject/route");
      const request = mockRequest("POST", { reason: "spam" }, `/api/scout/candidates/${VALID_CANDIDATE_ID}/reject`);
      const response = await POST(request, { params: mockParams(VALID_CANDIDATE_ID) });
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.ok).toBe(true);
      expect(data.data).toEqual(mockData);
      expect(response.headers.get("cache-control")).toBe("no-store");
    });

    it("returns 400 for empty id", async () => {
      const { POST } = await import("@/app/api/scout/candidates/[id]/reject/route");
      const request = mockRequest("POST", {}, "/api/scout/candidates//reject");
      const response = await POST(request, { params: Promise.resolve({ id: "" }) });
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(response.headers.get("cache-control")).toBe("no-store");
      expect(data.ok).toBe(false);
    });

    it("returns 400 for invalid UUID id", async () => {
      const { POST } = await import("@/app/api/scout/candidates/[id]/reject/route");
      const request = mockRequest("POST", { reason: "spam" }, "/api/scout/candidates/cand-001/reject");
      const response = await POST(request, { params: mockParams("cand-001") });
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(response.headers.get("cache-control")).toBe("no-store");
      expect(data.ok).toBe(false);
      expect(data.error.kind).toBe("invalid");
    });
  });

  describe("POST /api/scout/candidates/[id]/quarantine", () => {
    it("returns 200 with valid envelope", async () => {
      const mockData = mockCandidateRecord();
      vi.mocked(global.fetch).mockResolvedValue({
        ok: true,
        json: async () => mockData,
      } as Response);

      const { POST } = await import("@/app/api/scout/candidates/[id]/quarantine/route");
      const request = mockRequest("POST", { reason: "suspicious" }, `/api/scout/candidates/${VALID_CANDIDATE_ID}/quarantine`);
      const response = await POST(request, { params: mockParams(VALID_CANDIDATE_ID) });
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.ok).toBe(true);
      expect(data.data).toEqual(mockData);
      expect(response.headers.get("cache-control")).toBe("no-store");
    });

    it("returns 400 for empty id", async () => {
      const { POST } = await import("@/app/api/scout/candidates/[id]/quarantine/route");
      const request = mockRequest("POST", {}, "/api/scout/candidates//quarantine");
      const response = await POST(request, { params: Promise.resolve({ id: "" }) });
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(response.headers.get("cache-control")).toBe("no-store");
      expect(data.ok).toBe(false);
    });

    it("returns 400 for invalid UUID id", async () => {
      const { POST } = await import("@/app/api/scout/candidates/[id]/quarantine/route");
      const request = mockRequest("POST", { reason: "suspicious" }, "/api/scout/candidates/cand-001/quarantine");
      const response = await POST(request, { params: mockParams("cand-001") });
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(response.headers.get("cache-control")).toBe("no-store");
      expect(data.ok).toBe(false);
      expect(data.error.kind).toBe("invalid");
    });
  });

  describe("GET /api/scout/runs", () => {
    it("returns 200 with valid envelope", async () => {
      const mockData = mockScoutRunListResponse();
      vi.mocked(global.fetch).mockResolvedValue({
        ok: true,
        json: async () => mockData,
      } as Response);

      const { GET } = await import("@/app/api/scout/runs/route");
      const response = await GET();
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.ok).toBe(true);
      expect(data.data).toEqual(mockData);
      expect(response.headers.get("cache-control")).toBe("no-store");
    });

    it("returns 502 for invalid envelope", async () => {
      vi.mocked(global.fetch).mockResolvedValue({
        ok: true,
        json: async () => ({ total: -1, items: [] }),
      } as Response);

      const { GET } = await import("@/app/api/scout/runs/route");
      const response = await GET();

      expect(response.status).toBe(502);
    });
  });

  describe("hostname hiding in proxy responses", () => {
    it("never leaks internal hostnames in error responses", async () => {
      vi.mocked(global.fetch).mockResolvedValue({
        ok: true,
        json: async () => ({
          ok: false,
          error: { kind: "http", http_status: 503, message: "scout-candidates endpoint returned HTTP 503: connection to [HOST] failed" },
          fetched_at: new Date().toISOString(),
        }),
      } as Response);

      const { GET } = await import("@/app/api/scout/candidates/route");
      const response = await GET(mockRequest("GET"));
      const data = await response.json();

      expect(data.error.message).not.toContain("127.0.0.1");
      expect(data.error.message).not.toContain("localhost");
      expect(data.error.message).not.toContain("internal");
    });
  });
});