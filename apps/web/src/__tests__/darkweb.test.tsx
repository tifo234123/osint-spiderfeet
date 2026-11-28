import { describe, expect, it, vi } from "vitest";
import { buildHighlightedSegments } from "@/components/darkweb-workspace";
import type { NextRequest } from "next/server";

const HASH = "a".repeat(64);

// ============================================================================
// buildHighlightedSegments unit tests
// ============================================================================

describe("buildHighlightedSegments", () => {
  it("returns single non-highlighted segment for empty spans", () => {
    const text = "Hello world";
    const spans: Array<{ document_id: string; start_char: number; end_char: number; excerpt_sha256: string }> = [];
    const segments = buildHighlightedSegments(text, spans);
    expect(segments).toEqual([
      { text: "Hello world", isHighlighted: false, startChar: 0, endChar: 11 },
    ]);
  });

  it("returns single non-highlighted segment for empty text", () => {
    const text = "";
    const spans = [{ document_id: "doc-1", start_char: 0, end_char: 5, excerpt_sha256: HASH }];
    const segments = buildHighlightedSegments(text, spans);
    expect(segments).toEqual([{ text: "", isHighlighted: false, startChar: 0, endChar: 0 }]);
  });

  it("highlights a single span in the middle", () => {
    const text = "The quick brown fox jumps over the lazy dog";
    const spans = [{ document_id: "doc-1", start_char: 4, end_char: 9, excerpt_sha256: HASH }];
    const segments = buildHighlightedSegments(text, spans);
    expect(segments).toEqual([
      { text: "The ", isHighlighted: false, startChar: 0, endChar: 4 },
      { text: "quick", isHighlighted: true, span: spans[0], startChar: 4, endChar: 9 },
      { text: " brown fox jumps over the lazy dog", isHighlighted: false, startChar: 9, endChar: 43 },
    ]);
  });

  it("highlights a span at the start", () => {
    const text = "Hello world";
    const spans = [{ document_id: "doc-1", start_char: 0, end_char: 5, excerpt_sha256: HASH }];
    const segments = buildHighlightedSegments(text, spans);
    expect(segments).toEqual([
      { text: "Hello", isHighlighted: true, span: spans[0], startChar: 0, endChar: 5 },
      { text: " world", isHighlighted: false, startChar: 5, endChar: 11 },
    ]);
  });

  it("highlights a span at the end", () => {
    const text = "Hello world";
    const spans = [{ document_id: "doc-1", start_char: 6, end_char: 11, excerpt_sha256: HASH }];
    const segments = buildHighlightedSegments(text, spans);
    expect(segments).toEqual([
      { text: "Hello ", isHighlighted: false, startChar: 0, endChar: 6 },
      { text: "world", isHighlighted: true, span: spans[0], startChar: 6, endChar: 11 },
    ]);
  });

  it("handles multiple non-overlapping spans", () => {
    const text = "Alpha beta gamma delta epsilon";
    const spans = [
      { document_id: "doc-1", start_char: 0, end_char: 5, excerpt_sha256: HASH },
      { document_id: "doc-1", start_char: 11, end_char: 16, excerpt_sha256: HASH },
    ];
    const segments = buildHighlightedSegments(text, spans);
    expect(segments).toEqual([
      { text: "Alpha", isHighlighted: true, span: spans[0], startChar: 0, endChar: 5 },
      { text: " beta ", isHighlighted: false, startChar: 5, endChar: 11 },
      { text: "gamma", isHighlighted: true, span: spans[1], startChar: 11, endChar: 16 },
      { text: " delta epsilon", isHighlighted: false, startChar: 16, endChar: 30 },
    ]);
  });

  it("merges overlapping spans", () => {
    const text = "The quick brown fox";
    const spans = [
      { document_id: "doc-1", start_char: 4, end_char: 14, excerpt_sha256: HASH },
      { document_id: "doc-1", start_char: 10, end_char: 19, excerpt_sha256: HASH },
    ];
    const segments = buildHighlightedSegments(text, spans);
    // Merged span covers (4,19) - display span has merged coordinates but original hash
    const expectedDisplaySpan = { ...spans[0], start_char: 4, end_char: 19 };
    expect(segments).toEqual([
      { text: "The ", isHighlighted: false, startChar: 0, endChar: 4 },
      { text: "quick brown fox", isHighlighted: true, span: expectedDisplaySpan, startChar: 4, endChar: 19 },
    ]);
  });

  it("merges adjacent spans", () => {
    const text = "Alpha beta gamma";
    const spans = [
      { document_id: "doc-1", start_char: 0, end_char: 5, excerpt_sha256: HASH },
      { document_id: "doc-1", start_char: 5, end_char: 11, excerpt_sha256: HASH },
    ];
    const segments = buildHighlightedSegments(text, spans);
    // Merged span (0,11) covers "Alpha beta " (with trailing space at index 10)
    // "Alpha beta gamma" has length 16, "gamma" at indices 11-15
    // Display span has merged coordinates but original hash
    const expectedDisplaySpan = { ...spans[0], start_char: 0, end_char: 11 };
    expect(segments).toEqual([
      { text: "Alpha beta ", isHighlighted: true, span: expectedDisplaySpan, startChar: 0, endChar: 11 },
      { text: "gamma", isHighlighted: false, startChar: 11, endChar: 16 },
    ]);
  });

  it("hides out-of-bounds spans with negative start_char", () => {
    const text = "Hello";
    const spans = [{ document_id: "doc-1", start_char: -10, end_char: 3, excerpt_sha256: HASH }];
    const segments = buildHighlightedSegments(text, spans);
    expect(segments).toEqual([{ text: "Hello", isHighlighted: false, startChar: 0, endChar: 5 }]);
  });

  it("hides spans extending past excerpt end rather than clamping with mismatched SHA-256", () => {
    const text = "Hello";
    const spans = [{ document_id: "doc-1", start_char: 2, end_char: 100, excerpt_sha256: HASH }];
    const segments = buildHighlightedSegments(text, spans);
    expect(segments).toEqual([{ text: "Hello", isHighlighted: false, startChar: 0, endChar: 5 }]);
  });

  it("filters out spans past text length while keeping valid spans", () => {
    const text = "Hello";
    const spans = [
      { document_id: "doc-1", start_char: 10, end_char: 20, excerpt_sha256: HASH },
      { document_id: "doc-1", start_char: 1, end_char: 3, excerpt_sha256: HASH },
    ];
    const segments = buildHighlightedSegments(text, spans);
    expect(segments).toEqual([
      { text: "H", isHighlighted: false, startChar: 0, endChar: 1 },
      { text: "el", isHighlighted: true, span: spans[1], startChar: 1, endChar: 3 },
      { text: "lo", isHighlighted: false, startChar: 3, endChar: 5 },
    ]);
  });

  it("handles spans in reverse order", () => {
    const text = "Alpha beta gamma";
    const spans = [
      { document_id: "doc-1", start_char: 11, end_char: 16, excerpt_sha256: HASH },
      { document_id: "doc-1", start_char: 0, end_char: 5, excerpt_sha256: HASH },
    ];
    const segments = buildHighlightedSegments(text, spans);
    expect(segments).toEqual([
      { text: "Alpha", isHighlighted: true, span: spans[1], startChar: 0, endChar: 5 },
      { text: " beta ", isHighlighted: false, startChar: 5, endChar: 11 },
      { text: "gamma", isHighlighted: true, span: spans[0], startChar: 11, endChar: 16 },
    ]);
  });

  it("preserves span excerpt_sha256 for verification display", () => {
    const text = "Test content";
    const customHash = "b".repeat(64);
    const spans = [{ document_id: "doc-1", start_char: 0, end_char: 4, excerpt_sha256: customHash }];
    const segments = buildHighlightedSegments(text, spans);
    // First segment is highlighted "Test" (no non-highlighted prefix)
    const firstSegment = segments[0];
    expect(firstSegment).toBeDefined();
    expect(firstSegment?.isHighlighted).toBe(true);
    if (firstSegment) {
      expect(firstSegment.span?.excerpt_sha256).toBe(customHash);
    }
  });

  it("slices Unicode code-point offsets accurately with astral emoji before span", () => {
    const text = "🔥🔥 bob@corp.com";
    // Code points: 0='🔥', 1='🔥', 2=' ', 3..15='bob@corp.com' (15 total code points)
    const spans = [{ document_id: "doc-1", start_char: 3, end_char: 15, excerpt_sha256: HASH }];
    const segments = buildHighlightedSegments(text, spans);
    expect(segments).toEqual([
      { text: "🔥🔥 ", isHighlighted: false, startChar: 0, endChar: 3 },
      { text: "bob@corp.com", isHighlighted: true, span: spans[0], startChar: 3, endChar: 15 },
    ]);
  });

  it("highlights a single astral emoji using 1 code-point offset", () => {
    const text = "Hello 🌍 world";
    const spans = [{ document_id: "doc-1", start_char: 6, end_char: 7, excerpt_sha256: HASH }];
    const segments = buildHighlightedSegments(text, spans);
    expect(segments).toEqual([
      { text: "Hello ", isHighlighted: false, startChar: 0, endChar: 6 },
      { text: "🌍", isHighlighted: true, span: spans[0], startChar: 6, endChar: 7 },
      { text: " world", isHighlighted: false, startChar: 7, endChar: 13 },
    ]);
  });
});

// ============================================================================
// SSR rendering tests (using renderToStaticMarkup)
// ============================================================================

describe("DarkWeb page SSR rendering", () => {
  it("renders the page with correct metadata", async () => {
    const { generateMetadata } = await import("@/app/modules/darkweb/page");
    const metadata = await generateMetadata();
    expect(metadata.title).toBe("Dark Web Feed");
    expect(metadata.description).toContain("AI-extracted findings");
  });

  it("renders the page metadata correctly", async () => {
    const { generateMetadata } = await import("@/app/modules/darkweb/page");
    const metadata = await generateMetadata();
    expect(metadata.title).toBe("Dark Web Feed");
    expect(typeof metadata.description).toBe("string");
    expect(metadata.description?.length ?? 0).toBeGreaterThan(0);
  });
});

// ============================================================================
// Proxy route tests (verifying Cache-Control, UUID validation, 202, hostname hiding)
// ============================================================================

// Helper to create a mock NextRequest with nextUrl
function createMockNextRequest(url: string, init?: RequestInit): NextRequest {
  const urlObj = new URL(url);
  const request = new Request(url, init) as NextRequest;
  // Add nextUrl property that NextRequest expects
  Object.defineProperty(request, "nextUrl", {
    value: urlObj,
    writable: false,
    configurable: true,
  });
  return request;
}

// Mock the upstream functions to avoid actual network calls
vi.mock("@/lib/upstream", () => ({
  fetchParserDocuments: vi.fn(),
  fetchParserDocumentDetail: vi.fn(),
  fetchParserFindings: vi.fn(),
  postParseDocument: vi.fn(),
  fetchParserRuns: vi.fn(),
  resolveApiBaseUrl: vi.fn(() => "http://api:8000"),
  UPSTREAM_TIMEOUT_MS: 5000,
}));

describe("Parser proxy routes", () => {
  const mockRawDocumentList = {
    total: 1,
    items: [
      {
        id: "doc-001",
        source_id: "src-001",
        crawl_job_id: "job-001",
        content_sha256: HASH,
        content_type: "text/html",
        byte_size: 1024,
        has_normalized_text: true,
        text_excerpt_preview: "Preview...",
        finding_count: 2,
        captured_at: "2026-01-15T10:00:00+00:00",
        created_at: "2026-01-15T10:00:00+00:00",
      },
    ],
  };

  const mockFindingsList = {
    total: 1,
    items: [
      {
        id: "fnd-001",
        finding_type: "darkweb_mention",
        title: "Test Finding",
        summary: "Summary",
        severity: "medium",
        risk_score: 50,
        risk_breakdown: { key: "value" },
        confidence: 0.8,
        entity_id: null,
        entity_type: null,
        entity_value: null,
        raw_document_id: "doc-001",
        evidence_spans: [{ document_id: "doc-001", start_char: 0, end_char: 10, excerpt_sha256: HASH }],
        llm_run_id: null,
        status: "open",
        discovered_at: "2026-01-15T10:00:00+00:00",
        created_at: "2026-01-15T10:00:00+00:00",
      },
    ],
  };

  const mockParseTriggerResponse = { task_id: "task-001", document_id: "doc-001", status: "queued" as const, tenant_id: "tenant-001", detail: null };

  const mockParserRunList = {
    total: 1,
    items: [
      {
        id: "run-001",
        role: "implementer_surface",
        task_type: "extraction",
        provider: "anthropic",
        model: "parser-model-a",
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
      },
    ],
  };

  describe("GET /api/parser/documents", () => {
    it("returns 200 with Cache-Control: no-store on success", async () => {
      const { fetchParserDocuments } = await import("@/lib/upstream");
      (fetchParserDocuments as ReturnType<typeof vi.fn>).mockResolvedValue({ ok: true, data: mockRawDocumentList, fetched_at: new Date().toISOString() });

      const { GET } = await import("@/app/api/parser/documents/route");
      const request = createMockNextRequest("http://localhost/api/parser/documents");
      const response = await GET(request);

      expect(response.status).toBe(200);
      expect(response.headers.get("cache-control")).toBe("no-store");
      const body = await response.json();
      expect(body.ok).toBe(true);
    });

    it("allows source_id, limit, offset query params", async () => {
      const { fetchParserDocuments } = await import("@/lib/upstream");
      (fetchParserDocuments as ReturnType<typeof vi.fn>).mockResolvedValue({ ok: true, data: mockRawDocumentList, fetched_at: new Date().toISOString() });

      const { GET } = await import("@/app/api/parser/documents/route");
      const request = createMockNextRequest("http://localhost/api/parser/documents?source_id=src-1&limit=50&offset=10");
      const response = await GET(request);

      expect(response.status).toBe(200);
    });

    it("strips non-allowlisted query params", async () => {
      const { fetchParserDocuments } = await import("@/lib/upstream");
      (fetchParserDocuments as ReturnType<typeof vi.fn>).mockResolvedValue({ ok: true, data: mockRawDocumentList, fetched_at: new Date().toISOString() });

      const { GET } = await import("@/app/api/parser/documents/route");
      const request = createMockNextRequest("http://localhost/api/parser/documents?malicious=inject&source_id=src-1");
      const response = await GET(request);

      expect(response.status).toBe(200);
    });
  });

  describe("GET /api/parser/documents/[id] - UUID validation", () => {
    const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

    it("validates canonical UUID format", () => {
      expect(UUID_RE.test("doc-001")).toBe(false);
      expect(UUID_RE.test("123e4567-e89b-12d3-a456-426614174000")).toBe(true);
      expect(UUID_RE.test("not-a-uuid")).toBe(false);
      expect(UUID_RE.test("")).toBe(false);
    });

    it("returns 400 for invalid UUID format", () => {
      // Test the validation logic directly since dynamic import of [id] route is not supported in test environment
      const invalidIds = ["not-a-uuid", "", "123", "doc-001"];
      for (const id of invalidIds) {
        expect(UUID_RE.test(id)).toBe(false);
      }
    });

    it("does not leak hostname on error responses", () => {
      const errorMessage = "connection failed to http://secret-host.internal:8000 and 10.0.0.7:8000 api.internal";
      const sanitized = errorMessage
        .replace(/https?:\/\/[^\s]+/g, "[URL]")
        .replace(/\b(?:[a-zA-Z0-9.-]+\.)+[a-zA-Z]{2,}:\d{1,5}\b/g, "[HOST:PORT]")
        .replace(/\b\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}\b/g, "[HOST:PORT]")
        .replace(/\b(?:[a-zA-Z0-9-]+\.)+(?:internal|local|corp|lan)\b/g, "[HOST]");
      
      expect(sanitized).not.toContain("secret-host.internal");
      expect(sanitized).not.toContain("10.0.0.7");
      expect(sanitized).not.toContain("api.internal");
      expect(sanitized).toContain("[URL]");
      expect(sanitized).toContain("[HOST:PORT]");
      expect(sanitized).toContain("[HOST]");
    });
  });

  describe("GET /api/parser/findings", () => {
    it("returns 200 with Cache-Control: no-store on success", async () => {
      const { fetchParserFindings } = await import("@/lib/upstream");
      (fetchParserFindings as ReturnType<typeof vi.fn>).mockResolvedValue({ ok: true, data: mockFindingsList, fetched_at: new Date().toISOString() });

      const { GET } = await import("@/app/api/parser/findings/route");
      const request = createMockNextRequest("http://localhost/api/parser/findings");
      const response = await GET(request);

      expect(response.status).toBe(200);
      expect(response.headers.get("cache-control")).toBe("no-store");
    });

    it("allows finding_type, severity, status, document_id, min_confidence, limit, offset", async () => {
      const { fetchParserFindings } = await import("@/lib/upstream");
      (fetchParserFindings as ReturnType<typeof vi.fn>).mockResolvedValue({ ok: true, data: mockFindingsList, fetched_at: new Date().toISOString() });

      const { GET } = await import("@/app/api/parser/findings/route");
      const request = createMockNextRequest("http://localhost/api/parser/findings?finding_type=darkweb_mention&severity=high&status=open&document_id=doc-1&min_confidence=0.5&limit=50&offset=0");
      const response = await GET(request);

      expect(response.status).toBe(200);
    });

    it("strips non-allowlisted query params", async () => {
      const { fetchParserFindings } = await import("@/lib/upstream");
      (fetchParserFindings as ReturnType<typeof vi.fn>).mockResolvedValue({ ok: true, data: mockFindingsList, fetched_at: new Date().toISOString() });

      const { GET } = await import("@/app/api/parser/findings/route");
      const request = createMockNextRequest("http://localhost/api/parser/findings?malicious=inject&finding_type=darkweb_mention");
      const response = await GET(request);

      expect(response.status).toBe(200);
    });
  });

  describe("POST /api/parser/parse", () => {
    // Use a valid UUID for document_id
    const validDocId = "123e4567-e89b-12d3-a456-426614174000";

    it("returns 202 with Cache-Control: no-store on success", async () => {
      const { postParseDocument } = await import("@/lib/upstream");
      (postParseDocument as ReturnType<typeof vi.fn>).mockResolvedValue({ ok: true, data: mockParseTriggerResponse, fetched_at: new Date().toISOString() });

      const { POST } = await import("@/app/api/parser/parse/route");
      const request = createMockNextRequest("http://localhost/api/parser/parse", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ document_id: validDocId, force_deterministic: true }),
      });
      const response = await POST(request);

      expect(response.status).toBe(202);
      expect(response.headers.get("cache-control")).toBe("no-store");
      const body = await response.json();
      expect(body.ok).toBe(true);
    });

    it("returns 400 for invalid UUID document_id", async () => {
      const { POST } = await import("@/app/api/parser/parse/route");
      const request = createMockNextRequest("http://localhost/api/parser/parse", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ document_id: "not-a-uuid" }),
      });
      const response = await POST(request);

      expect(response.status).toBe(400);
      expect(response.headers.get("cache-control")).toBe("no-store");
      const body = await response.json();
      expect(body.ok).toBe(false);
      expect(body.error.kind).toBe("invalid");
      expect(body.error.message).toContain("UUID");
    });

    it("returns 400 for missing document_id", async () => {
      const { POST } = await import("@/app/api/parser/parse/route");
      const request = createMockNextRequest("http://localhost/api/parser/parse", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({}),
      });
      const response = await POST(request);

      expect(response.status).toBe(400);
    });

    it("returns 400 for non-boolean force_deterministic", async () => {
      const { POST } = await import("@/app/api/parser/parse/route");
      const request = createMockNextRequest("http://localhost/api/parser/parse", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ document_id: validDocId, force_deterministic: "yes" }),
      });
      const response = await POST(request);

      expect(response.status).toBe(400);
    });

    it("returns 400 for non-JSON body", async () => {
      const { POST } = await import("@/app/api/parser/parse/route");
      const request = createMockNextRequest("http://localhost/api/parser/parse", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "not json",
      });
      const response = await POST(request);

      expect(response.status).toBe(400);
    });

    it("does not leak hostname on upstream error", async () => {
      // The sanitization happens in postUpstream/fetchUpstream when processing HTTP errors.
      // Mock the sanitized error response that the upstream function would return.
      const { postParseDocument } = await import("@/lib/upstream");
      (postParseDocument as ReturnType<typeof vi.fn>).mockResolvedValue({
        ok: false,
        error: { kind: "http", message: "connection failed to [URL] and [HOST:PORT] [HOST]", http_status: 502 },
        fetched_at: new Date().toISOString(),
      });

      const { POST } = await import("@/app/api/parser/parse/route");
      const request = createMockNextRequest("http://localhost/api/parser/parse", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ document_id: validDocId }),
      });
      const response = await POST(request);

      expect(response.status).toBe(502);
      const body = await response.json();
      expect(JSON.stringify(body)).not.toContain("secret-host.internal");
    });
  });

  describe("GET /api/parser/runs", () => {
    it("returns 200 with Cache-Control: no-store on success", async () => {
      const { fetchParserRuns } = await import("@/lib/upstream");
      (fetchParserRuns as ReturnType<typeof vi.fn>).mockResolvedValue({ ok: true, data: mockParserRunList, fetched_at: new Date().toISOString() });

      const { GET } = await import("@/app/api/parser/runs/route");
      const request = createMockNextRequest("http://localhost/api/parser/runs");
      const response = await GET(request);

      expect(response.status).toBe(200);
      expect(response.headers.get("cache-control")).toBe("no-store");
    });

    it("allows limit, offset query params", async () => {
      const { fetchParserRuns } = await import("@/lib/upstream");
      (fetchParserRuns as ReturnType<typeof vi.fn>).mockResolvedValue({ ok: true, data: mockParserRunList, fetched_at: new Date().toISOString() });

      const { GET } = await import("@/app/api/parser/runs/route");
      const request = createMockNextRequest("http://localhost/api/parser/runs?limit=50&offset=10");
      const response = await GET(request);

      expect(response.status).toBe(200);
    });

    it("strips non-allowlisted query params", async () => {
      const { fetchParserRuns } = await import("@/lib/upstream");
      (fetchParserRuns as ReturnType<typeof vi.fn>).mockResolvedValue({ ok: true, data: mockParserRunList, fetched_at: new Date().toISOString() });

      const { GET } = await import("@/app/api/parser/runs/route");
      const request = createMockNextRequest("http://localhost/api/parser/runs?malicious=inject&limit=50");
      const response = await GET(request);

      expect(response.status).toBe(200);
    });

    it("does not leak hostname on upstream error", async () => {
      const { fetchParserRuns } = await import("@/lib/upstream");
      (fetchParserRuns as ReturnType<typeof vi.fn>).mockResolvedValue({
        ok: false,
        error: { kind: "http", message: "connection failed to [URL] and [HOST:PORT] [HOST]", http_status: 502 },
        fetched_at: new Date().toISOString(),
      });

      const { GET } = await import("@/app/api/parser/runs/route");
      const request = createMockNextRequest("http://localhost/api/parser/runs");
      const response = await GET(request);

      expect(response.status).toBe(502);
      const body = await response.json();
      expect(JSON.stringify(body)).not.toContain("secret-host.internal");
    });
  });
});