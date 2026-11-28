import { describe, expect, it, vi } from "vitest";
import { renderToString } from "react-dom/server";
import { SourcesWorkspace } from "@/components/sources-workspace";
import { isSourceRecord, isSourceListResponse, isCrawlJobRecord, isCrawlJobListResponse, type SourceRecord, type SourceListResponse, type CrawlJobRecord, type CrawlJobListResponse } from "@sentinelforge/shared-ts";

const mockSourceRecord = (overrides: Partial<Record<string, unknown>> = {}): SourceRecord => ({
  id: "src-001",
  name: "Test Source",
  source_type: "paste_site",
  network_tier: "clearnet",
  canonical_url_or_handle: "https://example.com",
  politeness_delay_seconds: 30,
  max_circuits_per_source: 1,
  clearnet_fallback_allowed: true,
  tor_circuit_isolation_required: false,
  composite_score: 0.75,
  enabled: true,
  last_crawled_at: "2026-01-15T10:00:00+00:00",
  created_at: "2026-01-01T00:00:00+00:00",
  ...overrides,
});

const mockCrawlJobRecord = (overrides: Partial<Record<string, unknown>> = {}): CrawlJobRecord => ({
  id: "job-001",
  source_id: "src-001",
  status: "running",
  tor_circuit_id: "circuit-abc123",
  pages_fetched: 42,
  bytes_archived: 1024000,
  error_detail: null,
  started_at: "2026-01-15T10:00:00+00:00",
  finished_at: null,
  created_at: "2026-01-15T09:59:00+00:00",
  ...overrides,
});

const mockSourceListResponse = (sources: SourceRecord[] = [mockSourceRecord()]): SourceListResponse => ({
  total: sources.length,
  items: sources,
});

const mockCrawlJobListResponse = (jobs: CrawlJobRecord[] = [mockCrawlJobRecord()]): CrawlJobListResponse => ({
  total: jobs.length,
  items: jobs,
});

describe("shared-ts PR-05 type guards", () => {
  describe("isSourceRecord", () => {
    it("accepts a valid source record", () => {
      expect(isSourceRecord(mockSourceRecord())).toBe(true);
    });

    it("accepts a tor_onion source with isolation required", () => {
      const onionSource = mockSourceRecord({
        network_tier: "tor_onion",
        tor_circuit_isolation_required: true,
        clearnet_fallback_allowed: false,
        canonical_url_or_handle: "http://abcdef.onion",
      });
      expect(isSourceRecord(onionSource)).toBe(true);
    });

    it("accepts composite_score at boundaries 0.5 and 1", () => {
      expect(isSourceRecord(mockSourceRecord({ composite_score: 0.5 }))).toBe(true);
      expect(isSourceRecord(mockSourceRecord({ composite_score: 1 }))).toBe(true);
    });

    it("rejects composite_score below 0.5", () => {
      expect(isSourceRecord(mockSourceRecord({ composite_score: 0 }))).toBe(false);
      expect(isSourceRecord(mockSourceRecord({ composite_score: 0.49 }))).toBe(false);
      expect(isSourceRecord(mockSourceRecord({ composite_score: -0.1 }))).toBe(false);
    });

    it("accepts null last_crawled_at", () => {
      expect(isSourceRecord(mockSourceRecord({ last_crawled_at: null }))).toBe(true);
    });

    it("rejects unknown source_type", () => {
      expect(isSourceRecord(mockSourceRecord({ source_type: "unknown_type" }))).toBe(false);
    });

    it("rejects unknown network_tier", () => {
      expect(isSourceRecord(mockSourceRecord({ network_tier: "darknet" }))).toBe(false);
    });

    it("rejects composite_score outside 0..1", () => {
      expect(isSourceRecord(mockSourceRecord({ composite_score: -0.1 }))).toBe(false);
      expect(isSourceRecord(mockSourceRecord({ composite_score: 1.1 }))).toBe(false);
    });

    it("rejects negative politeness_delay_seconds", () => {
      expect(isSourceRecord(mockSourceRecord({ politeness_delay_seconds: -1 }))).toBe(false);
    });

    it("accepts max_circuits_per_source 0 for telegram_mtproto and local and 1..8 for tor_onion", () => {
      expect(
        isSourceRecord(
          mockSourceRecord({
            source_type: "telegram_channel",
            network_tier: "telegram_mtproto",
            max_circuits_per_source: 0,
            clearnet_fallback_allowed: false,
          }),
        ),
      ).toBe(true);
      expect(
        isSourceRecord(
          mockSourceRecord({
            source_type: "local_corpus",
            network_tier: "local",
            max_circuits_per_source: 0,
            clearnet_fallback_allowed: false,
          }),
        ),
      ).toBe(true);
      expect(
        isSourceRecord(
          mockSourceRecord({
            network_tier: "tor_onion",
            max_circuits_per_source: 8,
            clearnet_fallback_allowed: false,
            tor_circuit_isolation_required: true,
          }),
        ),
      ).toBe(true);
    });

    it("rejects max_circuits_per_source outside 0..8 or zero on tor_onion", () => {
      expect(isSourceRecord(mockSourceRecord({ max_circuits_per_source: -1 }))).toBe(false);
      expect(isSourceRecord(mockSourceRecord({ max_circuits_per_source: 9 }))).toBe(false);
      expect(
        isSourceRecord(
          mockSourceRecord({
            network_tier: "tor_onion",
            max_circuits_per_source: 0,
            clearnet_fallback_allowed: false,
            tor_circuit_isolation_required: true,
          }),
        ),
      ).toBe(false);
    });

    it("rejects non-boolean flags", () => {
      expect(isSourceRecord(mockSourceRecord({ clearnet_fallback_allowed: "yes" }))).toBe(false);
      expect(isSourceRecord(mockSourceRecord({ tor_circuit_isolation_required: "no" }))).toBe(false);
    });

    it("rejects invalid timestamp", () => {
      expect(isSourceRecord(mockSourceRecord({ created_at: "not-a-date" }))).toBe(false);
      expect(isSourceRecord(mockSourceRecord({ last_crawled_at: "not-a-date" }))).toBe(false);
    });

    it("accepts unknown keys (additive wire contract)", () => {
      expect(isSourceRecord({ ...mockSourceRecord(), extra_field: "ignored" })).toBe(true);
    });
  });

  describe("isSourceListResponse", () => {
    it("accepts a valid list response", () => {
      expect(isSourceListResponse(mockSourceListResponse())).toBe(true);
    });

    it("accepts empty list", () => {
      expect(isSourceListResponse({ total: 0, items: [] })).toBe(true);
    });

    it("rejects negative total", () => {
      expect(isSourceListResponse({ total: -1, items: [] })).toBe(false);
    });

    it("rejects non-array items", () => {
      expect(isSourceListResponse({ total: 1, items: "not-array" })).toBe(false);
    });

    it("rejects invalid items", () => {
      expect(isSourceListResponse({ total: 1, items: [{ id: "src-1" }] })).toBe(false);
    });
  });

  describe("isCrawlJobRecord", () => {
    it("accepts a valid crawl job record", () => {
      expect(isCrawlJobRecord(mockCrawlJobRecord())).toBe(true);
    });

    it("accepts all valid statuses", () => {
      for (const status of ["queued", "running", "succeeded", "failed", "cancelled"] as const) {
        expect(isCrawlJobRecord(mockCrawlJobRecord({ status }))).toBe(true);
      }
    });

    it("accepts null tor_circuit_id", () => {
      expect(isCrawlJobRecord(mockCrawlJobRecord({ tor_circuit_id: null }))).toBe(true);
    });

    it("accepts null started_at and finished_at", () => {
      expect(isCrawlJobRecord(mockCrawlJobRecord({ started_at: null, finished_at: null }))).toBe(true);
    });

    it("accepts null error_detail", () => {
      expect(isCrawlJobRecord(mockCrawlJobRecord({ error_detail: null }))).toBe(true);
    });

    it("rejects unknown status", () => {
      expect(isCrawlJobRecord(mockCrawlJobRecord({ status: "unknown" }))).toBe(false);
    });

    it("rejects negative pages_fetched", () => {
      expect(isCrawlJobRecord(mockCrawlJobRecord({ pages_fetched: -1 }))).toBe(false);
    });

    it("rejects negative bytes_archived", () => {
      expect(isCrawlJobRecord(mockCrawlJobRecord({ bytes_archived: -1 }))).toBe(false);
    });

    it("rejects invalid timestamps", () => {
      expect(isCrawlJobRecord(mockCrawlJobRecord({ created_at: "not-a-date" }))).toBe(false);
      expect(isCrawlJobRecord(mockCrawlJobRecord({ started_at: "not-a-date" }))).toBe(false);
      expect(isCrawlJobRecord(mockCrawlJobRecord({ finished_at: "not-a-date" }))).toBe(false);
    });

    it("accepts unknown keys (additive wire contract)", () => {
      expect(isCrawlJobRecord({ ...mockCrawlJobRecord(), extra_field: "ignored" })).toBe(true);
    });
  });

  describe("isCrawlJobListResponse", () => {
    it("accepts a valid list response", () => {
      expect(isCrawlJobListResponse(mockCrawlJobListResponse())).toBe(true);
    });

    it("accepts empty list", () => {
      expect(isCrawlJobListResponse({ total: 0, items: [] })).toBe(true);
    });

    it("rejects negative total", () => {
      expect(isCrawlJobListResponse({ total: -1, items: [] })).toBe(false);
    });

    it("rejects non-array items", () => {
      expect(isCrawlJobListResponse({ total: 1, items: "not-array" })).toBe(false);
    });

    it("rejects invalid items", () => {
      expect(isCrawlJobListResponse({ total: 1, items: [{ id: "job-1" }] })).toBe(false);
    });
  });
});

describe("SourcesWorkspace component SSR rendering", () => {
  it("renders without throwing", () => {
    // Mock fetch to avoid network calls during SSR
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
    expect(html).toContain("Add Source");
  });
});