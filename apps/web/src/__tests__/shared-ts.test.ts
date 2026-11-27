import {
  isBreachFindingRecord,
  isCandidateStatus,
  isDependencyCheck,
  isEvidenceSpan,
  isHealthLiveResponse,
  isHealthReadyResponse,
  isLLMProvidersResponse,
  isNetworkTier,
  isSourceType,
  isSystemStatusResponse,
} from "@sentinelforge/shared-ts";
import { describe, expect, it } from "vitest";
import { systemStatus } from "./fixtures";

const HASH = "a".repeat(64);

const span = { document_id: "evd-synth-0001", start_char: 10, end_char: 34, excerpt_sha256: HASH };

const finding = {
  finding_id: "fnd-0001",
  source_type: "paste_site",
  affected_email_or_domain: "alice.tester@example.com",
  data_classes: ["email", "password_hash"],
  confidence: 0.92,
  evidence_spans: [span],
  discovered_at: "2026-10-02T08:14:00+00:00",
};

describe("isHealthLiveResponse", () => {
  it("accepts the live body", () => {
    expect(isHealthLiveResponse({ status: "ok", service: "api", version: "0.1.0" })).toBe(true);
  });

  it("rejects an empty version and a non-ok status", () => {
    expect(isHealthLiveResponse({ status: "ok", service: "api", version: "" })).toBe(false);
    expect(isHealthLiveResponse({ status: "down", service: "api", version: "0.1.0" })).toBe(false);
  });
});

describe("isDependencyCheck", () => {
  it("accepts every status with null latency and detail", () => {
    for (const status of ["ok", "error", "unconfigured"]) {
      expect(isDependencyCheck({ status, latency_ms: null, detail: null })).toBe(true);
    }
  });

  it("rejects a negative latency and an unknown status", () => {
    expect(isDependencyCheck({ status: "ok", latency_ms: -1, detail: null })).toBe(false);
    expect(isDependencyCheck({ status: "unreachable", latency_ms: 1, detail: null })).toBe(false);
  });

  it("ignores unknown keys", () => {
    expect(isDependencyCheck({ status: "ok", latency_ms: 1, detail: null, extra: 1 })).toBe(true);
  });
});

describe("isHealthReadyResponse", () => {
  it("accepts a degraded body with an extra check key", () => {
    const body = {
      status: "degraded",
      checks: {
        postgres: { status: "error", latency_ms: 2000, detail: "timeout after 2.0s" },
        tor: { status: "unconfigured", latency_ms: null, detail: null },
      },
      timestamp: "2026-11-27T13:45:04.902311+00:00",
    };
    expect(isHealthReadyResponse(body)).toBe(true);
  });

  it("rejects an unparseable timestamp", () => {
    expect(isHealthReadyResponse({ status: "ready", checks: {}, timestamp: "yesterday" })).toBe(
      false,
    );
  });
});

describe("isSystemStatusResponse", () => {
  it("accepts the fixture", () => {
    expect(isSystemStatusResponse(systemStatus())).toBe(true);
  });

  it("rejects a body whose llm block is malformed", () => {
    const body = { ...systemStatus(), llm: { fallback_chain: [], providers: [] } };
    expect(isSystemStatusResponse(body)).toBe(false);
  });

  it("rejects a body with a malformed check", () => {
    const body = { ...systemStatus(), checks: { postgres: { status: "ok", latency_ms: "1" } } };
    expect(isSystemStatusResponse(body)).toBe(false);
  });
});

describe("isLLMProvidersResponse", () => {
  it("rejects a negative cost cap", () => {
    expect(
      isLLMProvidersResponse({ fallback_chain: [], monthly_cost_cap_usd: -1, providers: [] }),
    ).toBe(false);
  });

  it("rejects a provider without a boolean configured flag", () => {
    const providers = [{ provider: "gemini", configured: "no", roles: [], models: [] }];
    expect(isLLMProvidersResponse({ fallback_chain: [], monthly_cost_cap_usd: 1, providers })).toBe(
      false,
    );
  });
});

describe("isEvidenceSpan", () => {
  it("accepts a half-open span", () => {
    expect(isEvidenceSpan(span)).toBe(true);
  });

  it("rejects an empty or inverted range, a negative start and a bad hash", () => {
    expect(isEvidenceSpan({ ...span, end_char: 10 })).toBe(false);
    expect(isEvidenceSpan({ ...span, start_char: -1 })).toBe(false);
    expect(isEvidenceSpan({ ...span, start_char: 1.5 })).toBe(false);
    expect(isEvidenceSpan({ ...span, excerpt_sha256: "A".repeat(64) })).toBe(false);
  });
});

describe("isBreachFindingRecord", () => {
  it("accepts a valid record", () => {
    expect(isBreachFindingRecord(finding)).toBe(true);
  });

  it("rejects a naive timestamp", () => {
    expect(isBreachFindingRecord({ ...finding, discovered_at: "2026-10-02T08:14:00" })).toBe(false);
  });

  it("rejects a target without a domain and one with whitespace", () => {
    expect(isBreachFindingRecord({ ...finding, affected_email_or_domain: "alice@localhost" })).toBe(
      false,
    );
    expect(isBreachFindingRecord({ ...finding, affected_email_or_domain: "a b@example.com" })).toBe(
      false,
    );
  });

  it("rejects duplicate, blank or missing data classes", () => {
    expect(isBreachFindingRecord({ ...finding, data_classes: ["email", "email"] })).toBe(false);
    expect(isBreachFindingRecord({ ...finding, data_classes: [" "] })).toBe(false);
    expect(isBreachFindingRecord({ ...finding, data_classes: [] })).toBe(false);
  });

  it("rejects confidence outside 0..1 and a record without evidence", () => {
    expect(isBreachFindingRecord({ ...finding, confidence: 1.01 })).toBe(false);
    expect(isBreachFindingRecord({ ...finding, evidence_spans: [] })).toBe(false);
  });
});

describe("enum guards", () => {
  it("match the source registry schema", () => {
    expect(isSourceType("paste_site")).toBe(true);
    expect(isSourceType("tor_forum")).toBe(false);
    expect(isNetworkTier("tor_onion")).toBe(true);
    expect(isNetworkTier("tor")).toBe(false);
    expect(isCandidateStatus("quarantined")).toBe(true);
    expect(isCandidateStatus("deleted")).toBe(false);
  });
});
