import {
  ALERT_RULE_TYPES,
  CRAWL_JOB_STATUSES,
  DEFAULT_MINIO_BUCKETS,
  DISCOVERED_VIA,
  ENTITY_TYPES,
  FINDING_STATUSES,
  FINDING_TYPES,
  NOTIFICATION_CHANNELS,
  NOTIFICATION_STATUSES,
  PROVIDER_LOOKUP_STATES,
  RISK_LABELS,
  SENTINELFORGE_TABLES,
  SEVERITIES,
  TOR_HEALTH_STATUSES,
  USER_ROLES,
  WATCH_TYPES,
  isAlertRuleType,
  isAuditLogEntry,
  isBreachEventSummary,
  isBreachFindingRecord,
  isBreachHit,
  isBreachListResponse,
  isBreachLookupResponse,
  isCandidateStatus,
  isCrawlJobListResponse,
  isCrawlJobRecord,
  isCrawlJobStatus,
  isDependencyCheck,
  isDiscoveredVia,
  isEntityType,
  isEvidenceSpan,
  isExtractedFindingListResponse,
  isExtractedFindingRecord,
  isFindingStatus,
  isFindingType,
  isHealthLiveResponse,
  isHealthReadyResponse,
  isLLMProvidersResponse,
  isLLMRunRecord,
  isNetworkTier,
  isNotificationChannel,
  isNotificationStatus,
  isParserRunListResponse,
  isParserRunRecord,
  isParseTriggerResponse,
  isProviderLookupState,
  isProviderLookupStatus,
  isPwnedPasswordResponse,
  isRawDocumentDetailResponse,
  isRawDocumentListResponse,
  isRawDocumentSummary,
  isRiskLabel,
  isSchemaStatusResponse,
  isScoutDiscoverResponse,
  isScoutRunListResponse,
  isScoutRunRecord,
  isSeverity,
  isSourceCandidateListResponse,
  isSourceCandidateRecord,
  isSourceListResponse,
  isSourceRecord,
  isSourceType,
  isStealerExposure,
  isSystemStatusResponse,
  isTorHealthState,
  isTorHealthStatus,
  isUserRole,
  isWatchType,
  isWatchlistItem,
  isCandidateApproveResponse,
  type BreachHit,
  type BreachListResponse,
  type BreachLookupResponse,
  type CandidateApproveResponse,
  type CrawlJobRecord,
  type CrawlJobListResponse,
  type ExtractedFindingRecord,
  type ExtractedFindingListResponse,
  type ParserRunRecord,
  type ParserRunListResponse,
  type ParseTriggerResponse,
  type ProviderLookupStatus,
  type PwnedPasswordResponse,
  type RawDocumentDetailResponse,
  type RawDocumentListResponse,
  type RawDocumentSummary,
  type RiskLabel,
  type ScoutDiscoverResponse,
  type ScoutRunListResponse,
  type ScoutRunRecord,
  type SourceCandidateListResponse,
  type SourceCandidateRecord,
  type SourceRecord,
  type SourceListResponse,
  type StealerExposure,
  type EntityType,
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

describe("PR-02 closed sets", () => {
  const cases: [string, readonly string[], readonly string[], (value: unknown) => boolean][] = [
    [
      "EntityType",
      ENTITY_TYPES,
      ["email", "domain", "username", "phone", "ip", "hash", "keyword"],
      isEntityType,
    ],
    [
      "FindingType",
      FINDING_TYPES,
      ["breach_exposure", "darkweb_mention", "paste_leak", "stealer_log"],
      isFindingType,
    ],
    ["Severity", SEVERITIES, ["info", "low", "medium", "high", "critical"], isSeverity],
    [
      "FindingStatus",
      FINDING_STATUSES,
      ["open", "triaged", "resolved", "false_positive"],
      isFindingStatus,
    ],
    ["WatchType", WATCH_TYPES, ["domain", "email", "keyword", "ip"], isWatchType],
    [
      "AlertRuleType",
      ALERT_RULE_TYPES,
      ["keyword", "source", "risk_threshold", "new_finding"],
      isAlertRuleType,
    ],
    [
      "NotificationChannel",
      NOTIFICATION_CHANNELS,
      ["email", "webhook", "slack", "teams"],
      isNotificationChannel,
    ],
    [
      "NotificationStatus",
      NOTIFICATION_STATUSES,
      ["pending", "sent", "failed", "suppressed"],
      isNotificationStatus,
    ],
    [
      "CrawlJobStatus",
      CRAWL_JOB_STATUSES,
      ["queued", "running", "succeeded", "failed", "cancelled"],
      isCrawlJobStatus,
    ],
    ["UserRole", USER_ROLES, ["admin", "analyst", "viewer"], isUserRole],
  ];

  for (const [name, values, expected, guard] of cases) {
    it(`${name} matches the contract exactly`, () => {
      expect([...values]).toEqual(expected);
      for (const value of expected) expect(guard(value)).toBe(true);
      expect(guard(expected[0]?.toUpperCase())).toBe(false);
      expect(guard("")).toBe(false);
      expect(guard(null)).toBe(false);
    });
  }

  it("lists the fourteen tables and four buckets", () => {
    expect(SENTINELFORGE_TABLES).toHaveLength(14);
    expect(new Set(SENTINELFORGE_TABLES).size).toBe(14);
    expect([...DEFAULT_MINIO_BUCKETS]).toEqual([
      "sentinelforge-evidence",
      "sentinelforge-warc",
      "sentinelforge-screenshots",
      "sentinelforge-reports",
    ]);
  });
});

describe("isBreachEventSummary", () => {
  const event = {
    id: "0b6f5d0e-1c1e-4d5c-9a51-3a1f0e2b7c10",
    source_provider: "local_corpus",
    external_key: HASH,
    name: "synthetic-fixture",
    title: "Synthetic fixture",
    domain: "example.com",
    breach_date: "2026-01-15",
    added_date: "2026-02-01T00:00:00+00:00",
    pwn_count: 0,
    data_classes: ["Email addresses"],
    is_verified: false,
    is_sensitive: false,
    raw_document_id: "4a0e9b8e-0f45-4c5a-8f8e-2d7c1b6a9e33",
  };

  it("accepts a summary with nullable fields set to null", () => {
    expect(isBreachEventSummary(event)).toBe(true);
    expect(
      isBreachEventSummary({ ...event, domain: null, breach_date: null, raw_document_id: null }),
    ).toBe(true);
  });

  it("rejects an unknown provider, a datetime breach date and a bad count", () => {
    expect(isBreachEventSummary({ ...event, source_provider: "scraped" })).toBe(false);
    expect(isBreachEventSummary({ ...event, breach_date: "2026-01-15T00:00:00Z" })).toBe(false);
    expect(isBreachEventSummary({ ...event, pwn_count: -1 })).toBe(false);
    expect(isBreachEventSummary({ ...event, pwn_count: 1.5 })).toBe(false);
  });
});

describe("isWatchlistItem", () => {
  const item = {
    id: "8d3c1e2f-5a6b-4c7d-8e9f-0a1b2c3d4e5f",
    watch_type: "domain",
    value: "Example.COM",
    normalized_value: "example.com",
    description: null,
    enabled: true,
    created_by: null,
    created_at: "2026-11-27T10:00:00+00:00",
  };

  it("accepts an item", () => {
    expect(isWatchlistItem(item)).toBe(true);
  });

  it("rejects a watch type the table does not allow and a non-boolean flag", () => {
    expect(isWatchlistItem({ ...item, watch_type: "username" })).toBe(false);
    expect(isWatchlistItem({ ...item, enabled: "yes" })).toBe(false);
  });
});

describe("isAuditLogEntry", () => {
  const entry = {
    id: "1f2e3d4c-5b6a-4978-8695-a4b3c2d1e0f9",
    actor_user_id: "8d3c1e2f-5a6b-4c7d-8e9f-0a1b2c3d4e5f",
    actor_type: "user",
    action: "finding.status_change",
    resource_type: "finding",
    resource_id: "fnd-0001",
    details_json: { from: "open", to: "triaged" },
    request_id: "req-1",
    created_at: "2026-11-27T10:00:00+00:00",
  };

  it("accepts a user entry and a system entry without an actor", () => {
    expect(isAuditLogEntry(entry)).toBe(true);
    expect(
      isAuditLogEntry({ ...entry, actor_type: "system", actor_user_id: null, request_id: null }),
    ).toBe(true);
  });

  it("rejects an actor that disagrees with actor_type", () => {
    expect(isAuditLogEntry({ ...entry, actor_user_id: null })).toBe(false);
    expect(isAuditLogEntry({ ...entry, actor_type: "agent" })).toBe(false);
  });

  it("rejects an action outside <resource>.<verb> and non-object details", () => {
    expect(isAuditLogEntry({ ...entry, action: "login" })).toBe(false);
    expect(isAuditLogEntry({ ...entry, action: "User.Login" })).toBe(false);
    expect(isAuditLogEntry({ ...entry, details_json: [] })).toBe(false);
  });
});

describe("isLLMRunRecord", () => {
  const run = {
    id: "2a3b4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d",
    role: "verifier",
    task_type: "triage",
    provider: "anthropic",
    model: "test-model-a",
    effort: "medium",
    prompt_sha256: HASH,
    response_sha256: HASH,
    prompt_tokens: 812,
    completion_tokens: 96,
    estimated_cost_usd: 0.0041,
    latency_ms: 1532.4,
    attempts: 1,
    fallback_depth: 0,
    status: "succeeded",
    error_detail: null,
    created_at: "2026-11-27T10:00:00+00:00",
  };

  it("accepts a succeeded run and a budget_exceeded run without a response", () => {
    expect(isLLMRunRecord(run)).toBe(true);
    expect(
      isLLMRunRecord({
        ...run,
        status: "budget_exceeded",
        response_sha256: null,
        attempts: 0,
        error_detail: "monthly cap reached",
      }),
    ).toBe(true);
  });

  it("rejects an unknown provider, task type or status", () => {
    expect(isLLMRunRecord({ ...run, provider: "openai" })).toBe(false);
    expect(isLLMRunRecord({ ...run, task_type: "chat" })).toBe(false);
    expect(isLLMRunRecord({ ...run, status: "pending" })).toBe(false);
  });

  it("rejects a non-hex digest and invalid counters", () => {
    expect(isLLMRunRecord({ ...run, prompt_sha256: "A".repeat(64) })).toBe(false);
    expect(isLLMRunRecord({ ...run, prompt_tokens: -1 })).toBe(false);
    expect(isLLMRunRecord({ ...run, estimated_cost_usd: Number.NaN })).toBe(false);
  });
});

describe("isSchemaStatusResponse", () => {
  const body = {
    alembic_revision: "0008",
    tables: { users: 1, audit_log: 0 },
    buckets: ["sentinelforge-evidence"],
  };

  it("accepts a migrated body and an unmigrated one", () => {
    expect(isSchemaStatusResponse(body)).toBe(true);
    expect(isSchemaStatusResponse({ alembic_revision: null, tables: {}, buckets: [] })).toBe(true);
  });

  it("rejects an empty revision, a bad count, a non-object table map and a non-string bucket", () => {
    expect(isSchemaStatusResponse({ ...body, alembic_revision: "" })).toBe(false);
    expect(isSchemaStatusResponse({ ...body, tables: { users: 1.5 } })).toBe(false);
    expect(isSchemaStatusResponse({ ...body, tables: { users: -1 } })).toBe(false);
    expect(isSchemaStatusResponse({ ...body, tables: [] })).toBe(false);
    expect(isSchemaStatusResponse({ ...body, buckets: [1] })).toBe(false);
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

describe("Tor health status", () => {
  it("TOR_HEALTH_STATUSES matches the contract exactly", () => {
    expect([...TOR_HEALTH_STATUSES]).toEqual(["ok", "bootstrapping", "error", "unconfigured"]);
  });

  describe("isTorHealthState", () => {
    it("accepts all valid states", () => {
      for (const state of TOR_HEALTH_STATUSES) {
        expect(isTorHealthState(state)).toBe(true);
      }
    });

    it("rejects unknown states", () => {
      expect(isTorHealthState("connected")).toBe(false);
      expect(isTorHealthState("starting")).toBe(false);
      expect(isTorHealthState("")).toBe(false);
      expect(isTorHealthState(null)).toBe(false);
    });
  });

  describe("isTorHealthStatus", () => {
    const valid = {
      enabled: true,
      status: "ok" as const,
      bootstrap_progress: 100,
      socks_port: 9050,
      http_tunnel_port: 8080,
      active_circuits: 3,
      excluded_nodes: 2,
      newnym_cooldown_remaining_s: 0,
      clearnet_fallback_enabled: false,
      detail: null,
    };

    it("accepts a valid ok response", () => {
      expect(isTorHealthStatus(valid)).toBe(true);
    });

    it("accepts a valid bootstrapping response with progress", () => {
      expect(
        isTorHealthStatus({
          ...valid,
          status: "bootstrapping",
          bootstrap_progress: 45,
          detail: "connecting to guard",
        }),
      ).toBe(true);
    });

    it("accepts a valid error response", () => {
      expect(
        isTorHealthStatus({ ...valid, status: "error", detail: "guard connection failed" }),
      ).toBe(true);
    });

    it("accepts a valid unconfigured response", () => {
      expect(
        isTorHealthStatus({ ...valid, status: "unconfigured", detail: "tor not installed" }),
      ).toBe(true);
    });

    it("accepts a disabled tor (enabled: false)", () => {
      expect(isTorHealthStatus({ ...valid, enabled: false })).toBe(true);
    });

    it("rejects bootstrap_progress outside 0..100", () => {
      expect(isTorHealthStatus({ ...valid, bootstrap_progress: -1 })).toBe(false);
      expect(isTorHealthStatus({ ...valid, bootstrap_progress: 101 })).toBe(false);
      expect(isTorHealthStatus({ ...valid, bootstrap_progress: 50.5 })).toBe(false);
    });

    it("rejects invalid port numbers", () => {
      expect(isTorHealthStatus({ ...valid, socks_port: -1 })).toBe(false);
      expect(isTorHealthStatus({ ...valid, socks_port: 65536 })).toBe(false);
      expect(isTorHealthStatus({ ...valid, http_tunnel_port: 70000 })).toBe(false);
    });

    it("rejects negative counters", () => {
      expect(isTorHealthStatus({ ...valid, active_circuits: -1 })).toBe(false);
      expect(isTorHealthStatus({ ...valid, excluded_nodes: -1 })).toBe(false);
      expect(isTorHealthStatus({ ...valid, newnym_cooldown_remaining_s: -1 })).toBe(false);
    });

    it("rejects non-boolean flags", () => {
      expect(isTorHealthStatus({ ...valid, clearnet_fallback_enabled: "yes" })).toBe(false);
      expect(isTorHealthStatus({ ...valid, enabled: "true" })).toBe(false);
    });

    it("rejects non-string detail when present", () => {
      expect(isTorHealthStatus({ ...valid, detail: 123 })).toBe(false);
    });

    it("accepts unknown keys (additive wire contract)", () => {
      expect(isTorHealthStatus({ ...valid, extra_field: "ignored" })).toBe(true);
    });
  });
});

describe("shared-ts PR-04 breach types and guards", () => {
  const minimalProviderStatus: ProviderLookupStatus = {
    provider: "hibp",
    status: "ok",
    breach_count: 3,
    latency_ms: 150.4,
    cached: false,
    detail: null,
  };

  const minimalBreachHit: BreachHit = {
    source_provider: "hibp",
    external_key: "test-breach-123",
    name: "Test Breach",
    title: "Test Breach Title",
    domain: "example.com",
    breach_date: "2023-01-15",
    added_date: "2023-01-20T10:30:00Z",
    pwn_count: 100000,
    description: "A test breach for unit testing.",
    data_classes: ["Email addresses", "Passwords"],
    is_verified: true,
    is_sensitive: false,
    finding_type: "breach_exposure",
    industry: "Technology",
    password_risk: "High",
    references: ["https://example.com/breach"],
    evidence_document_id: "doc-abc123",
    finding_id: "finding-xyz789",
  };

  const minimalStealerExposure: StealerExposure = {
    date_compromised: "2023-06-10",
    operating_system: "Windows 10",
    computer_name_redacted: "DESKTOP-***",
    total_corporate_services: 5,
    total_user_services: 12,
    antiviruses: ["Windows Defender"],
  };

  const minimalBreachLookupResponse: BreachLookupResponse = {
    query: "test@example.com",
    query_type: "email",
    breached: true,
    breach_count: 2,
    stealer_count: 1,
    risk_score: 65.5,
    risk_label: "High",
    risk_breakdown: { breach_volume: 20.0, stealer_exposure: 35.0, sensitive_data_classes: 10.5 },
    exposed_data_classes: ["Email addresses", "Passwords", "Names"],
    breaches: [minimalBreachHit],
    stealers: [minimalStealerExposure],
    providers: [minimalProviderStatus],
    persisted: true,
    checked_at: new Date().toISOString(),
  };

  const minimalBreachListResponse: BreachListResponse = {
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

  const minimalPwnedPasswordResponse: PwnedPasswordResponse = {
    pwned: true,
    count: 42,
    checked_prefix: "ABC12",
  };

  describe("PROVIDER_LOOKUP_STATES enum", () => {
    it("contains all expected states", () => {
      expect(PROVIDER_LOOKUP_STATES).toEqual([
        "ok",
        "not_found",
        "unconfigured",
        "rate_limited",
        "timeout",
        "error",
        "skipped",
      ]);
    });

    it("guard accepts valid states", () => {
      PROVIDER_LOOKUP_STATES.forEach((state) => {
        expect(isProviderLookupState(state)).toBe(true);
      });
    });

    it("guard rejects invalid states", () => {
      expect(isProviderLookupState("invalid")).toBe(false);
      expect(isProviderLookupState("")).toBe(false);
      expect(isProviderLookupState(null)).toBe(false);
      expect(isProviderLookupState(123)).toBe(false);
    });
  });

  describe("RISK_LABELS enum", () => {
    it("contains all expected labels in order", () => {
      expect(RISK_LABELS).toEqual(["None", "Low", "Medium", "High", "Critical"]);
    });

    it("guard accepts valid labels", () => {
      RISK_LABELS.forEach((label) => {
        expect(isRiskLabel(label)).toBe(true);
      });
    });

    it("guard rejects invalid labels", () => {
      expect(isRiskLabel("Very High")).toBe(false);
      expect(isRiskLabel("none")).toBe(false);
      expect(isRiskLabel("")).toBe(false);
      expect(isRiskLabel(null)).toBe(false);
    });
  });

  describe("isProviderLookupStatus", () => {
    it("accepts valid status object including fractional latency_ms", () => {
      expect(isProviderLookupStatus(minimalProviderStatus)).toBe(true);
      expect(isProviderLookupStatus({ ...minimalProviderStatus, latency_ms: 0 })).toBe(true);
    });

    it("rejects invalid fields", () => {
      expect(isProviderLookupStatus({ ...minimalProviderStatus, provider: "invalid" })).toBe(false);
      expect(isProviderLookupStatus({ ...minimalProviderStatus, status: "invalid" })).toBe(false);
      expect(isProviderLookupStatus({ ...minimalProviderStatus, breach_count: -1 })).toBe(false);
      expect(isProviderLookupStatus({ ...minimalProviderStatus, latency_ms: -1 })).toBe(false);
      expect(isProviderLookupStatus({ ...minimalProviderStatus, cached: "yes" })).toBe(false);
      expect(isProviderLookupStatus({ ...minimalProviderStatus, detail: 123 })).toBe(false);
    });

    it("accepts null detail", () => {
      expect(isProviderLookupStatus({ ...minimalProviderStatus, detail: null })).toBe(true);
    });
  });

  describe("isBreachHit", () => {
    it("accepts valid breach hit and empty description", () => {
      expect(isBreachHit(minimalBreachHit)).toBe(true);
      expect(isBreachHit({ ...minimalBreachHit, description: "" })).toBe(true);
    });

    it("rejects invalid finding_type", () => {
      expect(isBreachHit({ ...minimalBreachHit, finding_type: "invalid_type" })).toBe(false);
    });

    it("accepts nullable string fields", () => {
      expect(
        isBreachHit({
          ...minimalBreachHit,
          domain: null,
          breach_date: null,
          added_date: null,
          industry: null,
          password_risk: null,
          evidence_document_id: null,
          finding_id: null,
        }),
      ).toBe(true);
    });

    it("rejects non-string arrays", () => {
      expect(isBreachHit({ ...minimalBreachHit, data_classes: "not-an-array" })).toBe(false);
      expect(isBreachHit({ ...minimalBreachHit, references: "not-an-array" })).toBe(false);
      expect(isStealerExposure({ ...minimalStealerExposure, antiviruses: "not-an-array" })).toBe(
        false,
      );
    });

    it("rejects negative pwn_count", () => {
      expect(isBreachHit({ ...minimalBreachHit, pwn_count: -1 })).toBe(false);
    });
  });

  describe("isStealerExposure", () => {
    it("accepts valid stealer exposure", () => {
      expect(isStealerExposure(minimalStealerExposure)).toBe(true);
    });

    it("accepts all nullables as null", () => {
      expect(
        isStealerExposure({
          date_compromised: null,
          operating_system: null,
          computer_name_redacted: null,
          total_corporate_services: 0,
          total_user_services: 0,
          antiviruses: [],
        }),
      ).toBe(true);
    });

    it("rejects negative counts", () => {
      expect(
        isStealerExposure({ ...minimalStealerExposure, total_corporate_services: -1 }),
      ).toBe(false);
      expect(
        isStealerExposure({ ...minimalStealerExposure, total_user_services: -1 }),
      ).toBe(false);
    });

    it("rejects non-array antiviruses", () => {
      expect(isStealerExposure({ ...minimalStealerExposure, antiviruses: "not-an-array" })).toBe(
        false,
      );
    });
  });

  describe("isBreachLookupResponse", () => {
    it("accepts valid response including fractional risk_breakdown values", () => {
      expect(isBreachLookupResponse(minimalBreachLookupResponse)).toBe(true);
    });

    it("accepts non-breached response", () => {
      const notBreached = {
        ...minimalBreachLookupResponse,
        breached: false,
        breach_count: 0,
        stealer_count: 0,
        risk_score: 0,
        risk_label: "None" as RiskLabel,
        risk_breakdown: {},
        exposed_data_classes: [],
        breaches: [],
        stealers: [],
      };
      expect(isBreachLookupResponse(notBreached)).toBe(true);
    });

    it("rejects invalid query_type", () => {
      expect(
        isBreachLookupResponse({ ...minimalBreachLookupResponse, query_type: "phone" }),
      ).toBe(false);
    });

    it("rejects risk_score out of range", () => {
      expect(isBreachLookupResponse({ ...minimalBreachLookupResponse, risk_score: -1 })).toBe(false);
      expect(isBreachLookupResponse({ ...minimalBreachLookupResponse, risk_score: 101 })).toBe(false);
      expect(isBreachLookupResponse({ ...minimalBreachLookupResponse, risk_score: Number.NaN })).toBe(
        false,
      );
    });

    it("rejects invalid risk_label", () => {
      expect(
        isBreachLookupResponse({ ...minimalBreachLookupResponse, risk_label: "Extreme" }),
      ).toBe(false);
    });

    it("rejects non-object risk_breakdown", () => {
      expect(
        isBreachLookupResponse({ ...minimalBreachLookupResponse, risk_breakdown: "not-object" }),
      ).toBe(false);
    });

    it("rejects negative values in risk_breakdown", () => {
      expect(
        isBreachLookupResponse({
          ...minimalBreachLookupResponse,
          risk_breakdown: { breach_volume: -1 },
        }),
      ).toBe(false);
    });

    it("rejects invalid checked_at timestamp", () => {
      expect(
        isBreachLookupResponse({ ...minimalBreachLookupResponse, checked_at: "not-a-date" }),
      ).toBe(false);
    });
  });

  describe("isBreachListResponse", () => {
    it("accepts valid list response", () => {
      expect(isBreachListResponse(minimalBreachListResponse)).toBe(true);
    });

    it("accepts empty list", () => {
      expect(isBreachListResponse({ total: 0, items: [] })).toBe(true);
    });

    it("rejects negative total", () => {
      expect(isBreachListResponse({ total: -1, items: [] })).toBe(false);
    });

    it("rejects non-array items", () => {
      expect(isBreachListResponse({ total: 1, items: "not-array" })).toBe(false);
    });
  });

  describe("isPwnedPasswordResponse", () => {
    it("accepts valid pwned response", () => {
      expect(isPwnedPasswordResponse(minimalPwnedPasswordResponse)).toBe(true);
    });

    it("accepts not-pwned response", () => {
      expect(
        isPwnedPasswordResponse({ pwned: false, count: 0, checked_prefix: "ABC12" }),
      ).toBe(true);
    });

    it("rejects non-boolean pwned", () => {
      expect(isPwnedPasswordResponse({ pwned: "yes", count: 0, checked_prefix: "ABC12" })).toBe(
        false,
      );
    });

    it("rejects negative count", () => {
      expect(isPwnedPasswordResponse({ pwned: true, count: -1, checked_prefix: "ABC12" })).toBe(
        false,
      );
    });

    it("rejects empty checked_prefix", () => {
      expect(isPwnedPasswordResponse({ pwned: true, count: 1, checked_prefix: "" })).toBe(false);
    });

    it("accepts any non-empty checked_prefix", () => {
      expect(isPwnedPasswordResponse({ pwned: true, count: 1, checked_prefix: "ABC" })).toBe(true);
      expect(isPwnedPasswordResponse({ pwned: true, count: 1, checked_prefix: "ABC12" })).toBe(true);
      expect(isPwnedPasswordResponse({ pwned: true, count: 1, checked_prefix: "ABC12345" })).toBe(
        true,
      );
    });
  });
});

describe("shared-ts PR-05 sources & crawl jobs types and guards", () => {
  const minimalSourceRecord: SourceRecord = {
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
  };

  const minimalCrawlJobRecord: CrawlJobRecord = {
    id: "job-001",
    source_id: "src-001",
    status: "running",
    tor_circuit_id: "circuit-abc123",
    pages_fetched: 42,
    bytes_archived: 1024000,
    error_detail: null,
    started_at: "2026-01-15T10:00:00+00:00",
    finished_at: "2026-01-15T10:05:00+00:00",
    created_at: "2026-01-15T09:59:00+00:00",
  };

  const minimalSourceListResponse: SourceListResponse = {
    total: 1,
    items: [minimalSourceRecord],
  };

  const minimalCrawlJobListResponse: CrawlJobListResponse = {
    total: 1,
    items: [minimalCrawlJobRecord],
  };

  describe("SourceRecord guard", () => {
    it("accepts a valid source record", () => {
      expect(isSourceRecord(minimalSourceRecord)).toBe(true);
    });

    it("accepts tor_onion source with isolation required", () => {
      const onionSource = {
        ...minimalSourceRecord,
        network_tier: "tor_onion" as const,
        tor_circuit_isolation_required: true,
        clearnet_fallback_allowed: false,
        canonical_url_or_handle: "http://abcdef.onion",
      };
      expect(isSourceRecord(onionSource)).toBe(true);
    });

    it("accepts composite_score at boundaries 0.5 and 1", () => {
      expect(isSourceRecord({ ...minimalSourceRecord, composite_score: 0.5 })).toBe(true);
      expect(isSourceRecord({ ...minimalSourceRecord, composite_score: 1 })).toBe(true);
    });

    it("rejects composite_score below 0.5", () => {
      expect(isSourceRecord({ ...minimalSourceRecord, composite_score: 0 })).toBe(false);
      expect(isSourceRecord({ ...minimalSourceRecord, composite_score: 0.49 })).toBe(false);
      expect(isSourceRecord({ ...minimalSourceRecord, composite_score: -0.1 })).toBe(false);
    });

    it("accepts null last_crawled_at", () => {
      expect(isSourceRecord({ ...minimalSourceRecord, last_crawled_at: null })).toBe(true);
    });

    it("rejects unknown source_type", () => {
      expect(isSourceRecord({ ...minimalSourceRecord, source_type: "unknown_type" })).toBe(false);
    });

    it("rejects unknown network_tier", () => {
      expect(isSourceRecord({ ...minimalSourceRecord, network_tier: "darknet" })).toBe(false);
    });

    it("rejects composite_score outside 0..1", () => {
      expect(isSourceRecord({ ...minimalSourceRecord, composite_score: -0.1 })).toBe(false);
      expect(isSourceRecord({ ...minimalSourceRecord, composite_score: 1.1 })).toBe(false);
    });

    it("rejects politeness_delay_seconds outside 1..86400", () => {
      expect(isSourceRecord({ ...minimalSourceRecord, politeness_delay_seconds: 0 })).toBe(false);
      expect(isSourceRecord({ ...minimalSourceRecord, politeness_delay_seconds: -1 })).toBe(false);
      expect(isSourceRecord({ ...minimalSourceRecord, politeness_delay_seconds: 86401 })).toBe(false);
      expect(isSourceRecord({ ...minimalSourceRecord, politeness_delay_seconds: 30.5 })).toBe(false);
    });

    it("accepts max_circuits_per_source 0 for telegram_mtproto and local and 1..8 for tor_onion", () => {
      expect(
        isSourceRecord({
          ...minimalSourceRecord,
          source_type: "telegram_channel",
          network_tier: "telegram_mtproto",
          max_circuits_per_source: 0,
          clearnet_fallback_allowed: false,
          tor_circuit_isolation_required: false,
        }),
      ).toBe(true);
      expect(
        isSourceRecord({
          ...minimalSourceRecord,
          source_type: "local_corpus",
          network_tier: "local",
          max_circuits_per_source: 0,
          clearnet_fallback_allowed: false,
          tor_circuit_isolation_required: false,
        }),
      ).toBe(true);
      expect(
        isSourceRecord({
          ...minimalSourceRecord,
          network_tier: "tor_onion",
          max_circuits_per_source: 8,
          clearnet_fallback_allowed: false,
          tor_circuit_isolation_required: true,
        }),
      ).toBe(true);
    });

    it("rejects max_circuits_per_source outside 0..8 or zero on tor_onion", () => {
      expect(isSourceRecord({ ...minimalSourceRecord, max_circuits_per_source: -1 })).toBe(false);
      expect(isSourceRecord({ ...minimalSourceRecord, max_circuits_per_source: 9 })).toBe(false);
      expect(
        isSourceRecord({
          ...minimalSourceRecord,
          network_tier: "tor_onion",
          max_circuits_per_source: 0,
          clearnet_fallback_allowed: false,
          tor_circuit_isolation_required: true,
        }),
      ).toBe(false);
    });

    it("rejects tor_onion without required flags", () => {
      // clearnet_fallback_allowed must be false
      expect(
        isSourceRecord({
          ...minimalSourceRecord,
          network_tier: "tor_onion",
          max_circuits_per_source: 3,
          clearnet_fallback_allowed: true,
          tor_circuit_isolation_required: true,
        }),
      ).toBe(false);
      // tor_circuit_isolation_required must be true
      expect(
        isSourceRecord({
          ...minimalSourceRecord,
          network_tier: "tor_onion",
          max_circuits_per_source: 3,
          clearnet_fallback_allowed: false,
          tor_circuit_isolation_required: false,
        }),
      ).toBe(false);
    });

    it("rejects telegram_mtproto and local with non-zero circuits or fallback allowed", () => {
      // telegram_mtproto: max_circuits_per_source must be 0
      expect(
        isSourceRecord({
          ...minimalSourceRecord,
          source_type: "telegram_channel",
          network_tier: "telegram_mtproto",
          max_circuits_per_source: 1,
          clearnet_fallback_allowed: false,
          tor_circuit_isolation_required: false,
        }),
      ).toBe(false);
      // telegram_mtproto: clearnet_fallback_allowed must be false
      expect(
        isSourceRecord({
          ...minimalSourceRecord,
          source_type: "telegram_channel",
          network_tier: "telegram_mtproto",
          max_circuits_per_source: 0,
          clearnet_fallback_allowed: true,
          tor_circuit_isolation_required: false,
        }),
      ).toBe(false);
      // local: max_circuits_per_source must be 0
      expect(
        isSourceRecord({
          ...minimalSourceRecord,
          source_type: "local_corpus",
          network_tier: "local",
          max_circuits_per_source: 1,
          clearnet_fallback_allowed: false,
          tor_circuit_isolation_required: false,
        }),
      ).toBe(false);
      // local: clearnet_fallback_allowed must be false
      expect(
        isSourceRecord({
          ...minimalSourceRecord,
          source_type: "local_corpus",
          network_tier: "local",
          max_circuits_per_source: 0,
          clearnet_fallback_allowed: true,
          tor_circuit_isolation_required: false,
        }),
      ).toBe(false);
    });

    it("rejects non-boolean flags", () => {
      expect(isSourceRecord({ ...minimalSourceRecord, clearnet_fallback_allowed: "yes" })).toBe(false);
      expect(isSourceRecord({ ...minimalSourceRecord, tor_circuit_isolation_required: "no" })).toBe(false);
    });

    it("rejects invalid timestamp", () => {
      expect(isSourceRecord({ ...minimalSourceRecord, created_at: "not-a-date" })).toBe(false);
      expect(isSourceRecord({ ...minimalSourceRecord, last_crawled_at: "not-a-date" })).toBe(false);
    });

    it("accepts unknown keys (additive wire contract)", () => {
      expect(isSourceRecord({ ...minimalSourceRecord, extra_field: "ignored" })).toBe(true);
    });
  });

  describe("SourceListResponse guard", () => {
    it("accepts a valid list response", () => {
      expect(isSourceListResponse(minimalSourceListResponse)).toBe(true);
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

  describe("CrawlJobRecord guard", () => {
    it("accepts a valid crawl job record", () => {
      expect(isCrawlJobRecord(minimalCrawlJobRecord)).toBe(true);
    });

    it("accepts all valid statuses", () => {
      for (const status of CRAWL_JOB_STATUSES) {
        expect(isCrawlJobRecord({ ...minimalCrawlJobRecord, status })).toBe(true);
      }
    });

    it("accepts null tor_circuit_id", () => {
      expect(isCrawlJobRecord({ ...minimalCrawlJobRecord, tor_circuit_id: null })).toBe(true);
    });

    it("accepts null started_at and finished_at", () => {
      expect(isCrawlJobRecord({ ...minimalCrawlJobRecord, started_at: null, finished_at: null })).toBe(true);
    });

    it("accepts null error_detail", () => {
      expect(isCrawlJobRecord({ ...minimalCrawlJobRecord, error_detail: null })).toBe(true);
    });

    it("rejects unknown status", () => {
      expect(isCrawlJobRecord({ ...minimalCrawlJobRecord, status: "unknown" })).toBe(false);
    });

    it("rejects negative pages_fetched", () => {
      expect(isCrawlJobRecord({ ...minimalCrawlJobRecord, pages_fetched: -1 })).toBe(false);
    });

    it("rejects negative bytes_archived", () => {
      expect(isCrawlJobRecord({ ...minimalCrawlJobRecord, bytes_archived: -1 })).toBe(false);
    });

    it("rejects invalid timestamps", () => {
      expect(isCrawlJobRecord({ ...minimalCrawlJobRecord, created_at: "not-a-date" })).toBe(false);
      expect(isCrawlJobRecord({ ...minimalCrawlJobRecord, started_at: "not-a-date" })).toBe(false);
      expect(isCrawlJobRecord({ ...minimalCrawlJobRecord, finished_at: "not-a-date" })).toBe(false);
    });

    it("accepts unknown keys (additive wire contract)", () => {
      expect(isCrawlJobRecord({ ...minimalCrawlJobRecord, extra_field: "ignored" })).toBe(true);
    });
  });

  describe("CrawlJobListResponse guard", () => {
    it("accepts a valid list response", () => {
      expect(isCrawlJobListResponse(minimalCrawlJobListResponse)).toBe(true);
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

describe("shared-ts PR-06 AI Scout types and guards", () => {
  const minimalCandidate: SourceCandidateRecord = {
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
  };

  const minimalCandidateListResponse: SourceCandidateListResponse = {
    total: 1,
    items: [minimalCandidate],
  };

  const minimalCandidateApproveResponse: CandidateApproveResponse = {
    candidate: minimalCandidate,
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
  };

  const minimalScoutDiscoverResponse: ScoutDiscoverResponse = {
    task_id: "task-001",
    status: "queued",
    tenant_id: "tenant-001",
    detail: null,
  };

  const minimalScoutRunRecord: ScoutRunRecord = {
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
  };

  const minimalScoutRunListResponse: ScoutRunListResponse = {
    total: 1,
    items: [minimalScoutRunRecord],
  };

  describe("DISCOVERED_VIA enum", () => {
    it("contains all expected values", () => {
      expect(DISCOVERED_VIA).toEqual(["query", "link_graph", "seed"]);
    });

    it("guard accepts valid values", () => {
      DISCOVERED_VIA.forEach((value) => {
        expect(isDiscoveredVia(value)).toBe(true);
      });
    });

    it("guard rejects invalid values", () => {
      expect(isDiscoveredVia("unknown")).toBe(false);
      expect(isDiscoveredVia("")).toBe(false);
      expect(isDiscoveredVia(null)).toBe(false);
      expect(isDiscoveredVia(123)).toBe(false);
    });
  });

  describe("isSourceCandidateRecord guard", () => {
    it("accepts a valid candidate", () => {
      expect(isSourceCandidateRecord(minimalCandidate)).toBe(true);
    });

    it("accepts all valid discovered_via values", () => {
      for (const via of DISCOVERED_VIA) {
        const candidate = { ...minimalCandidate, discovered_via: via };
        if (via === "query") {
          candidate.discovery_query = "test query";
        } else {
          candidate.discovery_query = null;
        }
        expect(isSourceCandidateRecord(candidate)).toBe(true);
      }
    });

    it("requires non-null discovery_query when discovered_via is query", () => {
      expect(isSourceCandidateRecord({ ...minimalCandidate, discovered_via: "query", discovery_query: null })).toBe(false);
      expect(isSourceCandidateRecord({ ...minimalCandidate, discovered_via: "query", discovery_query: "" })).toBe(false);
      expect(isSourceCandidateRecord({ ...minimalCandidate, discovered_via: "query", discovery_query: "valid query" })).toBe(true);
    });

    it("accepts null discovery_query for link_graph and seed", () => {
      expect(isSourceCandidateRecord({ ...minimalCandidate, discovered_via: "link_graph", discovery_query: null })).toBe(true);
      expect(isSourceCandidateRecord({ ...minimalCandidate, discovered_via: "seed", discovery_query: null })).toBe(true);
    });

    it("enforces unit intervals [0,1] for scores", () => {
      expect(isSourceCandidateRecord({ ...minimalCandidate, watch_term_hit_rate: 0 })).toBe(true);
      expect(isSourceCandidateRecord({ ...minimalCandidate, watch_term_hit_rate: 1 })).toBe(true);
      expect(isSourceCandidateRecord({ ...minimalCandidate, watch_term_hit_rate: 0.5 })).toBe(true);
      expect(isSourceCandidateRecord({ ...minimalCandidate, watch_term_hit_rate: -0.1 })).toBe(false);
      expect(isSourceCandidateRecord({ ...minimalCandidate, watch_term_hit_rate: 1.1 })).toBe(false);
      expect(isSourceCandidateRecord({ ...minimalCandidate, freshness_score: -0.1 })).toBe(false);
      expect(isSourceCandidateRecord({ ...minimalCandidate, freshness_score: 1.1 })).toBe(false);
      expect(isSourceCandidateRecord({ ...minimalCandidate, link_centrality_score: -0.1 })).toBe(false);
      expect(isSourceCandidateRecord({ ...minimalCandidate, link_centrality_score: 1.1 })).toBe(false);
    });

    it("enforces composite_score in [0,1]", () => {
      expect(isSourceCandidateRecord({ ...minimalCandidate, composite_score: 0 })).toBe(true);
      expect(isSourceCandidateRecord({ ...minimalCandidate, composite_score: 1 })).toBe(true);
      expect(isSourceCandidateRecord({ ...minimalCandidate, composite_score: -0.1 })).toBe(false);
      expect(isSourceCandidateRecord({ ...minimalCandidate, composite_score: 1.1 })).toBe(false);
    });

    it("requires admission_threshold === 0.5", () => {
      expect(isSourceCandidateRecord({ ...minimalCandidate, admission_threshold: 0.5 })).toBe(true);
      expect(isSourceCandidateRecord({ ...minimalCandidate, admission_threshold: 0.6 })).toBe(false);
      expect(isSourceCandidateRecord({ ...minimalCandidate, admission_threshold: 0.4 })).toBe(false);
    });

    it("rejects auto_scrape_eligible: true when composite_score < 0.5", () => {
      expect(isSourceCandidateRecord({ ...minimalCandidate, composite_score: 0.4, auto_scrape_eligible: true })).toBe(false);
      expect(isSourceCandidateRecord({ ...minimalCandidate, composite_score: 0.5, auto_scrape_eligible: true, status: "approved" })).toBe(true);
      expect(isSourceCandidateRecord({ ...minimalCandidate, composite_score: 0.7, auto_scrape_eligible: true, status: "approved" })).toBe(true);
    });

    it("rejects auto_scrape_eligible: true when status !== approved", () => {
      expect(isSourceCandidateRecord({ ...minimalCandidate, composite_score: 0.8, auto_scrape_eligible: true, status: "discovered" })).toBe(false);
      expect(isSourceCandidateRecord({ ...minimalCandidate, composite_score: 0.8, auto_scrape_eligible: true, status: "pending_review" })).toBe(false);
      expect(isSourceCandidateRecord({ ...minimalCandidate, composite_score: 0.8, auto_scrape_eligible: true, status: "rejected" })).toBe(false);
      expect(isSourceCandidateRecord({ ...minimalCandidate, composite_score: 0.8, auto_scrape_eligible: true, status: "quarantined" })).toBe(false);
      expect(isSourceCandidateRecord({ ...minimalCandidate, composite_score: 0.8, auto_scrape_eligible: true, status: "approved" })).toBe(true);
    });

    it("rejects status approved when composite_score < 0.5", () => {
      expect(isSourceCandidateRecord({ ...minimalCandidate, composite_score: 0.4, status: "approved" })).toBe(false);
      expect(isSourceCandidateRecord({ ...minimalCandidate, composite_score: 0.5, status: "approved" })).toBe(true);
    });

    it("requires tor_circuit_isolation_required === true for tor_onion", () => {
      expect(isSourceCandidateRecord({ ...minimalCandidate, network_tier: "tor_onion", tor_circuit_isolation_required: true })).toBe(true);
      expect(isSourceCandidateRecord({ ...minimalCandidate, network_tier: "tor_onion", tor_circuit_isolation_required: false })).toBe(false);
    });

    it("accepts tor_circuit_isolation_required false for non-tor tiers", () => {
      expect(isSourceCandidateRecord({ ...minimalCandidate, network_tier: "clearnet", tor_circuit_isolation_required: false })).toBe(true);
      expect(isSourceCandidateRecord({ ...minimalCandidate, network_tier: "telegram_mtproto", tor_circuit_isolation_required: false })).toBe(true);
      expect(isSourceCandidateRecord({ ...minimalCandidate, network_tier: "local", tor_circuit_isolation_required: false })).toBe(true);
    });

    it("accepts null llm_run_id", () => {
      expect(isSourceCandidateRecord({ ...minimalCandidate, llm_run_id: null })).toBe(true);
    });

    it("rejects invalid timestamp", () => {
      expect(isSourceCandidateRecord({ ...minimalCandidate, discovered_at: "not-a-date" })).toBe(false);
    });

    it("accepts unknown keys (additive wire contract)", () => {
      expect(isSourceCandidateRecord({ ...minimalCandidate, extra_field: "ignored" })).toBe(true);
    });
  });

  describe("isSourceCandidateListResponse guard", () => {
    it("accepts a valid list response", () => {
      expect(isSourceCandidateListResponse(minimalCandidateListResponse)).toBe(true);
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

  describe("isCandidateApproveResponse guard", () => {
    it("accepts a valid approve response", () => {
      expect(isCandidateApproveResponse(minimalCandidateApproveResponse)).toBe(true);
    });

    it("rejects invalid candidate", () => {
      expect(isCandidateApproveResponse({ ...minimalCandidateApproveResponse, candidate: { ...minimalCandidate, composite_score: -1 } })).toBe(false);
    });

    it("rejects invalid source", () => {
      expect(isCandidateApproveResponse({ ...minimalCandidateApproveResponse, source: { ...minimalCandidateApproveResponse.source, composite_score: -1 } })).toBe(false);
    });
  });

  describe("isScoutDiscoverResponse guard", () => {
    it("accepts a valid discover response with task_id", () => {
      expect(isScoutDiscoverResponse(minimalScoutDiscoverResponse)).toBe(true);
    });

    it("accepts a valid discover response with null task_id", () => {
      expect(isScoutDiscoverResponse({ ...minimalScoutDiscoverResponse, task_id: null })).toBe(true);
    });

    it("accepts both status values", () => {
      expect(isScoutDiscoverResponse({ ...minimalScoutDiscoverResponse, status: "queued" })).toBe(true);
      expect(isScoutDiscoverResponse({ ...minimalScoutDiscoverResponse, status: "unavailable" })).toBe(true);
    });

    it("rejects invalid status", () => {
      expect(isScoutDiscoverResponse({ ...minimalScoutDiscoverResponse, status: "running" })).toBe(false);
    });

    it("requires non-empty tenant_id", () => {
      expect(isScoutDiscoverResponse({ ...minimalScoutDiscoverResponse, tenant_id: "" })).toBe(false);
    });

    it("accepts null detail", () => {
      expect(isScoutDiscoverResponse({ ...minimalScoutDiscoverResponse, detail: null })).toBe(true);
      expect(isScoutDiscoverResponse({ ...minimalScoutDiscoverResponse, detail: "some detail" })).toBe(true);
    });
  });

  describe("isScoutRunRecord guard", () => {
    it("accepts a valid run record", () => {
      expect(isScoutRunRecord(minimalScoutRunRecord)).toBe(true);
    });

    it("accepts all valid task types", () => {
      for (const taskType of ["architecture", "discovery", "extraction", "triage", "narrative", "review", "health_probe"] as const) {
        expect(isScoutRunRecord({ ...minimalScoutRunRecord, task_type: taskType })).toBe(true);
      }
    });

    it("accepts all valid providers", () => {
      for (const provider of ["anthropic", "nvidia", "gemini"] as const) {
        expect(isScoutRunRecord({ ...minimalScoutRunRecord, provider })).toBe(true);
      }
    });

    it("accepts all valid efforts", () => {
      for (const effort of ["low", "medium", "high"] as const) {
        expect(isScoutRunRecord({ ...minimalScoutRunRecord, effort })).toBe(true);
      }
    });

    it("accepts null error_detail", () => {
      expect(isScoutRunRecord({ ...minimalScoutRunRecord, error_detail: null })).toBe(true);
      expect(isScoutRunRecord({ ...minimalScoutRunRecord, error_detail: "some error" })).toBe(true);
    });

    it("rejects negative counters", () => {
      expect(isScoutRunRecord({ ...minimalScoutRunRecord, prompt_tokens: -1 })).toBe(false);
      expect(isScoutRunRecord({ ...minimalScoutRunRecord, completion_tokens: -1 })).toBe(false);
      expect(isScoutRunRecord({ ...minimalScoutRunRecord, attempts: -1 })).toBe(false);
      expect(isScoutRunRecord({ ...minimalScoutRunRecord, fallback_depth: -1 })).toBe(false);
    });

    it("rejects negative cost/latency", () => {
      expect(isScoutRunRecord({ ...minimalScoutRunRecord, estimated_cost_usd: -1 })).toBe(false);
      expect(isScoutRunRecord({ ...minimalScoutRunRecord, latency_ms: -1 })).toBe(false);
    });

    it("rejects invalid timestamp", () => {
      expect(isScoutRunRecord({ ...minimalScoutRunRecord, created_at: "not-a-date" })).toBe(false);
    });

    it("accepts unknown keys (additive wire contract)", () => {
      expect(isScoutRunRecord({ ...minimalScoutRunRecord, extra_field: "ignored" })).toBe(true);
    });
  });

  describe("isScoutRunListResponse guard", () => {
    it("accepts a valid list response", () => {
      expect(isScoutRunListResponse(minimalScoutRunListResponse)).toBe(true);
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

const minimalEvidenceSpan = {
  document_id: "evd-001",
  start_char: 10,
  end_char: 50,
  excerpt_sha256: "a".repeat(64),
};

const minimalFinding: ExtractedFindingRecord = {
  id: "fnd-001",
  finding_type: "darkweb_mention",
  title: "Dark Web Mention Found",
  summary: "A mention of the target was found on a dark web forum.",
  severity: "medium",
  risk_score: 55.5,
  risk_breakdown: { mention_count: 3, source_reliability: 0.7 },
  confidence: 0.85,
  entity_id: "ent-001",
  entity_type: "email",
  entity_value: "target@example.com",
  raw_document_id: "doc-001",
  evidence_spans: [minimalEvidenceSpan],
  llm_run_id: "run-001",
  status: "open",
  discovered_at: "2026-01-15T10:00:00+00:00",
  created_at: "2026-01-15T10:00:00+00:00",
};

const minimalRawDocumentSummary: RawDocumentSummary = {
  id: "doc-001",
  source_id: "src-001",
  crawl_job_id: "job-001",
  content_sha256: "a".repeat(64),
  content_type: "text/html",
  byte_size: 1024,
  has_normalized_text: true,
  text_excerpt_preview: "Preview text...",
  finding_count: 2,
  captured_at: "2026-01-15T10:00:00+00:00",
  created_at: "2026-01-15T10:00:00+00:00",
};

const minimalRawDocumentListResponse: RawDocumentListResponse = {
  total: 1,
  items: [minimalRawDocumentSummary],
};

const minimalExtractedFindingListResponse: ExtractedFindingListResponse = {
  total: 1,
  items: [minimalFinding],
};

const minimalRawDocumentDetailResponse: RawDocumentDetailResponse = {
  id: "doc-001",
  source_id: "src-001",
  crawl_job_id: "job-001",
  content_sha256: "a".repeat(64),
  content_type: "text/html",
  byte_size: 1024,
  normalized_text_sha256: "a".repeat(64),
  text_excerpt: "Full text excerpt with mention of target@example.com in the content.",
  metadata_json: { url: "http://example.onion/page", headers: {} },
  captured_at: "2026-01-15T10:00:00+00:00",
  created_at: "2026-01-15T10:00:00+00:00",
  findings: [minimalFinding],
};

const minimalParseTriggerResponse: ParseTriggerResponse = {
  task_id: "task-001",
  document_id: "doc-001",
  status: "queued",
  tenant_id: "tenant-001",
  detail: null,
};

const minimalParserRunRecord: ParserRunRecord = {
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
};

const minimalParserRunListResponse: ParserRunListResponse = {
  total: 1,
  items: [minimalParserRunRecord],
};

describe("shared-ts PR-07 AI Parser & Entity Extraction types and guards", () => {
  describe("isEvidenceSpan (reused from PR-02)", () => {
    it("accepts a half-open span", () => {
      expect(isEvidenceSpan(minimalEvidenceSpan)).toBe(true);
    });

    it("rejects an empty or inverted range, a negative start and a bad hash", () => {
      expect(isEvidenceSpan({ ...minimalEvidenceSpan, end_char: 10 })).toBe(false);
      expect(isEvidenceSpan({ ...minimalEvidenceSpan, start_char: -1 })).toBe(false);
      expect(isEvidenceSpan({ ...minimalEvidenceSpan, start_char: 1.5 })).toBe(false);
      expect(isEvidenceSpan({ ...minimalEvidenceSpan, excerpt_sha256: "A".repeat(64) })).toBe(false);
    });
  });

  describe("isRawDocumentSummary guard", () => {
    it("accepts a valid summary with all fields", () => {
      expect(isRawDocumentSummary(minimalRawDocumentSummary)).toBe(true);
    });

    it("accepts nullable fields as null", () => {
      expect(
        isRawDocumentSummary({
          ...minimalRawDocumentSummary,
          source_id: null,
          crawl_job_id: null,
          text_excerpt_preview: null,
        }),
      ).toBe(true);
    });

    it("rejects non-hex content_sha256", () => {
      expect(isRawDocumentSummary({ ...minimalRawDocumentSummary, content_sha256: "G".repeat(64) })).toBe(false);
      expect(isRawDocumentSummary({ ...minimalRawDocumentSummary, content_sha256: "short" })).toBe(false);
    });

    it("rejects negative byte_size and finding_count", () => {
      expect(isRawDocumentSummary({ ...minimalRawDocumentSummary, byte_size: -1 })).toBe(false);
      expect(isRawDocumentSummary({ ...minimalRawDocumentSummary, finding_count: -1 })).toBe(false);
    });

    it("rejects non-integer byte_size and finding_count", () => {
      expect(isRawDocumentSummary({ ...minimalRawDocumentSummary, byte_size: 100.5 })).toBe(false);
      expect(isRawDocumentSummary({ ...minimalRawDocumentSummary, finding_count: 1.5 })).toBe(false);
    });

    it("rejects invalid timestamps", () => {
      expect(isRawDocumentSummary({ ...minimalRawDocumentSummary, captured_at: "not-a-date" })).toBe(false);
      expect(isRawDocumentSummary({ ...minimalRawDocumentSummary, created_at: "not-a-date" })).toBe(false);
    });

    it("accepts unknown keys (additive wire contract)", () => {
      expect(isRawDocumentSummary({ ...minimalRawDocumentSummary, extra_field: "ignored" })).toBe(true);
    });
  });

  describe("isRawDocumentListResponse guard", () => {
    it("accepts a valid list response", () => {
      expect(isRawDocumentListResponse(minimalRawDocumentListResponse)).toBe(true);
    });

    it("accepts empty list", () => {
      expect(isRawDocumentListResponse({ total: 0, items: [] })).toBe(true);
    });

    it("rejects negative total", () => {
      expect(isRawDocumentListResponse({ total: -1, items: [] })).toBe(false);
    });

    it("rejects non-array items", () => {
      expect(isRawDocumentListResponse({ total: 1, items: "not-array" })).toBe(false);
    });

    it("rejects invalid items", () => {
      expect(isRawDocumentListResponse({ total: 1, items: [{ id: "doc-1" }] })).toBe(false);
    });
  });

  describe("isExtractedFindingRecord guard", () => {
    it("accepts a valid finding with all fields", () => {
      expect(isExtractedFindingRecord(minimalFinding)).toBe(true);
    });

    it("accepts all valid finding types", () => {
      for (const type of ["breach_exposure", "darkweb_mention", "paste_leak", "stealer_log"] as const) {
        expect(isExtractedFindingRecord({ ...minimalFinding, finding_type: type })).toBe(true);
      }
    });

    it("accepts all valid severities", () => {
      for (const severity of ["info", "low", "medium", "high", "critical"] as const) {
        expect(isExtractedFindingRecord({ ...minimalFinding, severity })).toBe(true);
      }
    });

    it("accepts all valid finding statuses", () => {
      for (const status of ["open", "triaged", "resolved", "false_positive"] as const) {
        expect(isExtractedFindingRecord({ ...minimalFinding, status })).toBe(true);
      }
    });

    it("accepts all valid entity types", () => {
      for (const entityType of ["email", "domain", "username", "phone", "ip", "hash", "keyword"] as const) {
        expect(isExtractedFindingRecord({ ...minimalFinding, entity_type: entityType, entity_value: "test" })).toBe(true);
      }
    });

    it("accepts null entity fields", () => {
      expect(
        isExtractedFindingRecord({
          ...minimalFinding,
          entity_id: null,
          entity_type: null,
          entity_value: null,
        }),
      ).toBe(true);
    });

    it("accepts null raw_document_id and llm_run_id", () => {
      expect(
        isExtractedFindingRecord({
          ...minimalFinding,
          raw_document_id: null,
          llm_run_id: null,
        }),
      ).toBe(true);
    });

    it("rejects risk_score outside 0..100", () => {
      expect(isExtractedFindingRecord({ ...minimalFinding, risk_score: -1 })).toBe(false);
      expect(isExtractedFindingRecord({ ...minimalFinding, risk_score: 101 })).toBe(false);
      expect(isExtractedFindingRecord({ ...minimalFinding, risk_score: Number.NaN })).toBe(false);
    });

    it("rejects confidence outside 0..1", () => {
      expect(isExtractedFindingRecord({ ...minimalFinding, confidence: -0.1 })).toBe(false);
      expect(isExtractedFindingRecord({ ...minimalFinding, confidence: 1.1 })).toBe(false);
      expect(isExtractedFindingRecord({ ...minimalFinding, confidence: Number.NaN })).toBe(false);
    });

    it("rejects empty risk_breakdown", () => {
      expect(isExtractedFindingRecord({ ...minimalFinding, risk_breakdown: {} })).toBe(false);
    });

    it("rejects non-object risk_breakdown", () => {
      expect(isExtractedFindingRecord({ ...minimalFinding, risk_breakdown: "not-an-object" })).toBe(false);
      expect(isExtractedFindingRecord({ ...minimalFinding, risk_breakdown: [] })).toBe(false);
    });

    it("rejects empty evidence_spans", () => {
      expect(isExtractedFindingRecord({ ...minimalFinding, evidence_spans: [] })).toBe(false);
    });

    it("rejects invalid evidence spans", () => {
      expect(
        isExtractedFindingRecord({
          ...minimalFinding,
          evidence_spans: [{ ...minimalEvidenceSpan, end_char: 10 }],
        }),
      ).toBe(false);
    });

    it("rejects invalid finding_type", () => {
      expect(isExtractedFindingRecord({ ...minimalFinding, finding_type: "invalid_type" })).toBe(false);
    });

    it("rejects invalid severity", () => {
      expect(isExtractedFindingRecord({ ...minimalFinding, severity: "unknown" })).toBe(false);
    });

    it("rejects invalid finding_status", () => {
      expect(isExtractedFindingRecord({ ...minimalFinding, status: "unknown" })).toBe(false);
    });

    it("rejects invalid entity_type", () => {
      expect(isExtractedFindingRecord({ ...minimalFinding, entity_type: "unknown" as EntityType, entity_value: "test" })).toBe(false);
    });

    it("rejects invalid timestamps", () => {
      expect(isExtractedFindingRecord({ ...minimalFinding, discovered_at: "not-a-date" })).toBe(false);
      expect(isExtractedFindingRecord({ ...minimalFinding, created_at: "not-a-date" })).toBe(false);
    });

    it("accepts unknown keys (additive wire contract)", () => {
      expect(isExtractedFindingRecord({ ...minimalFinding, extra_field: "ignored" })).toBe(true);
    });
  });

  describe("isExtractedFindingListResponse guard", () => {
    it("accepts a valid list response", () => {
      expect(isExtractedFindingListResponse(minimalExtractedFindingListResponse)).toBe(true);
    });

    it("accepts empty list", () => {
      expect(isExtractedFindingListResponse({ total: 0, items: [] })).toBe(true);
    });

    it("rejects negative total", () => {
      expect(isExtractedFindingListResponse({ total: -1, items: [] })).toBe(false);
    });

    it("rejects non-array items", () => {
      expect(isExtractedFindingListResponse({ total: 1, items: "not-array" })).toBe(false);
    });

    it("rejects invalid items", () => {
      expect(isExtractedFindingListResponse({ total: 1, items: [{ id: "fnd-1" }] })).toBe(false);
    });
  });

  describe("isRawDocumentDetailResponse guard", () => {
    it("accepts a valid detail response", () => {
      expect(isRawDocumentDetailResponse(minimalRawDocumentDetailResponse)).toBe(true);
    });

    it("accepts nullable fields as null", () => {
      expect(
        isRawDocumentDetailResponse({
          ...minimalRawDocumentDetailResponse,
          source_id: null,
          crawl_job_id: null,
          normalized_text_sha256: null,
          text_excerpt: null,
        }),
      ).toBe(true);
    });

    it("rejects non-hex content_sha256", () => {
      expect(isRawDocumentDetailResponse({ ...minimalRawDocumentDetailResponse, content_sha256: "G".repeat(64) })).toBe(false);
    });

    it("rejects negative byte_size", () => {
      expect(isRawDocumentDetailResponse({ ...minimalRawDocumentDetailResponse, byte_size: -1 })).toBe(false);
    });

    it("rejects non-object metadata_json", () => {
      expect(isRawDocumentDetailResponse({ ...minimalRawDocumentDetailResponse, metadata_json: "not-an-object" })).toBe(false);
      expect(isRawDocumentDetailResponse({ ...minimalRawDocumentDetailResponse, metadata_json: [] })).toBe(false);
    });

    it("rejects invalid timestamps", () => {
      expect(isRawDocumentDetailResponse({ ...minimalRawDocumentDetailResponse, captured_at: "not-a-date" })).toBe(false);
      expect(isRawDocumentDetailResponse({ ...minimalRawDocumentDetailResponse, created_at: "not-a-date" })).toBe(false);
    });

    it("rejects invalid findings array", () => {
      expect(isRawDocumentDetailResponse({ ...minimalRawDocumentDetailResponse, findings: "not-an-array" })).toBe(false);
      expect(isRawDocumentDetailResponse({ ...minimalRawDocumentDetailResponse, findings: [{ id: "fnd-1" }] })).toBe(false);
    });

    it("accepts unknown keys (additive wire contract)", () => {
      expect(isRawDocumentDetailResponse({ ...minimalRawDocumentDetailResponse, extra_field: "ignored" })).toBe(true);
    });
  });

  describe("isParseTriggerResponse guard", () => {
    it("accepts a valid queued response", () => {
      expect(isParseTriggerResponse(minimalParseTriggerResponse)).toBe(true);
    });

    it("accepts unavailable status with null task_id", () => {
      expect(
        isParseTriggerResponse({
          ...minimalParseTriggerResponse,
          status: "unavailable",
          task_id: null,
        }),
      ).toBe(true);
    });

    it("accepts non-null detail", () => {
      expect(isParseTriggerResponse({ ...minimalParseTriggerResponse, detail: "service busy" })).toBe(true);
    });

    it("rejects invalid status", () => {
      expect(isParseTriggerResponse({ ...minimalParseTriggerResponse, status: "running" })).toBe(false);
    });

    it("rejects empty document_id", () => {
      expect(isParseTriggerResponse({ ...minimalParseTriggerResponse, document_id: "" })).toBe(false);
    });

    it("rejects empty tenant_id", () => {
      expect(isParseTriggerResponse({ ...minimalParseTriggerResponse, tenant_id: "" })).toBe(false);
    });

    it("accepts unknown keys (additive wire contract)", () => {
      expect(isParseTriggerResponse({ ...minimalParseTriggerResponse, extra_field: "ignored" })).toBe(true);
    });
  });

  describe("isParserRunRecord guard", () => {
    it("accepts a valid extraction run record", () => {
      expect(isParserRunRecord(minimalParserRunRecord)).toBe(true);
    });

    it("accepts all valid task types", () => {
      for (const taskType of ["architecture", "discovery", "extraction", "triage", "narrative", "review", "health_probe"] as const) {
        expect(isParserRunRecord({ ...minimalParserRunRecord, task_type: taskType })).toBe(true);
      }
    });

    it("accepts all valid providers", () => {
      for (const provider of ["anthropic", "nvidia", "gemini"] as const) {
        expect(isParserRunRecord({ ...minimalParserRunRecord, provider })).toBe(true);
      }
    });

    it("accepts all valid efforts", () => {
      for (const effort of ["low", "medium", "high"] as const) {
        expect(isParserRunRecord({ ...minimalParserRunRecord, effort })).toBe(true);
      }
    });

    it("accepts all valid roles", () => {
      for (const role of ["architect", "scout", "implementer_core", "implementer_surface", "corpus_analyst", "verifier", "reviewer", "redteamer"] as const) {
        expect(isParserRunRecord({ ...minimalParserRunRecord, role })).toBe(true);
      }
    });

    it("accepts null error_detail", () => {
      expect(isParserRunRecord({ ...minimalParserRunRecord, error_detail: null })).toBe(true);
      expect(isParserRunRecord({ ...minimalParserRunRecord, error_detail: "some error" })).toBe(true);
    });

    it("rejects negative counters", () => {
      expect(isParserRunRecord({ ...minimalParserRunRecord, prompt_tokens: -1 })).toBe(false);
      expect(isParserRunRecord({ ...minimalParserRunRecord, completion_tokens: -1 })).toBe(false);
      expect(isParserRunRecord({ ...minimalParserRunRecord, attempts: -1 })).toBe(false);
      expect(isParserRunRecord({ ...minimalParserRunRecord, fallback_depth: -1 })).toBe(false);
    });

    it("rejects negative cost/latency", () => {
      expect(isParserRunRecord({ ...minimalParserRunRecord, estimated_cost_usd: -1 })).toBe(false);
      expect(isParserRunRecord({ ...minimalParserRunRecord, latency_ms: -1 })).toBe(false);
    });

    it("rejects invalid timestamp", () => {
      expect(isParserRunRecord({ ...minimalParserRunRecord, created_at: "not-a-date" })).toBe(false);
    });

    it("accepts unknown keys (additive wire contract)", () => {
      expect(isParserRunRecord({ ...minimalParserRunRecord, extra_field: "ignored" })).toBe(true);
    });
  });

  describe("isParserRunListResponse guard", () => {
    it("accepts a valid list response", () => {
      expect(isParserRunListResponse(minimalParserRunListResponse)).toBe(true);
    });

    it("accepts empty list", () => {
      expect(isParserRunListResponse({ total: 0, items: [] })).toBe(true);
    });

    it("rejects negative total", () => {
      expect(isParserRunListResponse({ total: -1, items: [] })).toBe(false);
    });

    it("rejects non-array items", () => {
      expect(isParserRunListResponse({ total: 1, items: "not-array" })).toBe(false);
    });

    it("rejects invalid items", () => {
      expect(isParserRunListResponse({ total: 1, items: [{ id: "run-1" }] })).toBe(false);
    });
  });
});
