import {
  ALERT_RULE_TYPES,
  CRAWL_JOB_STATUSES,
  DEFAULT_MINIO_BUCKETS,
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
  isCrawlJobStatus,
  isDependencyCheck,
  isEntityType,
  isEvidenceSpan,
  isFindingStatus,
  isFindingType,
  isHealthLiveResponse,
  isHealthReadyResponse,
  isLLMProvidersResponse,
  isLLMRunRecord,
  isNetworkTier,
  isNotificationChannel,
  isNotificationStatus,
  isProviderLookupState,
  isProviderLookupStatus,
  isPwnedPasswordResponse,
  isRiskLabel,
  isSchemaStatusResponse,
  isSeverity,
  isSourceType,
  isStealerExposure,
  isSystemStatusResponse,
  isTorHealthState,
  isTorHealthStatus,
  isUserRole,
  isWatchType,
  isWatchlistItem,
  type BreachHit,
  type BreachListResponse,
  type BreachLookupResponse,
  type ProviderLookupStatus,
  type PwnedPasswordResponse,
  type RiskLabel,
  type StealerExposure,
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
