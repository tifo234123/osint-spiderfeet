import type { SystemStatusResponse } from "@sentinelforge/shared-ts";

// Fake model ids only: real ids never appear in source or fixtures.
export function systemStatus(overrides: Partial<SystemStatusResponse> = {}): SystemStatusResponse {
  return {
    service: "api",
    version: "0.1.0",
    environment: "development",
    status: "ok",
    checks: {
      postgres: { status: "ok", latency_ms: 1.4, detail: null },
      redis: { status: "ok", latency_ms: 0.6, detail: null },
      minio: { status: "ok", latency_ms: 3.2, detail: null },
      worker: { status: "ok", latency_ms: 41.3, detail: "1 worker replied" },
    },
    llm: {
      fallback_chain: ["anthropic", "nvidia", "gemini"],
      monthly_cost_cap_usd: 250,
      providers: [
        {
          provider: "anthropic",
          configured: true,
          roles: ["architect", "implementer_core"],
          models: ["test-model-a", "test-model-b"],
        },
        {
          provider: "nvidia",
          configured: true,
          roles: ["corpus_analyst"],
          models: ["test-model-c"],
        },
        { provider: "gemini", configured: false, roles: ["scout"], models: ["test-model-d"] },
      ],
    },
    timestamp: "2026-11-27T13:45:02.118204+00:00",
    ...overrides,
  };
}
