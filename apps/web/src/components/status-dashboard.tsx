"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import type { SchemaStatusResponse, SystemStatusResponse } from "@sentinelforge/shared-ts";
import {
  buildProviderMatrix,
  deriveStackState,
  describeFailure,
  formatAge,
  stackTone,
  summarizeChecks,
  type StatusEnvelope,
  type UpstreamEnvelope,
  type UpstreamFailure,
} from "@/lib/status";
import type { SchemaEnvelope } from "@/lib/schema";
import { DataModelPanel } from "./data-model-panel";
import { TorPanel } from "./tor-panel";
import { Panel, SignalDot, SignalPill } from "./signal";

const AUTO_REFRESH_MS = 15_000;

// Each proxy is loaded on its own so a failing schema probe never hides the status panels.
async function loadEnvelope<T>(
  url: string,
  signal: AbortSignal,
): Promise<UpstreamEnvelope<T> | null> {
  try {
    const response = await fetch(url, { cache: "no-store", signal });
    return (await response.json()) as UpstreamEnvelope<T>;
  } catch (error) {
    if (signal.aborted) return null;
    return {
      ok: false,
      error: {
        kind: "unreachable",
        message: error instanceof Error ? `web proxy failed: ${error.name}` : "web proxy failed",
      },
      fetched_at: new Date().toISOString(),
    };
  }
}

const STATE_LABEL = {
  operational: "operational",
  degraded: "degraded",
  unreachable: "api unreachable",
} as const;

export function StatusDashboard() {
  const [envelope, setEnvelope] = useState<StatusEnvelope | null>(null);
  const [schema, setSchema] = useState<SchemaEnvelope | null>(null);
  const [loading, setLoading] = useState(false);
  const [auto, setAuto] = useState(true);
  const [now, setNow] = useState(() => new Date());
  const inFlight = useRef<AbortController | null>(null);

  const refresh = useCallback(async () => {
    inFlight.current?.abort();
    const controller = new AbortController();
    inFlight.current = controller;
    setLoading(true);
    try {
      const [status, schemaStatus] = await Promise.all([
        loadEnvelope<SystemStatusResponse>("/api/status", controller.signal),
        loadEnvelope<SchemaStatusResponse>("/api/schema", controller.signal),
      ]);
      if (controller.signal.aborted) return;
      if (status) setEnvelope(status);
      if (schemaStatus) setSchema(schemaStatus);
    } finally {
      if (inFlight.current === controller) {
        inFlight.current = null;
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void refresh();
    return () => inFlight.current?.abort();
  }, [refresh]);

  useEffect(() => {
    if (!auto) return;
    const id = window.setInterval(() => void refresh(), AUTO_REFRESH_MS);
    return () => window.clearInterval(id);
  }, [auto, refresh]);

  useEffect(() => {
    const id = window.setInterval(() => setNow(new Date()), 1000);
    return () => window.clearInterval(id);
  }, []);

  const state = deriveStackState(envelope);
  const lastGood = envelope?.ok ? envelope.data : null;

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-4 px-4 py-6 md:px-8 md:py-8">
      <header className="flex flex-col gap-4 border-b border-line pb-5">
        {/* Quick Breach Search Bar */}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const formData = new FormData(e.currentTarget);
            const q = formData.get("q")?.toString().trim();
            if (q) window.location.href = `/modules/search?q=${encodeURIComponent(q)}&autorun=1`;
          }}
          className="flex gap-2"
        >
          <label htmlFor="quick-breach-search" className="sr-only">
            Quick breach search
          </label>
          <input
            id="quick-breach-search"
            name="q"
            type="search"
            placeholder="Quick breach search — email or domain…"
            className="flex-1 border border-line bg-panel px-3 py-2 text-ink placeholder:text-ink-faint focus:border-signal-ok focus:outline-none focus:ring-1 focus:ring-signal-ok transition-colors"
          />
          <button
            type="submit"
            className="border border-line-strong bg-panel-raised px-4 py-2 text-ink text-[13px] font-medium transition-colors hover:border-signal-ok/60"
          >
            Search
          </button>
        </form>

        <div className="flex flex-wrap items-end justify-between gap-4">
          <div className="flex flex-col gap-2">
            <p className="telemetry text-[11px] text-ink-faint">OVR · system & stack telemetry</p>
            <div className="flex flex-wrap items-center gap-3">
              <h1 className="text-xl font-semibold tracking-tight">Overview</h1>
              {state ? (
                <SignalPill tone={stackTone(state)}>{STATE_LABEL[state]}</SignalPill>
              ) : (
                <SignalPill tone="idle">probing…</SignalPill>
              )}
            </div>
            {lastGood ? <ServiceLine data={lastGood} /> : null}
          </div>

          <div className="flex items-center gap-3">
            <span className="telemetry text-[11px] text-ink-faint" aria-live="polite">
              {envelope ? `updated ${formatAge(envelope.fetched_at, now)}` : "awaiting first probe"}
            </span>
            <label className="telemetry flex cursor-pointer select-none items-center gap-2 border border-line px-2.5 py-1.5 text-[11px] text-ink-muted hover:border-line-strong">
              <input
                type="checkbox"
                checked={auto}
                onChange={(event) => setAuto(event.target.checked)}
                className="size-3 accent-signal-ok"
              />
              auto {AUTO_REFRESH_MS / 1000}s
            </label>
            <button
              type="button"
              onClick={() => void refresh()}
              disabled={loading}
              className="telemetry border border-line-strong bg-panel-raised px-3 py-1.5 text-[11px] text-ink transition-colors hover:border-signal-ok/60 disabled:cursor-wait disabled:opacity-60"
            >
              {loading ? "refreshing…" : "refresh"}
            </button>
          </div>
        </div>
      </header>

      {envelope && !envelope.ok ? <FailureNotice failure={envelope.error} /> : null}

      {lastGood ? (
        <>
          <DependencyGrid data={lastGood} />
          <ProviderMatrixPanel data={lastGood} />
        </>
      ) : envelope === null ? (
        <SkeletonGrid />
      ) : null}

      <DataModelPanel envelope={schema} />
      <TorPanel />
    </div>
  );
}

function ServiceLine({ data }: { data: SystemStatusResponse }) {
  return (
    <dl className="telemetry flex flex-wrap gap-x-5 gap-y-1 text-[11px] text-ink-muted">
      <Field label="service" value={data.service} />
      <Field label="version" value={data.version} />
      <Field label="env" value={data.environment} />
      <Field label="reported" value={new Date(data.timestamp).toISOString().replace(".000", "")} />
    </dl>
  );
}

function Field({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex gap-1.5">
      <dt className="text-ink-faint">{label}</dt>
      <dd className="text-ink">{value}</dd>
    </div>
  );
}

function FailureNotice({ failure }: { failure: UpstreamFailure }) {
  const diagnostic = describeFailure(failure);
  return (
    <section role="alert" className="border border-signal-down/40 bg-signal-down/5 px-4 py-3">
      <div className="flex items-center gap-2">
        <SignalDot tone="down" />
        <h2 className="text-[13px] font-medium text-signal-down">{diagnostic.title}</h2>
      </div>
      <p className="mt-1.5 text-[13px] text-ink-muted">{diagnostic.hint}</p>
      <p className="telemetry mt-2 text-[11px] text-ink-faint">
        {failure.kind} · {failure.message}
      </p>
    </section>
  );
}

function DependencyGrid({ data }: { data: SystemStatusResponse }) {
  const summary = summarizeChecks(data.checks);
  return (
    <Panel
      title="Dependency health"
      meta={`${summary.ok}/${summary.rows.length} ok${summary.error ? ` · ${summary.error} error` : ""}`}
    >
      <div className="grid gap-px bg-line sm:grid-cols-2 lg:grid-cols-4">
        {summary.rows.map((row) => (
          <article key={row.name} className="flex flex-col gap-3 bg-panel px-4 py-3.5">
            <div className="flex items-center justify-between">
              <h3 className="telemetry text-[12px] text-ink">{row.name}</h3>
              <SignalPill tone={row.tone}>{row.check.status}</SignalPill>
            </div>
            <p className="telemetry text-2xl font-medium text-ink">{row.latency}</p>
            <p
              className={`telemetry min-h-4 break-words text-[11px] ${
                row.detail ? "text-ink-muted" : "text-ink-faint"
              }`}
            >
              {row.detail ?? "no detail reported"}
            </p>
          </article>
        ))}
        {summary.missingCore.map((name) => (
          <article key={name} className="flex flex-col gap-3 bg-panel px-4 py-3.5">
            <div className="flex items-center justify-between">
              <h3 className="telemetry text-[12px] text-ink-muted">{name}</h3>
              <SignalPill tone="idle">not reported</SignalPill>
            </div>
            <p className="telemetry text-2xl font-medium text-ink-faint">—</p>
            <p className="telemetry text-[11px] text-ink-faint">
              the api did not include this check
            </p>
          </article>
        ))}
      </div>
    </Panel>
  );
}

function ProviderMatrixPanel({ data }: { data: SystemStatusResponse }) {
  const matrix = buildProviderMatrix(data.llm);
  return (
    <Panel
      title="LLM router & provider matrix"
      meta={`${matrix.configuredCount}/${matrix.rows.length} configured · cap ${matrix.costCap}`}
    >
      <div className="flex flex-col gap-4 p-4">
        <div className="flex flex-col gap-2">
          <p className="telemetry text-[11px] text-ink-faint">fallback chain</p>
          {matrix.chain.length === 0 ? (
            <p className="telemetry text-[12px] text-signal-warn">
              empty — no provider will be tried
            </p>
          ) : (
            <ol className="telemetry flex flex-wrap items-center gap-2 text-[12px]">
              {matrix.chain.map((entry, index) => (
                <li key={entry.provider} className="flex items-center gap-2">
                  {index > 0 ? <span className="text-ink-faint">→</span> : null}
                  <span
                    className={`flex items-center gap-1.5 border px-2 py-1 ${
                      entry.configured
                        ? "border-line-strong text-ink"
                        : "border-line text-ink-faint line-through"
                    }`}
                  >
                    <span className="text-ink-faint">{index + 1}</span>
                    {entry.provider}
                  </span>
                </li>
              ))}
            </ol>
          )}
          <p className="telemetry text-[11px] text-ink-muted">
            {matrix.firstUsable
              ? `first usable provider: ${matrix.firstUsable}`
              : "no provider in the chain has credentials — AI tasks will fail"}
          </p>
        </div>

        {matrix.rolesOnUnconfigured.length > 0 ? (
          <p className="telemetry border border-signal-warn/30 bg-signal-warn/5 px-3 py-2 text-[11px] text-signal-warn">
            roles bound to an unconfigured provider: {matrix.rolesOnUnconfigured.join(", ")}
          </p>
        ) : null}

        <div className="grid gap-px border border-line bg-line md:grid-cols-3">
          {matrix.rows.map((row) => (
            <article key={row.provider} className="flex flex-col gap-3 bg-panel px-4 py-3.5">
              <div className="flex items-center justify-between gap-2">
                <h3 className="telemetry text-[13px] text-ink">{row.provider}</h3>
                <SignalPill tone={row.configured ? "ok" : "warn"}>
                  {row.configured ? "configured" : "unconfigured"}
                </SignalPill>
              </div>
              <p className="telemetry text-[11px] text-ink-faint">
                {row.chainPosition
                  ? `chain position ${row.chainPosition}`
                  : "not in fallback chain"}
              </p>
              <TagList label="roles" values={row.roles} empty="no role bound" />
              <TagList label="models" values={row.models} empty="none set in env" />
            </article>
          ))}
        </div>
        <p className="telemetry text-[11px] text-ink-faint">
          Credentials are reported only as configured / unconfigured. Model ids come from env.
        </p>
      </div>
    </Panel>
  );
}

function TagList({ label, values, empty }: { label: string; values: string[]; empty: string }) {
  return (
    <div className="flex flex-col gap-1.5">
      <p className="telemetry text-[10px] text-ink-faint">{label}</p>
      {values.length === 0 ? (
        <p className="telemetry text-[11px] text-ink-faint">{empty}</p>
      ) : (
        <ul className="flex flex-wrap gap-1">
          {values.map((value) => (
            <li
              key={value}
              className="telemetry border border-line bg-void px-1.5 py-0.5 text-[11px] text-ink-muted"
            >
              {value}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function SkeletonGrid() {
  return (
    <div
      aria-hidden
      className="grid gap-px border border-line bg-line sm:grid-cols-2 lg:grid-cols-4"
    >
      {["postgres", "redis", "minio", "worker"].map((name) => (
        <div key={name} className="flex flex-col gap-3 bg-panel px-4 py-3.5">
          <span className="telemetry text-[12px] text-ink-faint">{name}</span>
          <span className="h-7 w-20 animate-pulse bg-panel-raised" />
          <span className="h-3 w-32 animate-pulse bg-panel-raised" />
        </div>
      ))}
    </div>
  );
}