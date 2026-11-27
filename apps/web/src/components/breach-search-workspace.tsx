"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { Panel, SignalDot, SignalPill } from "@/components/signal";
import type {
  BreachEventSummary,
  BreachHit,
  BreachListResponse,
  BreachLookupResponse,
  BreachSourceProvider,
  FindingType,
  PwnedPasswordResponse,
  ProviderLookupState,
  ProviderLookupStatus,
} from "@sentinelforge/shared-ts";

const PROVIDER_LABELS: Record<BreachSourceProvider, string> = {
  hibp: "Have I Been Pwned",
  xposedornot: "XposedOrNot",
  leakcheck: "LeakCheck",
  hudsonrock: "Hudson Rock",
  local_corpus: "Local Corpus",
  darkweb: "Dark Web",
};

const PROVIDER_STATE_TONES: Record<ProviderLookupState, "ok" | "warn" | "down" | "idle"> = {
  ok: "ok",
  not_found: "ok",
  unconfigured: "idle",
  rate_limited: "warn",
  timeout: "down",
  error: "down",
  skipped: "idle",
};

const RISK_LABEL_TONES: Record<string, "ok" | "warn" | "down" | "idle"> = {
  None: "ok",
  Low: "ok",
  Medium: "warn",
  High: "down",
  Critical: "down",
};

const FINDING_TYPE_LABELS: Record<FindingType, string> = {
  breach_exposure: "Breach Exposure",
  darkweb_mention: "Dark Web Mention",
  paste_leak: "Paste Leak",
  stealer_log: "Stealer Log",
};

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

function formatDate(dateStr: string | null): string {
  if (!dateStr) return "Unknown date";
  try {
    return new Date(dateStr).toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric" });
  } catch {
    return dateStr;
  }
}

function formatNumber(num: number): string {
  return num.toLocaleString();
}

function sha1Hex(data: ArrayBuffer): string {
  return Array.from(new Uint8Array(data))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
}

async function hashPassword(password: string): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(password);
  const hashBuffer = await crypto.subtle.digest("SHA-1", data);
  return sha1Hex(hashBuffer);
}

interface BreachSearchWorkspaceProps {
  initialQuery?: string;
  autorun?: boolean;
}

export function BreachSearchWorkspace({ initialQuery = "", autorun = false }: BreachSearchWorkspaceProps) {
  const [query, setQuery] = useState(initialQuery);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<BreachLookupResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<BreachEventSummary[]>([]);
  const [historyLoading, setHistoryLoading] = useState(true);
  const [activeTab, setActiveTab] = useState<"lookup" | "password" | "history">("lookup");
  const [passwordCheck, setPasswordCheck] = useState<PwnedPasswordResponse | null>(null);
  const [passwordLoading, setPasswordLoading] = useState(false);
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [selectedDataClasses, setSelectedDataClasses] = useState<string[]>([]);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const passwordInputRef = useRef<HTMLInputElement>(null) as React.RefObject<HTMLInputElement>;

  const loadHistory = useCallback(async () => {
    setHistoryLoading(true);
    try {
      const response = await fetch("/api/breaches", { cache: "no-store" });
      if (response.ok) {
        const body = (await response.json()) as
          | { ok: true; data: BreachListResponse }
          | BreachListResponse;
        const data = "ok" in body ? body.data : body;
        setHistory(data.items);
      }
    } catch {
      // Silently fail history load
    } finally {
      setHistoryLoading(false);
    }
  }, []);

  const handleSearch = useCallback(
    async (searchQuery: string) => {
      setQuery(searchQuery);
      setLoading(true);
      setError(null);
      setResult(null);

      try {
        const response = await fetch("/api/breaches/lookup", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ query: searchQuery }),
        });
        const body = (await response.json()) as
          | { ok: true; data: BreachLookupResponse }
          | { ok: false; error: { message?: string } }
          | (BreachLookupResponse & { error?: string });
        if (!response.ok || ("ok" in body && !body.ok)) {
          const message =
            "ok" in body && !body.ok
              ? body.error?.message
              : "error" in body && typeof body.error === "string"
                ? body.error
                : undefined;
          throw new Error(message ?? "lookup failed");
        }
        const data = "ok" in body ? body.data : body;
        setResult(data);
        if (data.persisted) {
          void loadHistory();
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : "lookup failed");
      } finally {
        setLoading(false);
      }
    },
    [loadHistory],
  );

  const handlePasswordCheck = useCallback(async (password: string) => {
    setPasswordLoading(true);
    setPasswordError(null);
    setPasswordCheck(null);

    try {
      const fullHash = await hashPassword(password);
      const sha1Prefix = fullHash.slice(0, 5);
      const sha1Suffix = fullHash.slice(5);

      // True end-to-end k-anonymity: send ONLY the 5-char prefix; match suffix locally in browser.
      const response = await fetch(
        `/api/breaches/pwned-password?prefix=${encodeURIComponent(sha1Prefix)}`,
        { method: "GET" },
      );
      const body = (await response.json()) as
        | { ok: true; data: { checked_prefix: string; suffix_counts: Record<string, number> } }
        | { ok: false; error: { message?: string } };
      if (!response.ok || !body.ok) {
        const message = !body.ok ? body.error?.message : undefined;
        throw new Error(message ?? "check failed");
      }
      const count = body.data.suffix_counts[sha1Suffix] ?? 0;
      setPasswordCheck({
        pwned: count > 0,
        count,
        checked_prefix: body.data.checked_prefix,
      });
    } catch (err) {
      setPasswordError(err instanceof Error ? err.message : "check failed");
    } finally {
      setPasswordLoading(false);
    }
  }, []);

  const handleSubmit = (event: React.FormEvent) => {
    event.preventDefault();
    if (query.trim()) {
      handleSearch(query.trim());
    }
  };

  useEffect(() => {
    if (autorun && initialQuery) {
      handleSearch(initialQuery);
    }
  }, [autorun, initialQuery, handleSearch]);

  useEffect(() => {
    if (searchInputRef.current) {
      searchInputRef.current.focus();
    }
  }, []);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  const filteredBreaches = result?.breaches.filter((breach) => {
    if (selectedDataClasses.length === 0) return true;
    return breach.data_classes.some((dc) => selectedDataClasses.includes(dc));
  }) ?? [];

  const allDataClasses = result
    ? Array.from(new Set(result.breaches.flatMap((b) => b.data_classes))).sort()
    : [];

  const providerCards = result?.providers ?? [];

  return (
    <div className="flex flex-col gap-4">
      {/* Search Bar */}
      <form onSubmit={handleSubmit} className="flex gap-2">
        <label htmlFor="breach-search" className="sr-only">
          Email or domain to search
        </label>
        <input
          ref={searchInputRef}
          id="breach-search"
          type="text"
          placeholder="Enter email or domain…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          className="flex-1 border border-line bg-panel px-3 py-2 text-ink placeholder:text-ink-faint focus:border-signal-ok focus:outline-none focus:ring-1 focus:ring-signal-ok transition-colors"
          disabled={loading}
        />
        <button
          type="submit"
          disabled={loading || !query.trim()}
          className="border border-line-strong bg-panel-raised px-4 py-2 text-ink text-[13px] font-medium transition-colors hover:border-signal-ok/60 disabled:cursor-wait disabled:opacity-50"
        >
          {loading ? "Searching…" : "Search"}
        </button>
      </form>

      {error && (
        <div role="alert" className="border border-signal-down/40 bg-signal-down/5 px-4 py-3">
          <div className="flex items-center gap-2">
            <SignalDot tone="down" />
            <span className="text-[13px] font-medium text-signal-down">Search failed</span>
          </div>
          <p className="mt-1 text-[13px] text-ink-muted">{error}</p>
        </div>
      )}

      {/* Tabs */}
      <div className="flex border-b border-line">
        {[
          { id: "lookup", label: "Breach Lookup" },
          { id: "password", label: "Pwned Password" },
          { id: "history", label: "History" },
        ].map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setActiveTab(tab.id as typeof activeTab)}
            className={`flex-1 px-4 py-2 text-[13px] font-medium border-b-2 transition-colors ${
              activeTab === tab.id
                ? "border-signal-ok text-ink"
                : "border-transparent text-ink-muted hover:text-ink"
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* Tab Content */}
      {activeTab === "lookup" && result && (
        <>
          {/* Verdict Banner */}
          <VerdictBanner result={result} />

          {/* Risk Score & Breakdown */}
          <RiskScorePanel result={result} />

          {/* Infostealer Alert */}
          {result.stealer_count > 0 && <InfostealerAlert result={result} />}

          {/* Provider Breakdown */}
          {providerCards.length > 0 && (
            <ProviderBreakdown
              providers={providerCards}
              checkedAt={result.checked_at}
              persisted={result.persisted}
            />
          )}

          {/* Exposed Data Classes Filter */}
          {allDataClasses.length > 0 && (
            <DataClassFilter
              classes={allDataClasses}
              selected={selectedDataClasses}
              onChange={setSelectedDataClasses}
            />
          )}

          {/* Breach Timeline */}
          <BreachTimeline breaches={filteredBreaches} />
        </>
      )}

      {activeTab === "password" && (
        <PasswordCheckerPanel
          onCheck={handlePasswordCheck}
          loading={passwordLoading}
          result={passwordCheck}
          error={passwordError}
          inputRef={passwordInputRef}
        />
      )}

      {activeTab === "history" && (
        <HistoryPanel history={history} loading={historyLoading} onRefresh={loadHistory} />
      )}

      {activeTab === "lookup" && !result && !loading && !error && (
        <div className="flex flex-col items-center justify-center py-12 text-center">
          <span className="text-ink-faint" style={{ width: 48, height: 48, display: "inline-block" }}>
            <SignalDot tone="idle" />
          </span>
          <p className="mt-4 text-ink-muted">Enter an email or domain to begin</p>
          <p className="telemetry text-[11px] text-ink-faint mt-1">
            Queries are proxied through the API — your input never leaves this session.
          </p>
        </div>
      )}
    </div>
  );
}

// Sub-components

function VerdictBanner({ result }: { result: BreachLookupResponse }) {
  if (result.breached) {
    return (
      <section role="alert" className="border border-signal-down/30 bg-signal-down/5 px-4 py-4">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div className="flex items-center gap-3">
            <span style={{ width: 24, height: 24, display: "inline-block" }}>
              <SignalDot tone="down" />
            </span>
            <div>
              <h2 className="text-lg font-semibold text-signal-down">
                Oh no — pwned!
              </h2>
              <p className="text-[13px] text-ink-muted">
                {result.query_type === "email" ? result.query : `Domain: ${result.query}`}{" "}
                appears in {result.breach_count} breach{result.breach_count !== 1 ? "es" : ""}.
              </p>
            </div>
          </div>
          <SignalPill tone="down">EXPOSED IN {result.breach_count} BREACHES</SignalPill>
        </div>
      </section>
    );
  }
  return (
    <section className="border border-signal-ok/30 bg-signal-ok/5 px-4 py-4">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div className="flex items-center gap-3">
          <span style={{ width: 24, height: 24, display: "inline-block" }}>
            <SignalDot tone="ok" />
          </span>
          <div>
            <h2 className="text-lg font-semibold text-signal-ok">Good news — no known breaches</h2>
            <p className="text-[13px] text-ink-muted">
              {result.query_type === "email" ? result.query : `Domain: ${result.query}`} was not found in any
              monitored breach corpus.
            </p>
          </div>
        </div>
        <SignalPill tone="ok">NO KNOWN BREACHES FOUND</SignalPill>
      </div>
    </section>
  );
}

function RiskScorePanel({ result }: { result: BreachLookupResponse }) {
  const tone = RISK_LABEL_TONES[result.risk_label] ?? "idle";
  return (
    <Panel title="Risk Assessment" meta={`Score: ${result.risk_score}/100`}>
      <div className="flex flex-col sm:flex-row sm:items-center gap-6 p-4">
        <div className="flex flex-col items-center gap-2">
          <SignalPill tone={tone}>{result.risk_label}</SignalPill>
          <p className="telemetry text-[11px] text-ink-faint">Derived from breach count, sensitivity, and data classes</p>
        </div>
        <div className="flex-1 flex flex-col gap-2">
          <div className="h-3 bg-line rounded-full overflow-hidden">
            <div
              className="h-full rounded-full transition-all"
              style={{
                width: `${result.risk_score}%`,
                backgroundColor:
                  result.risk_score >= 80
                    ? "var(--color-signal-down)"
                    : result.risk_score >= 50
                    ? "var(--color-signal-warn)"
                    : result.risk_score >= 20
                    ? "var(--color-signal-ok)"
                    : "var(--color-ink-faint)",
              }}
            />
          </div>
          <div className="flex flex-wrap gap-1.5">
            {Object.entries(result.risk_breakdown).map(([key, value]) => (
              <span
                key={key}
                className="telemetry border border-line bg-void px-2 py-0.5 text-[11px] text-ink-muted"
              >
                {key}: {value}
              </span>
            ))}
          </div>
        </div>
      </div>
    </Panel>
  );
}

function InfostealerAlert({ result }: { result: BreachLookupResponse }) {
  return (
    <Panel title="Infostealer Exposure Alert" meta={`${result.stealer_count} log${result.stealer_count !== 1 ? "s" : ""} found`}>
      <div className="border border-signal-warn/30 bg-signal-warn/5 px-4 py-3">
        <p className="text-[13px] text-signal-warn font-medium mb-3">
          {result.stealer_count} infostealer log{result.stealer_count !== 1 ? "s" : ""} containing this identity were found.
        </p>
        <div className="grid gap-3 sm:grid-cols-2">
          {result.stealers.map((stealer, index) => (
            <article key={index} className="bg-panel px-3 py-2.5 rounded">
              <dl className="grid gap-1.5 sm:grid-cols-2 telemetry text-[12px]">
                <dt className="text-ink-faint">Compromised</dt>
                <dd className="text-ink">{formatDate(stealer.date_compromised)}</dd>
                <dt className="text-ink-faint">OS</dt>
                <dd className="text-ink">{stealer.operating_system ?? "Unknown"}</dd>
                <dt className="text-ink-faint">Computer</dt>
                <dd className="text-ink">{stealer.computer_name_redacted ?? "Unknown"}</dd>
                <dt className="text-ink-faint">Corporate services</dt>
                <dd className="text-ink">{formatNumber(stealer.total_corporate_services)}</dd>
                <dt className="text-ink-faint">User services</dt>
                <dd className="text-ink">{formatNumber(stealer.total_user_services)}</dd>
                <dt className="text-ink-faint">Antiviruses</dt>
                <dd className="text-ink">{stealer.antiviruses.length ? stealer.antiviruses.join(", ") : "None detected"}</dd>
              </dl>
            </article>
          ))}
        </div>
      </div>
    </Panel>
  );
}

function ProviderBreakdown({
  providers,
  checkedAt,
  persisted,
}: {
  providers: ProviderLookupStatus[];
  checkedAt: string;
  persisted: boolean;
}) {
  return (
    <Panel title="Provider Breakdown" meta={`${providers.length} providers queried`}>
      <div className="flex flex-wrap gap-2 p-2">
        {providers.map((provider) => {
          const tone = PROVIDER_STATE_TONES[provider.status];
          const label = PROVIDER_LABELS[provider.provider] ?? provider.provider;
          return (
            <div
              key={provider.provider}
              className="flex items-center gap-2 border border-line bg-panel px-3 py-1.5 rounded"
            >
              <span className="text-[11px] px-1.5 py-0.5">
                <SignalPill tone={tone}>{provider.status}</SignalPill>
              </span>
              <span className="text-[12px] text-ink">{label}</span>
              <span className="telemetry text-[11px] text-ink-muted">
                {provider.breach_count} breach{provider.breach_count !== 1 ? "es" : ""}
              </span>
              <span className="telemetry text-[11px] text-ink-faint">{provider.latency_ms} ms</span>
              {provider.cached && (
                <span className="text-[11px] px-1.5 py-0.5">
                  <SignalPill tone="idle">cached</SignalPill>
                </span>
              )}
            </div>
          );
        })}
      </div>
      <p className="telemetry text-[11px] text-ink-faint px-2">
        Checked at {new Date(checkedAt).toLocaleString()} — results persisted:{" "}
        {persisted ? "yes" : "no"}
      </p>
    </Panel>
  );
}

function DataClassFilter({
  classes,
  selected,
  onChange,
}: {
  classes: string[];
  selected: string[];
  onChange: (classes: string[]) => void;
}) {
  return (
    <Panel title="Exposed Data Classes" meta={`${classes.length} classes • ${selected.length} selected`}>
      <div className="flex flex-wrap gap-2 p-2">
        {classes.map((cls) => (
          <button
            key={cls}
            type="button"
            onClick={() =>
              onChange(selected.includes(cls) ? selected.filter((c) => c !== cls) : [...selected, cls])
            }
            className={`border px-2.5 py-1 text-[12px] rounded transition-colors ${
              selected.includes(cls)
                ? "border-signal-ok bg-signal-ok/10 text-signal-ok"
                : "border-line bg-panel text-ink-muted hover:border-line-strong"
            }`}
          >
            {cls}
          </button>
        ))}
      </div>
    </Panel>
  );
}

function BreachTimeline({ breaches }: { breaches: BreachHit[] }) {
  if (breaches.length === 0) {
    return (
      <Panel title="Breach Timeline" meta="No breaches match the current filters">
        <p className="p-4 text-center text-ink-muted">No breaches to display.</p>
      </Panel>
    );
  }

  return (
    <Panel title="Breach Timeline" meta={`${breaches.length} breach${breaches.length !== 1 ? "es" : ""}`}>
      <div className="space-y-3 p-2">
        {breaches.map((breach, index) => (
          <BreachCard key={`${breach.source_provider}-${breach.external_key}-${index}`} breach={breach} />
        ))}
      </div>
    </Panel>
  );
}

function BreachCard({ breach }: { breach: BreachHit }) {
  const findingTypeLabel = FINDING_TYPE_LABELS[breach.finding_type] ?? breach.finding_type;

  return (
    <article className="border border-line bg-panel rounded p-4">
      <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3 mb-3">
        <div className="flex items-center gap-2 flex-wrap">
          <h3 className="text-[14px] font-semibold text-ink">{breach.name}</h3>
          <span className="text-[11px] px-1.5 py-0.5">
            <SignalPill tone={breach.is_verified ? "ok" : "warn"}>
              {breach.is_verified ? "Verified" : "Unverified"}
            </SignalPill>
          </span>
          {breach.is_sensitive && (
            <span className="text-[11px] px-1.5 py-0.5">
              <SignalPill tone="down">Sensitive</SignalPill>
            </span>
          )}
          <span className="telemetry text-[11px] text-ink-muted">{findingTypeLabel}</span>
        </div>
        <div className="flex items-center gap-2 text-right">
          <span className="telemetry text-[12px] font-mono text-ink">{formatNumber(breach.pwn_count)} accounts</span>
          {breach.breach_date && (
            <span className="telemetry text-[11px] text-ink-faint">{formatDate(breach.breach_date)}</span>
          )}
        </div>
      </div>

      {breach.domain && (
        <p className="telemetry text-[12px] text-ink-muted mb-3">Domain: <code className="text-ink">{breach.domain}</code></p>
      )}

      <p className="text-[13px] text-ink-muted mb-3 line-clamp-3">{breach.description}</p>

      {breach.data_classes.length > 0 && (
        <TagList label="Data classes" values={breach.data_classes} empty="none" />
      )}

      <dl className="telemetry grid gap-1.5 sm:grid-cols-3 text-[11px] mt-3 pt-3 border-t border-line">
        <div className="flex gap-1.5">
          <dt className="text-ink-faint">Source:</dt>
          <dd className="text-ink">{PROVIDER_LABELS[breach.source_provider] ?? breach.source_provider}</dd>
        </div>
        <div className="flex gap-1.5">
          <dt className="text-ink-faint">External ID:</dt>
          <dd className="text-ink font-mono">{breach.external_key}</dd>
        </div>
        {breach.industry && (
          <div className="flex gap-1.5">
            <dt className="text-ink-faint">Industry:</dt>
            <dd className="text-ink">{breach.industry}</dd>
          </div>
        )}
        {breach.password_risk && (
          <div className="flex gap-1.5">
            <dt className="text-ink-faint">Password risk:</dt>
            <dd className="text-ink">{breach.password_risk}</dd>
          </div>
        )}
        {breach.evidence_document_id && (
          <div className="flex gap-1.5">
            <dt className="text-ink-faint">Evidence ID:</dt>
            <dd className="text-ink font-mono text-[10px]">{breach.evidence_document_id}</dd>
          </div>
        )}
        {breach.finding_id && (
          <div className="flex gap-1.5">
            <dt className="text-ink-faint">Finding ID:</dt>
            <dd className="text-ink font-mono text-[10px]">{breach.finding_id}</dd>
          </div>
        )}
      </dl>

      {breach.references.length > 0 && (
        <details className="mt-3">
          <summary className="telemetry text-[11px] text-ink-muted cursor-pointer">References ({breach.references.length})</summary>
          <ul className="mt-2 space-y-1 telemetry text-[11px]">
            {breach.references.map((ref, i) => (
              <li key={i}>
                <a href={ref} target="_blank" rel="noopener noreferrer" className="text-ink-muted underline hover:text-ink">
                  {ref}
                </a>
              </li>
            ))}
          </ul>
        </details>
      )}

      <p className="telemetry text-[10px] text-ink-faint mt-3 text-right">
        Added: {breach.added_date ? formatDate(breach.added_date) : "Unknown"}
      </p>
    </article>
  );
}

function PasswordCheckerPanel({
  onCheck,
  loading,
  result,
  error,
  inputRef,
}: {
  onCheck: (password: string) => void;
  loading: boolean;
  result: PwnedPasswordResponse | null;
  error: string | null;
  inputRef: React.RefObject<HTMLInputElement>;
}) {
  const handlePasswordSubmit = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const password = inputRef.current?.value ?? "";
    if (password) {
      onCheck(password);
    }
  };

  return (
    <div className="space-y-4">
      <Panel title="k-Anonymity Password Check" meta="SHA-1 prefix only — your password never leaves this browser">
        <form onSubmit={handlePasswordSubmit} className="flex gap-2">
          <label htmlFor="pwned-password" className="sr-only">
            Password to check
          </label>
          <input
            ref={inputRef}
            id="pwned-password"
            type="password"
            placeholder="Enter password to check…"
            className="flex-1 border border-line bg-panel px-3 py-2 text-ink placeholder:text-ink-faint focus:border-signal-ok focus:outline-none focus:ring-1 focus:ring-signal-ok transition-colors"
            disabled={loading}
            autoComplete="off"
          />
          <button
            type="submit"
            disabled={loading}
            className="border border-line-strong bg-panel-raised px-4 py-2 text-ink text-[13px] font-medium transition-colors hover:border-signal-ok/60 disabled:cursor-wait disabled:opacity-50"
          >
            {loading ? "Checking…" : "Check"}
          </button>
        </form>

        {error && (
          <div role="alert" className="mt-3 border border-signal-down/40 bg-signal-down/5 px-4 py-3">
            <div className="flex items-center gap-2">
              <SignalDot tone="down" />
              <span className="text-[13px] font-medium text-signal-down">Check failed</span>
            </div>
            <p className="mt-1 text-[13px] text-ink-muted">{error}</p>
          </div>
        )}

        {result && (
          <div className="mt-4 p-4 rounded border">
            {result.pwned ? (
              <>
                <div className="flex items-center gap-2 mb-2">
                  <SignalDot tone="down" />
                  <h4 className="text-signal-down font-medium">This password has been pwned!</h4>
                </div>
                <p className="text-ink-muted mb-2">
                  It appears <strong>{result.count.toLocaleString()}</strong> time{result.count !== 1 ? "s" : ""} in breach corpora.
                </p>
                <p className="telemetry text-[11px] text-ink-faint">
                  Checked prefix: <code className="font-mono">{result.checked_prefix}</code>
                </p>
              </>
            ) : (
              <>
                <div className="flex items-center gap-2 mb-2">
                  <SignalDot tone="ok" />
                  <h4 className="text-signal-ok font-medium">Good news — not found in any breach corpus</h4>
                </div>
                <p className="text-ink-muted mb-2">This password does not appear in the HIBP pwned passwords list.</p>
                <p className="telemetry text-[11px] text-ink-faint">
                  Checked prefix: <code className="font-mono">{result.checked_prefix}</code>
                </p>
              </>
            )}
          </div>
        )}

        <details className="mt-4">
          <summary className="telemetry text-[11px] text-ink-muted cursor-pointer">How this works</summary>
          <div className="mt-2 space-y-2 telemetry text-[11px] text-ink-muted">
            <p>Your password is hashed with SHA-1 entirely in your browser using the Web Crypto API.</p>
            <p>Only the first 5 characters of the hash are sent to the API (k-anonymity model).</p>
            <p>The API returns all suffixes matching that prefix; the client checks for an exact match locally.</p>
            <p>Your actual password never leaves this browser session.</p>
          </div>
        </details>
      </Panel>
    </div>
  );
}

function HistoryPanel({
  history,
  loading,
  onRefresh,
}: {
  history: BreachEventSummary[];
  loading: boolean;
  onRefresh: () => void;
}) {
  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <Panel title="Persisted Breach History" meta={`${history.length} breach${history.length !== 1 ? "es" : ""} in store`}>
          <div className="p-4 space-y-2">
            {loading ? (
              <div className="space-y-2" aria-hidden>
                {[1, 2, 3].map((i) => (
                  <div key={i} className="border border-line bg-panel px-4 py-3 animate-pulse">
                    <div className="h-4 w-1/4 bg-panel-raised rounded mb-2" />
                    <div className="h-3 w-1/2 bg-panel-raised rounded" />
                  </div>
                ))}
              </div>
            ) : history.length === 0 ? (
              <div className="border border-line bg-panel px-4 py-8 text-center text-ink-muted">
                No breach history yet. Run a lookup to populate this list.
              </div>
            ) : (
              <div className="space-y-2">
                {history.map((breach) => (
                  <article key={breach.id} className="border border-line bg-panel px-4 py-3">
                    <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                      <div className="flex items-center gap-2 flex-wrap">
                        <h4 className="text-[13px] font-medium text-ink">{breach.name}</h4>
                        <span className="text-[11px] px-1.5 py-0.5">
                          <SignalPill tone={breach.is_verified ? "ok" : "warn"}>
                            {breach.is_verified ? "Verified" : "Unverified"}
                          </SignalPill>
                        </span>
                        <span className="telemetry text-[11px] text-ink-muted">{PROVIDER_LABELS[breach.source_provider] ?? breach.source_provider}</span>
                      </div>
                      <div className="flex items-center gap-3 text-right">
                        <span className="telemetry text-[12px] font-mono text-ink">{formatNumber(breach.pwn_count)} accounts</span>
                        {breach.breach_date && <span className="telemetry text-[11px] text-ink-faint">{formatDate(breach.breach_date)}</span>}
                      </div>
                    </div>
                    <p className="telemetry text-[11px] text-ink-muted mt-1">
                      {breach.data_classes.join(", ")}
                    </p>
                  </article>
                ))}
              </div>
            )}
          </div>
        </Panel>
        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="telemetry border border-line bg-panel px-3 py-1.5 text-[11px] text-ink-muted hover:border-line-strong disabled:opacity-50"
        >
          {loading ? "Refreshing…" : "Refresh"}
        </button>
      </div>
    </div>
  );
}