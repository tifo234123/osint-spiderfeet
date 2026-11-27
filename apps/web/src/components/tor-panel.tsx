"use client";

import { useEffect, useState } from "react";
import type { TorHealthStatus, TorHealthState } from "@sentinelforge/shared-ts";
import type { UpstreamEnvelope } from "@/lib/status";
import { Panel, SignalDot, SignalPill } from "./signal";

const STATE_LABEL: Record<TorHealthState, string> = {
  ok: "connected",
  bootstrapping: "bootstrapping",
  error: "error",
  unconfigured: "unconfigured",
} as const;

function torTone(status: TorHealthState): "ok" | "warn" | "down" | "idle" {
  switch (status) {
    case "ok":
      return "ok";
    case "bootstrapping":
      return "warn";
    case "error":
      return "down";
    case "unconfigured":
      return "idle";
    default:
      return "idle";
  }
}

function formatCooldown(seconds: number): string {
  if (seconds <= 0) return "ready";
  const mins = Math.floor(seconds / 60);
  const secs = seconds % 60;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

function formatPort(port: number): string {
  return port > 0 ? String(port) : "—";
}

export function TorPanel() {
  const [envelope, setEnvelope] = useState<UpstreamEnvelope<TorHealthStatus> | null>(null);
  const [loading, setLoading] = useState(true);

  const refresh = async () => {
    setLoading(true);
    try {
      const response = await fetch("/api/tor/health", { cache: "no-store" });
      const data = (await response.json()) as UpstreamEnvelope<TorHealthStatus>;
      setEnvelope(data);
    } catch {
      setEnvelope({
        ok: false,
        error: { kind: "unreachable", message: "web proxy failed" },
        fetched_at: new Date().toISOString(),
      });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void refresh();
    const id = window.setInterval(() => void refresh(), 15_000);
    return () => window.clearInterval(id);
  }, []);

  if (loading) {
    return (
      <Panel title="Tor subsystem" meta={<SignalPill tone="idle">probing…</SignalPill>}>
        <div className="flex flex-col gap-3 p-4">
          <div className="h-4 w-48 animate-pulse bg-panel-raised" />
          <div className="h-3 w-64 animate-pulse bg-panel-raised" />
        </div>
      </Panel>
    );
  }

  if (!envelope) {
    return (
      <Panel title="Tor subsystem" meta={<SignalPill tone="idle">awaiting probe</SignalPill>}>
        <p className="telemetry px-4 py-3.5 text-[11px] text-ink-faint">no data</p>
      </Panel>
    );
  }

  if (!envelope.ok) {
    return (
      <Panel title="Tor subsystem" meta={<SignalPill tone="down">unavailable</SignalPill>}>
        <div className="flex flex-col gap-1.5 px-4 py-3.5">
          <p className="text-[13px] text-ink-muted">Unable to reach Tor health endpoint</p>
          <p className="telemetry text-[11px] text-ink-faint">
            {envelope.error.kind} · {envelope.error.message}
          </p>
        </div>
      </Panel>
    );
  }

  const data = envelope.data;

  if (!data.enabled) {
    return (
      <Panel title="Tor subsystem" meta={<SignalPill tone="idle">disabled</SignalPill>}>
        <p className="telemetry px-4 py-3.5 text-[11px] text-ink-faint">Tor is not enabled in the API configuration</p>
      </Panel>
    );
  }

  const status = data.status;
  const tone = torTone(status);
  const progressPct = Math.max(0, Math.min(100, data.bootstrap_progress));
  const showProgress = status === "bootstrapping";
  const fallbackBadge = data.clearnet_fallback_enabled ? "Fallback Enabled" : "Onion-Strict / Fallback Disabled";
  const fallbackTone = data.clearnet_fallback_enabled ? "warn" : "ok";

  return (
    <Panel
      title="Tor subsystem"
      meta={
        <div className="flex items-center gap-2">
          <SignalDot tone={tone} />
          <SignalPill tone={tone}>{STATE_LABEL[status]}</SignalPill>
        </div>
      }
    >
      <div className="flex flex-col gap-4 p-4">
        {showProgress && (
          <div className="flex flex-col gap-2">
            <div className="flex items-center justify-between">
              <span className="telemetry text-[12px] text-ink">Bootstrap progress</span>
              <span className="telemetry text-[12px] font-medium text-ink">{progressPct}%</span>
            </div>
            <div className="h-2 w-full bg-line rounded-full overflow-hidden">
              <div
                className="h-full bg-signal-warn transition-all duration-500"
                style={{ width: `${progressPct}%` }}
              />
            </div>
            <p className="telemetry text-[11px] text-ink-muted">
              {data.detail ?? `Bootstrapping Tor circuit… ${progressPct}%`}
            </p>
          </div>
        )}

        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <StatCard label="SOCKS5 port" value={formatPort(data.socks_port)} />
          <StatCard label="HTTP tunnel port" value={formatPort(data.http_tunnel_port)} />
          <StatCard label="Active circuits" value={String(data.active_circuits)} />
          <StatCard label="Excluded nodes" value={String(data.excluded_nodes)} />
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2">
            <SignalDot tone={data.newnym_cooldown_remaining_s > 0 ? "warn" : "ok"} />
            <span className="telemetry text-[12px] text-ink">NEWNYM cooldown</span>
            <span className="telemetry text-[12px] font-mono font-medium text-ink">
              {formatCooldown(data.newnym_cooldown_remaining_s)}
            </span>
          </div>
          <SignalPill tone={fallbackTone}>{fallbackBadge}</SignalPill>
        </div>

        {data.detail && status !== "bootstrapping" && (
          <p className="telemetry text-[11px] text-ink-muted">{data.detail}</p>
        )}

        <p className="telemetry text-[11px] text-ink-faint">
          Refreshed {new Date(envelope.fetched_at).toLocaleTimeString()}
        </p>
      </div>
    </Panel>
  );
}

function StatCard({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex flex-col gap-1.5 bg-panel px-4 py-3">
      <dt className="telemetry text-[10px] text-ink-faint">{label}</dt>
      <dd className="telemetry text-lg font-medium text-ink">{value}</dd>
    </div>
  );
}