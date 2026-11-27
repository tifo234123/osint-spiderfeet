import type { ReactNode } from "react";
import type { Tone } from "@/lib/status";

const DOT: Record<Tone, string> = {
  ok: "bg-signal-ok",
  warn: "bg-signal-warn",
  down: "bg-signal-down",
  idle: "bg-signal-idle",
};

const PILL: Record<Tone, string> = {
  ok: "border-signal-ok/40 text-signal-ok",
  warn: "border-signal-warn/40 text-signal-warn",
  down: "border-signal-down/40 text-signal-down",
  idle: "border-line-strong text-ink-muted",
};

export function SignalDot({ tone }: { tone: Tone }) {
  return <span aria-hidden className={`inline-block size-1.5 shrink-0 ${DOT[tone]}`} />;
}

export function SignalPill({ tone, children }: { tone: Tone; children: ReactNode }) {
  return (
    <span
      className={`telemetry inline-flex items-center gap-1.5 border px-2 py-0.5 text-[11px] ${PILL[tone]}`}
    >
      <SignalDot tone={tone} />
      {children}
    </span>
  );
}

export function Panel({
  title,
  meta,
  children,
}: {
  title: string;
  meta?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="border border-line bg-panel">
      <header className="flex items-center justify-between gap-3 border-b border-line px-4 py-2.5">
        <h2 className="text-[13px] font-medium text-ink">{title}</h2>
        {meta ? <div className="telemetry text-[11px] text-ink-faint">{meta}</div> : null}
      </header>
      {children}
    </section>
  );
}
