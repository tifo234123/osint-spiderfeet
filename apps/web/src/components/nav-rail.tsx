"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { PLATFORM_MODULES } from "@/lib/modules";

export function NavRail() {
  const pathname = usePathname();

  return (
    <nav
      aria-label="Platform modules"
      className="shrink-0 border-b border-line bg-panel md:sticky md:top-0 md:h-dvh md:w-60 md:border-b-0 md:border-r"
    >
      <div className="flex items-center gap-2.5 border-b border-line px-4 py-3.5">
        <span aria-hidden className="grid size-6 place-items-center border border-signal-ok/60">
          <span className="size-2 bg-signal-ok" />
        </span>
        <div className="leading-tight">
          <p className="text-sm font-semibold tracking-tight">OSINT-SpiderFeet</p>
          <p className="telemetry text-[11px] text-ink-faint">breach intel · soc</p>
        </div>
      </div>

      <ul className="flex gap-px overflow-x-auto p-2 md:flex-col md:overflow-visible">
        {PLATFORM_MODULES.map((entry) => {
          const active = entry.href === "/" ? pathname === "/" : pathname.startsWith(entry.href);
          return (
            <li key={entry.slug} className="shrink-0">
              <Link
                href={entry.href}
                aria-current={active ? "page" : undefined}
                className={`group flex items-center gap-3 border-l-2 px-3 py-2 text-[13px] transition-colors ${
                  active
                    ? "border-signal-ok bg-panel-raised text-ink"
                    : "border-transparent text-ink-muted hover:bg-panel-raised hover:text-ink"
                }`}
              >
                <span className="telemetry w-8 text-[10px] text-ink-faint group-hover:text-ink-muted">
                  {entry.code}
                </span>
                <span className="flex-1 whitespace-nowrap">{entry.label}</span>
                {entry.state === "live" ? (
                  <span className="telemetry text-[10px] text-signal-ok">live</span>
                ) : (
                  <span className="telemetry hidden text-[10px] text-ink-faint md:inline">
                    {entry.backlogPr}
                  </span>
                )}
              </Link>
            </li>
          );
        })}
      </ul>

      <p className="telemetry hidden px-4 pt-4 text-[10px] leading-relaxed text-ink-faint md:block">
        Authorized defensive use only.
        <br />
        No authentication until PR-02 — keep bound to localhost.
      </p>
    </nav>
  );
}
