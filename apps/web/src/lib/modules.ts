export type ModuleState = "live" | "planned";

export interface PlatformModule {
  slug: string;
  label: string;
  code: string;
  href: string;
  state: ModuleState;
  summary: string;
  /** Backlog PR that ships the module; null for the live overview. */
  backlogPr: string | null;
  capabilities: string[];
}

export const PLATFORM_MODULES: readonly PlatformModule[] = [
  {
    slug: "overview",
    label: "Overview",
    code: "OVR",
    href: "/",
    state: "live",
    summary: "Stack health, dependency latency and the LLM router as the api reports them.",
    backlogPr: null,
    capabilities: [],
  },
  {
    slug: "search",
    label: "Unified Search",
    code: "SRC",
    href: "/modules/search",
    state: "live",
    summary: "One query across every collected finding by email, domain or data class.",
    backlogPr: "PR-04",
    capabilities: [
      "Exact and prefix lookup by email and domain",
      "Filter by data class, source type and confidence",
      "Every hit links to its evidence span",
      "HIBP-style breach lookup with multi-provider aggregation",
      "Infostealer exposure timeline and k-anonymity password check",
    ],
  },
  {
    slug: "domains",
    label: "Domain Monitor",
    code: "DOM",
    href: "/modules/domains",
    state: "planned",
    summary:
      "Continuous exposure tracking for the domains an organisation is authorised to monitor.",
    backlogPr: "PR-05",
    capabilities: [
      "Domain ownership verification before monitoring starts",
      "Exposure timeline per domain",
      "New-finding deltas since the last review",
    ],
  },
  {
    slug: "darkweb",
    label: "Dark Web Feed",
    code: "DWF",
    href: "/modules/darkweb",
    state: "live",
    summary: "Findings collected over isolated Tor circuits, each tied to verifiable evidence.",
    backlogPr: "PR-07",
    capabilities: [
      "Tor egress from the worker only, one circuit per source",
      "Evidence stored in MinIO with content hashes",
      "Readiness reports Tor bootstrap state",
      "AI-extracted findings with evidence spans and risk scoring",
      "LLM extraction audit trail with token/cost tracking",
    ],
  },
  {
    slug: "sources",
    label: "Sources & Crawl Engine",
    code: "SCE",
    href: "/modules/sources",
    state: "live",
    summary: "Source registry, crawl job orchestration and live Tor circuit monitoring.",
    backlogPr: "PR-05",
    capabilities: [
      "Approved source table with Tor isolation badges",
      "Onion-strict source registration (clearnet fallback disabled for tor_onion)",
      "Live crawl job queue with cancel control",
      "Per-job Tor circuit ID and bytes/page counters",
    ],
  },
  {
    slug: "watchlist",
    label: "Watchlist",
    code: "WCH",
    href: "/modules/watchlist",
    state: "planned",
    summary: "Emails and domains an analyst follows across every source.",
    backlogPr: "PR-07",
    capabilities: ["Per-team watchlists", "Match history per entry"],
  },
  {
    slug: "alerts",
    label: "Alert Rules",
    code: "ALR",
    href: "/modules/alerts",
    state: "planned",
    summary: "Rules that turn a matching finding into a notification.",
    backlogPr: "PR-08",
    capabilities: ["Thresholds on confidence and data class", "Delivery by email and webhook"],
  },
  {
    slug: "reports",
    label: "Reports",
    code: "RPT",
    href: "/modules/reports",
    state: "planned",
    summary: "Exportable exposure reports with every claim traced to evidence.",
    backlogPr: "PR-09",
    capabilities: ["PDF and JSON export", "Evidence appendix with span hashes"],
  },
  {
    slug: "admin",
    label: "Audit & Admin",
    code: "ADM",
    href: "/modules/admin",
    state: "planned",
    summary: "Authentication, roles and the audit log of every analyst action.",
    backlogPr: "PR-02",
    capabilities: ["Authentication on every /api/v1 route", "Append-only audit log"],
  },
];

export function findModule(slug: string): PlatformModule | undefined {
  return PLATFORM_MODULES.find((entry) => entry.slug === slug);
}

export const PLANNED_MODULES = PLATFORM_MODULES.filter((entry) => entry.state === "planned");
