"use client";

import { useState, useEffect, useCallback, useRef, useMemo } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell, TableFooter } from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/card";
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs";
import { Separator } from "@/components/ui/separator";
import { Toast, ToastClose, ToastDescription, ToastProvider, ToastTitle, ToastViewport } from "@/components/ui/toast";
import { Loader2, RefreshCw, Eye, Search, Filter, ChevronDown, ChevronUp, AlertTriangle, Shield, FileText } from "lucide-react";
import type {
  RawDocumentDetailResponse,
  ExtractedFindingRecord,
  ParserRunRecord,
  FindingType,
  Severity,
  EntityType,
  EvidenceSpan,
} from "@sentinelforge/shared-ts";

const POLL_INTERVAL_MS = 5000;

interface ToastData {
  id: string;
  title: string;
  description: string;
  variant?: "default" | "destructive";
}

// ============================================================================
// Pure helper for evidence span highlighting (exported for unit testing)
// ============================================================================

export interface HighlightedSegment {
  text: string;
  isHighlighted: boolean;
  span?: EvidenceSpan;
  startChar: number;
  endChar: number;
}

/**
 * Splits text into segments based on Unicode code-point evidence spans, marking highlighted regions.
 * Handles overlapping spans by merging them, drops spans extending outside the excerpt bounds
 * (so truncated excerpts never display a mismatched SHA-256), and returns segments in document order.
 */
export function buildHighlightedSegments(text: string, spans: EvidenceSpan[]): HighlightedSegment[] {
  if (!text) return [{ text: "", isHighlighted: false, startChar: 0, endChar: 0 }];
  const chars = Array.from(text);
  const totalCodePoints = chars.length;
  if (!spans.length) {
    return [{ text, isHighlighted: false, startChar: 0, endChar: totalCodePoints }];
  }

  // Filter strictly to spans that fit within the excerpt's Unicode code-point bounds
  const validSpans = spans
    .filter(
      (span) =>
        Number.isInteger(span.start_char) &&
        Number.isInteger(span.end_char) &&
        span.start_char >= 0 &&
        span.end_char <= totalCodePoints &&
        span.start_char < span.end_char
    )
    .map((span) => ({
      ...span,
      _original: span,
    }))
    .sort((a, b) => a.start_char - b.start_char || a.end_char - b.end_char);

  if (!validSpans.length) {
    return [{ text, isHighlighted: false, startChar: 0, endChar: totalCodePoints }];
  }

  // Merge overlapping/adjacent spans, keeping track of original spans for display
  type MergedSpan = EvidenceSpan & { _originals: EvidenceSpan[] };
  const mergedSpans: MergedSpan[] = [];
  for (const span of validSpans) {
    if (mergedSpans.length === 0) {
      mergedSpans.push({ ...span, _originals: [span._original] });
    } else {
      const last = mergedSpans[mergedSpans.length - 1]!;
      if (span.start_char <= last.end_char) {
        // Overlapping or adjacent - merge coordinates, keep all originals
        last.end_char = Math.max(last.end_char, span.end_char);
        last._originals.push(span._original);
      } else {
        mergedSpans.push({ ...span, _originals: [span._original] });
      }
    }
  }

  const segments: HighlightedSegment[] = [];
  let cursor = 0;

  for (const span of mergedSpans) {
    // Add non-highlighted text before this span
    if (cursor < span.start_char) {
      segments.push({
        text: chars.slice(cursor, span.start_char).join(""),
        isHighlighted: false,
        startChar: cursor,
        endChar: span.start_char,
      });
    }
    const originalSpan = span._originals[0]!;
    const displaySpan: EvidenceSpan = {
      document_id: originalSpan.document_id,
      start_char: span.start_char,
      end_char: span.end_char,
      excerpt_sha256: originalSpan.excerpt_sha256,
    };
    segments.push({
      text: chars.slice(span.start_char, span.end_char).join(""),
      isHighlighted: true,
      span: displaySpan,
      startChar: span.start_char,
      endChar: span.end_char,
    });
    cursor = span.end_char;
  }

  // Add remaining non-highlighted text
  if (cursor < totalCodePoints) {
    segments.push({
      text: chars.slice(cursor).join(""),
      isHighlighted: false,
      startChar: cursor,
      endChar: totalCodePoints,
    });
  }

  return segments;
}

// ============================================================================
// UI Helpers
// ============================================================================

function formatBytes(bytes: number): string {
  if (bytes === 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + " " + sizes[i];
}

function getSeverityBadge(severity: Severity) {
  const variants: Record<Severity, "default" | "secondary" | "destructive" | "outline" | "success"> = {
    info: "default",
    low: "secondary",
    medium: "outline",
    high: "destructive",
    critical: "destructive",
  };
  return (
    <Badge variant={variants[severity]} className="capitalize">
      {severity}
    </Badge>
  );
}

function getFindingTypeBadge(type: FindingType) {
  const icons: Record<FindingType, React.ReactNode> = {
    breach_exposure: <Shield className="h-3 w-3" />,
    darkweb_mention: <AlertTriangle className="h-3 w-3" />,
    paste_leak: <FileText className="h-3 w-3" />,
    stealer_log: <Search className="h-3 w-3" />,
  };
  return (
    <Badge variant="outline" className="gap-1">
      {icons[type]}
      {type.replace("_", " ")}
    </Badge>
  );
}

function getEntityTypeBadge(type: EntityType | null, value: string | null) {
  if (!type || !value) return <span className="text-slate-500">—</span>;
  const icons: Record<EntityType, React.ReactNode> = {
    email: <FileText className="h-3 w-3" />,
    domain: <FileText className="h-3 w-3" />,
    username: <FileText className="h-3 w-3" />,
    phone: <FileText className="h-3 w-3" />,
    ip: <FileText className="h-3 w-3" />,
    hash: <FileText className="h-3 w-3" />,
    keyword: <FileText className="h-3 w-3" />,
  };
  return (
    <div className="flex flex-col gap-1">
      <Badge variant="outline" className="gap-1">
        {icons[type]}
        {type}
      </Badge>
      <span className="font-mono text-xs text-slate-300 truncate max-w-xs">{value}</span>
    </div>
  );
}

// ============================================================================
// Evidence Viewer Panel Component
// ============================================================================

function EvidenceViewerPanel({
  document,
  onReparse,
  isReparsing,
}: {
  document: RawDocumentDetailResponse | null;
  onReparse: (documentId: string, forceDeterministic: boolean) => void;
  isReparsing: string | null;
}) {
  const [forceDeterministic, setForceDeterministic] = useState(false);
  const [showFullText, setShowFullText] = useState(false);

  const segments = useMemo(
    () => buildHighlightedSegments(document?.text_excerpt ?? "", document?.findings.flatMap((f) => f.evidence_spans) ?? []),
    [document?.text_excerpt, document?.findings],
  );

  if (!document) {
    return (
      <div className="flex h-96 items-center justify-center" data-testid="evidence-empty">
        <div className="text-center text-slate-500">
          <FileText className="h-12 w-12 mx-auto mb-4 opacity-50" />
          <p>Select a finding from the Extracted Findings tab to inspect its evidence document.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-4" data-testid="evidence-viewer">
      <Card>
        <CardHeader className="flex flex-row items-center justify-between">
          <CardTitle>Raw Document: {document.id.slice(0, 8)}…</CardTitle>
          <div className="flex items-center gap-2">
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={forceDeterministic}
                onChange={(e) => setForceDeterministic(e.target.checked)}
                data-testid="force-deterministic-checkbox"
              />
              Deterministic fallback
            </label>
            <Button
              onClick={() => onReparse(document.id, forceDeterministic)}
              disabled={isReparsing === document.id}
              data-testid="reparse-button"
            >
              {isReparsing === document.id ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <>
                  <RefreshCw className="h-4 w-4 mr-1" />
                  Re-parse Document
                </>
              )}
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-4 md:grid-cols-3 text-sm">
            <div>
              <span className="text-slate-500">Content SHA-256</span>
              <div className="font-mono text-xs text-slate-300 break-all">{document.content_sha256}</div>
            </div>
            <div>
              <span className="text-slate-500">Content Type</span>
              <div className="font-mono text-xs text-slate-300">{document.content_type}</div>
            </div>
            <div>
              <span className="text-slate-500">Byte Size</span>
              <div className="font-mono text-xs text-slate-300">{formatBytes(document.byte_size)}</div>
            </div>
            <div className="md:col-span-3">
              <span className="text-slate-500">Normalized Text SHA-256</span>
              <div className="font-mono text-xs text-slate-300 break-all">
                {document.normalized_text_sha256 ?? "—"}
              </div>
            </div>
            <div className="md:col-span-3">
              <span className="text-slate-500">Captured At</span>
              <div className="font-mono text-xs text-slate-300">{document.captured_at}</div>
            </div>
          </div>

          <Separator />

          <div className="flex items-center justify-between">
            <span className="text-sm font-medium">Text Excerpt ({document.text_excerpt?.length ?? 0} chars)</span>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setShowFullText(!showFullText)}
              data-testid="toggle-full-text"
            >
              {showFullText ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
            </Button>
          </div>

          <div
            className="bg-slate-900/50 border border-slate-700 rounded p-4 font-mono text-sm max-h-[400px] overflow-auto whitespace-pre-wrap"
            data-testid="highlighted-text"
            style={{ fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" }}
          >
            {showFullText ? (
              segments.map((seg, idx) => (
                <span
                  key={idx}
                  className={seg.isHighlighted ? "bg-amber-900/50 border-l-2 border-amber-500 pl-1" : ""}
                  title={
                    seg.isHighlighted && seg.span
                      ? `Evidence span: [${seg.span.start_char}, ${seg.span.end_char}) — SHA-256: ${seg.span.excerpt_sha256.slice(0, 16)}…`
                      : undefined
                  }
                >
                  {seg.text}
                  {seg.isHighlighted && seg.span && (
                    <span className="ml-1 inline-flex items-center gap-1 px-1 py-0.5 bg-amber-900/30 border border-amber-500/30 rounded text-[10px] font-normal">
                      <span className="text-amber-300">[{seg.span.start_char}–{seg.span.end_char})</span>
                      <span className="text-amber-500">#{seg.span.excerpt_sha256.slice(0, 8)}</span>
                    </span>
                  )}
                </span>
              ))
            ) : (
              <>
                {segments.slice(0, 50).map((seg, idx) => (
                  <span
                    key={idx}
                    className={seg.isHighlighted ? "bg-amber-900/50 border-l-2 border-amber-500 pl-1" : ""}
                    title={
                      seg.isHighlighted && seg.span
                        ? `Evidence span: [${seg.span.start_char}, ${seg.span.end_char}) — SHA-256: ${seg.span.excerpt_sha256.slice(0, 16)}…`
                        : undefined
                    }
                  >
                    {seg.text}
                    {seg.isHighlighted && seg.span && (
                      <span className="ml-1 inline-flex items-center gap-1 px-1 py-0.5 bg-amber-900/30 border border-amber-500/30 rounded text-[10px] font-normal">
                        <span className="text-amber-300">[{seg.span.start_char}–{seg.span.end_char})</span>
                        <span className="text-amber-500">#{seg.span.excerpt_sha256.slice(0, 8)}</span>
                      </span>
                    )}
                  </span>
                ))}
                {segments.length > 50 && (
                  <span className="text-slate-500 italic">… ({segments.length - 50} more segments, click to expand) …</span>
                )}
              </>
            )}
          </div>

          {document.findings.length > 0 && (
            <div className="space-y-2">
              <h4 className="text-sm font-medium">Finding Evidence Spans in This Document</h4>
              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {document.findings.map((finding) =>
                  finding.evidence_spans.map((span, si) => (
                    <div
                      key={`${finding.id}-${si}`}
                      className="bg-slate-800/50 border border-slate-700 rounded p-3 text-xs"
                      data-testid={`evidence-span-${finding.id}-${si}`}
                    >
                      <div className="flex items-center gap-2 mb-1">
                        <span className="font-mono text-amber-300">[{span.start_char}–{span.end_char})</span>
                        <span className="text-slate-400">SHA-256:</span>
                        <span className="font-mono text-slate-300">{span.excerpt_sha256.slice(0, 16)}…</span>
                      </div>
                      <div className="text-slate-500">Finding: {finding.title}</div>
                      <div className="text-slate-500">Type: {finding.finding_type}</div>
                    </div>
                  )),
                )}
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

// ============================================================================
// Extracted Findings Table Component
// ============================================================================

function ExtractedFindingsTable({
  findings,
  onSelect,
  selectedFindingId,
}: {
  findings: ExtractedFindingRecord[];
  onSelect: (finding: ExtractedFindingRecord | null) => void;
  selectedFindingId: string | null;
}) {
  return (
    <div className="overflow-x-auto" data-testid="extracted-findings-table">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Title</TableHead>
            <TableHead>Type</TableHead>
            <TableHead>Severity</TableHead>
            <TableHead>Risk Score</TableHead>
            <TableHead>Confidence</TableHead>
            <TableHead>Entity</TableHead>
            <TableHead>Spans</TableHead>
            <TableHead>Discovered</TableHead>
            <TableHead className="text-right">Actions</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {findings.map((finding) => (
            <TableRow
              key={finding.id}
              className={selectedFindingId === finding.id ? "bg-slate-800/50" : ""}
              data-testid={`finding-row-${finding.id}`}
            >
              <TableCell className="font-mono text-sm max-w-md truncate">{finding.title}</TableCell>
              <TableCell>{getFindingTypeBadge(finding.finding_type)}</TableCell>
              <TableCell>{getSeverityBadge(finding.severity)}</TableCell>
              <TableCell className="font-mono">
                <Badge variant={finding.risk_score >= 70 ? "destructive" : finding.risk_score >= 40 ? "outline" : "secondary"}>
                  {finding.risk_score.toFixed(0)}
                </Badge>
              </TableCell>
              <TableCell className="font-mono">
                <Badge variant={finding.confidence >= 0.8 ? "success" : finding.confidence >= 0.5 ? "default" : "secondary"}>
                  {(finding.confidence * 100).toFixed(0)}%
                </Badge>
              </TableCell>
              <TableCell>{getEntityTypeBadge(finding.entity_type, finding.entity_value)}</TableCell>
              <TableCell className="font-mono text-center">{finding.evidence_spans.length}</TableCell>
              <TableCell className="font-mono text-xs">{new Date(finding.discovered_at).toLocaleString()}</TableCell>
              <TableCell className="text-right">
                <Button
                  size="sm"
                  variant={selectedFindingId === finding.id ? "default" : "outline"}
                  onClick={() => onSelect(selectedFindingId === finding.id ? null : finding)}
                  data-testid={`inspect-evidence-${finding.id}`}
                >
                  <Eye className="h-4 w-4 mr-1" />
                  Inspect Evidence
                </Button>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
        <TableFooter>
          <TableRow>
            <TableCell colSpan={9} className="text-slate-400">
              {findings.length === 0 ? "No findings match the current filters." : `${findings.length} finding(s)`}
            </TableCell>
          </TableRow>
        </TableFooter>
      </Table>
    </div>
  );
}

// ============================================================================
// Extraction Runs Table Component
// ============================================================================

function ExtractionRunsTable({ runs }: { runs: ParserRunRecord[] }) {
  const extractionRuns = runs.filter((run) => run.task_type === "extraction");

  return (
    <div className="overflow-x-auto" data-testid="extraction-runs-table">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Timestamp</TableHead>
            <TableHead>Provider / Model</TableHead>
            <TableHead>Effort</TableHead>
            <TableHead>Tokens (P/C)</TableHead>
            <TableHead>Cost (USD)</TableHead>
            <TableHead>Latency (ms)</TableHead>
            <TableHead>Attempts</TableHead>
            <TableHead>Status</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {extractionRuns.map((run) => (
            <TableRow key={run.id} data-testid={`extraction-run-row-${run.id}`}>
              <TableCell className="font-mono text-xs">{new Date(run.created_at).toLocaleString()}</TableCell>
              <TableCell className="font-mono text-sm">{run.provider} / {run.model}</TableCell>
              <TableCell>
                <Badge variant="outline" className="capitalize">
                  {run.effort}
                </Badge>
              </TableCell>
              <TableCell className="font-mono text-xs">{run.prompt_tokens} / {run.completion_tokens}</TableCell>
              <TableCell className="font-mono text-xs">${run.estimated_cost_usd.toFixed(6)}</TableCell>
              <TableCell className="font-mono text-xs">{run.latency_ms.toFixed(0)}</TableCell>
              <TableCell className="font-mono text-xs">{run.attempts} (fallback: {run.fallback_depth})</TableCell>
              <TableCell>
                <Badge variant={run.status === "succeeded" ? "success" : run.status === "failed" ? "destructive" : "default"}>
                  {run.status}
                </Badge>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
        <TableFooter>
          <TableRow>
            <TableCell colSpan={8} className="text-slate-400">
              {extractionRuns.length === 0
                ? "No extraction runs yet. Trigger a parse to see audit trail."
                : `${extractionRuns.length} extraction run(s) logged`}
            </TableCell>
          </TableRow>
        </TableFooter>
      </Table>
    </div>
  );
}

// ============================================================================
// Main DarkWebWorkspace Component
// ============================================================================

export function DarkWebWorkspace() {
  const [findings, setFindings] = useState<ExtractedFindingRecord[]>([]);
  const [runs, setRuns] = useState<ParserRunRecord[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<ExtractedFindingRecord | null>(null);
  const [selectedDocument, setSelectedDocument] = useState<RawDocumentDetailResponse | null>(null);
  const [isLoadingFindings, setIsLoadingFindings] = useState(true);
  const [isLoadingRuns, setIsLoadingRuns] = useState(true);
  const [isReparsing, setIsReparsing] = useState<string | null>(null);
  const [toasts, setToasts] = useState<ToastData[]>([]);
  const pollRef = useRef<NodeJS.Timeout | null>(null);

  // Filters
  const [findingTypeFilter, setFindingTypeFilter] = useState<string>("all");
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [minConfidenceFilter, setMinConfidenceFilter] = useState<number>(0);

  const showToast = useCallback((title: string, description: string, variant: "default" | "destructive" = "default") => {
    const id = Math.random().toString(36).slice(2);
    setToasts((prev) => [...prev, { id, title, description, variant }]);
    setTimeout(() => setToasts((prev) => prev.filter((t) => t.id !== id)), 5000);
  }, []);

  const fetchFindings = useCallback(async () => {
    try {
      const params = new URLSearchParams();
      if (findingTypeFilter !== "all") params.set("finding_type", findingTypeFilter);
      if (severityFilter !== "all") params.set("severity", severityFilter);
      if (statusFilter !== "all") params.set("status", statusFilter);
      if (minConfidenceFilter > 0) params.set("min_confidence", minConfidenceFilter.toString());
      params.set("limit", "100");
      const response = await fetch(`/api/parser/findings?${params.toString()}`, { cache: "no-store" });
      const envelope = await response.json();
      if (envelope.ok && envelope.data) {
        setFindings(envelope.data.items);
      } else {
        showToast("Failed to load findings", envelope.error?.message ?? "Unknown error", "destructive");
      }
    } catch (error) {
      showToast("Failed to load findings", error instanceof Error ? error.message : "Network error", "destructive");
    } finally {
      setIsLoadingFindings(false);
    }
  }, [showToast, findingTypeFilter, severityFilter, statusFilter, minConfidenceFilter]);

  const fetchRuns = useCallback(async () => {
    try {
      const response = await fetch("/api/parser/runs?limit=100", { cache: "no-store" });
      const envelope = await response.json();
      if (envelope.ok && envelope.data) {
        setRuns(envelope.data.items);
      } else {
        showToast("Failed to load extraction runs", envelope.error?.message ?? "Unknown error", "destructive");
      }
    } catch (error) {
      showToast("Failed to load extraction runs", error instanceof Error ? error.message : "Network error", "destructive");
    } finally {
      setIsLoadingRuns(false);
    }
  }, [showToast]);

  const refreshAll = useCallback(() => {
    fetchFindings();
    fetchRuns();
  }, [fetchFindings, fetchRuns]);

  const handleSelectFinding = useCallback(async (finding: ExtractedFindingRecord | null) => {
    setSelectedFinding(finding);
    if (finding?.raw_document_id) {
      try {
        const response = await fetch(`/api/parser/documents/${finding.raw_document_id}`, { cache: "no-store" });
        const envelope = await response.json();
        if (envelope.ok && envelope.data) {
          setSelectedDocument(envelope.data);
        } else {
          showToast("Failed to load document detail", envelope.error?.message ?? "Unknown error", "destructive");
          setSelectedDocument(null);
        }
      } catch (error) {
        showToast("Failed to load document detail", error instanceof Error ? error.message : "Network error", "destructive");
        setSelectedDocument(null);
      }
    } else {
      setSelectedDocument(null);
    }
  }, [showToast]);

  const handleReparse = async (documentId: string, forceDeterministic: boolean) => {
    setIsReparsing(documentId);
    try {
      const response = await fetch("/api/parser/parse", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ document_id: documentId, force_deterministic: forceDeterministic }),
      });
      const envelope = await response.json();
      if (envelope.ok) {
        showToast("Parse triggered", `Task ${envelope.data.task_id?.slice(0, 8) ?? "queued"}…`);
        refreshAll();
      } else {
        showToast("Failed to trigger parse", envelope.error?.message ?? "Unknown error", "destructive");
      }
    } catch (error) {
      showToast("Failed to trigger parse", error instanceof Error ? error.message : "Network error", "destructive");
    } finally {
      setIsReparsing(null);
    }
  };

  useEffect(() => {
    refreshAll();
    pollRef.current = setInterval(refreshAll, POLL_INTERVAL_MS);
    return () => {
      if (pollRef.current) clearInterval(pollRef.current);
    };
  }, [refreshAll]);

  const filteredFindings = useMemo(() => {
    return findings.filter((f) => {
      if (findingTypeFilter !== "all" && f.finding_type !== findingTypeFilter) return false;
      if (severityFilter !== "all" && f.severity !== severityFilter) return false;
      if (statusFilter !== "all" && f.status !== statusFilter) return false;
      if (f.confidence < minConfidenceFilter) return false;
      return true;
    });
  }, [findings, findingTypeFilter, severityFilter, statusFilter, minConfidenceFilter]);

  return (
    <div className="space-y-6" data-testid="darkweb-workspace">
      <ToastProvider>
        {toasts.map((toast) => (
          <Toast key={toast.id} variant={toast.variant}>
            <div className="grid gap-1">
              <ToastTitle className="font-medium">{toast.title}</ToastTitle>
              <ToastDescription className="text-sm">{toast.description}</ToastDescription>
            </div>
            <ToastClose />
          </Toast>
        ))}
        <ToastViewport />
      </ToastProvider>

      <Tabs defaultValue="findings" className="space-y-4" data-testid="darkweb-tabs">
        <TabsList>
          <TabsTrigger value="findings" data-testid="tab-findings">
            <Filter className="h-4 w-4 mr-1" />
            Extracted Findings
          </TabsTrigger>
          <TabsTrigger value="evidence" data-testid="tab-evidence">
            <FileText className="h-4 w-4 mr-1" />
            Evidence Viewer
          </TabsTrigger>
          <TabsTrigger value="runs" data-testid="tab-runs">
            <Shield className="h-4 w-4 mr-1" />
            Extraction Runs
          </TabsTrigger>
        </TabsList>

        <TabsContent value="findings" data-testid="tab-content-findings">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <CardTitle>AI-Extracted Findings</CardTitle>
              <Button variant="outline" size="sm" onClick={refreshAll} disabled={isLoadingFindings} data-testid="refresh-findings">
                <RefreshCw className={`h-4 w-4 ${isLoadingFindings ? "animate-spin" : ""}`} />
              </Button>
            </CardHeader>
            <CardContent>
              <div className="flex flex-wrap items-center gap-4 mb-4">
                <div className="flex items-center gap-2">
                  <Label htmlFor="finding-type-filter" className="text-sm">Type</Label>
                  <Select value={findingTypeFilter} onValueChange={setFindingTypeFilter} data-testid="finding-type-filter-select">
                    <SelectTrigger id="finding-type-filter" className="w-48">
                      <SelectValue placeholder="All" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All</SelectItem>
                      <SelectItem value="breach_exposure">Breach Exposure</SelectItem>
                      <SelectItem value="darkweb_mention">Dark Web Mention</SelectItem>
                      <SelectItem value="paste_leak">Paste Leak</SelectItem>
                      <SelectItem value="stealer_log">Stealer Log</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="flex items-center gap-2">
                  <Label htmlFor="severity-filter" className="text-sm">Severity</Label>
                  <Select value={severityFilter} onValueChange={setSeverityFilter} data-testid="severity-filter-select">
                    <SelectTrigger id="severity-filter" className="w-40">
                      <SelectValue placeholder="All" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All</SelectItem>
                      <SelectItem value="info">Info</SelectItem>
                      <SelectItem value="low">Low</SelectItem>
                      <SelectItem value="medium">Medium</SelectItem>
                      <SelectItem value="high">High</SelectItem>
                      <SelectItem value="critical">Critical</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="flex items-center gap-2">
                  <Label htmlFor="status-filter" className="text-sm">Status</Label>
                  <Select value={statusFilter} onValueChange={setStatusFilter} data-testid="status-filter-select">
                    <SelectTrigger id="status-filter" className="w-40">
                      <SelectValue placeholder="All" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All</SelectItem>
                      <SelectItem value="open">Open</SelectItem>
                      <SelectItem value="triaged">Triaged</SelectItem>
                      <SelectItem value="resolved">Resolved</SelectItem>
                      <SelectItem value="false_positive">False Positive</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="flex items-center gap-2">
                  <Label htmlFor="min-confidence-filter" className="text-sm">Min Confidence</Label>
                  <Input
                    id="min-confidence-filter"
                    type="number"
                    min="0"
                    max="1"
                    step="0.05"
                    value={minConfidenceFilter}
                    onChange={(e) => setMinConfidenceFilter(parseFloat(e.target.value) || 0)}
                    className="w-24"
                    data-testid="min-confidence-input"
                  />
                </div>
              </div>
              {isLoadingFindings ? (
                <div className="flex h-48 items-center justify-center" data-testid="findings-loading">
                  <Loader2 className="h-8 w-8 animate-spin text-slate-400" />
                </div>
              ) : (
                <ExtractedFindingsTable
                  findings={filteredFindings}
                  onSelect={handleSelectFinding}
                  selectedFindingId={selectedFinding?.id ?? null}
                />
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="evidence" data-testid="tab-content-evidence">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <CardTitle>Evidence Document Viewer</CardTitle>
              <Button variant="outline" size="sm" onClick={refreshAll} disabled={isLoadingFindings} data-testid="refresh-documents">
                <RefreshCw className={`h-4 w-4 ${isLoadingFindings ? "animate-spin" : ""}`} />
              </Button>
            </CardHeader>
            <CardContent>
              <EvidenceViewerPanel
                document={selectedDocument}
                onReparse={handleReparse}
                isReparsing={isReparsing}
              />
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="runs" data-testid="tab-content-runs">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <CardTitle>Extraction Runs (LLM Audit Trail)</CardTitle>
              <Button variant="outline" size="sm" onClick={refreshAll} disabled={isLoadingRuns} data-testid="refresh-runs">
                <RefreshCw className={`h-4 w-4 ${isLoadingRuns ? "animate-spin" : ""}`} />
              </Button>
            </CardHeader>
            <CardContent>
              {isLoadingRuns ? (
                <div className="flex h-48 items-center justify-center" data-testid="runs-loading">
                  <Loader2 className="h-8 w-8 animate-spin text-slate-400" />
                </div>
              ) : (
                <ExtractionRunsTable runs={runs} />
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}