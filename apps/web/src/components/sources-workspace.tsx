"use client";

import { useState, useEffect, useCallback, useRef } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell, TableFooter } from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { Label } from "@/components/ui/label";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/card";
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Separator } from "@/components/ui/separator";
import { Toast, ToastClose, ToastDescription, ToastProvider, ToastTitle, ToastViewport } from "@/components/ui/toast";
import { Loader2, X, Play, RefreshCw, CheckCircle, Wifi, Shield, Zap, Search, Clock, Brain, AlertTriangle } from "lucide-react";
import type {
  SourceRecord,
  CrawlJobRecord,
  SourceType,
  NetworkTier,
  CrawlJobStatus,
  SourceCandidateRecord,
  CandidateStatus,
  ScoutRunRecord,
} from "@sentinelforge/shared-ts";

const POLL_INTERVAL_MS = 3000;

interface ToastData {
  id: string;
  title: string;
  description: string;
  variant?: "default" | "destructive";
}

function formatBytes(bytes: number): string {
  if (bytes === 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + " " + sizes[i];
}

function getStatusBadge(status: CrawlJobStatus) {
  const variants: Record<CrawlJobStatus, "default" | "secondary" | "destructive" | "outline" | "success"> = {
    queued: "secondary",
    running: "default",
    succeeded: "success",
    failed: "destructive",
    cancelled: "outline",
  };
  return (
    <Badge variant={variants[status]} className="capitalize">
      {status}
    </Badge>
  );
}

function getNetworkTierBadge(tier: NetworkTier) {
  const configs: Record<NetworkTier, { label: string; icon: React.ReactNode; variant: "default" | "secondary" | "destructive" | "outline" }> = {
    clearnet: { label: "Clearnet", icon: <Wifi className="h-3 w-3" />, variant: "default" },
    tor_onion: { label: "Tor Onion", icon: <Shield className="h-3 w-3" />, variant: "secondary" },
    telegram_mtproto: { label: "Telegram MTProto", icon: <Zap className="h-3 w-3" />, variant: "outline" },
    local: { label: "Local", icon: <CheckCircle className="h-3 w-3" />, variant: "default" },
  };
  const { label, icon, variant } = configs[tier];
  return (
    <Badge variant={variant} className="gap-1">
      {icon}
      {label}
    </Badge>
  );
}

function getIsolationBadge(required: boolean) {
  return (
    <Badge variant={required ? "secondary" : "outline"} className="gap-1">
      <Shield className="h-3 w-3" />
      {required ? "Isolated" : "Shared"}
    </Badge>
  );
}

function getCandidateStatusBadge(status: CandidateStatus) {
  const variants: Record<CandidateStatus, "default" | "secondary" | "destructive" | "outline" | "success"> = {
    discovered: "secondary",
    pending_review: "default",
    approved: "success",
    rejected: "destructive",
    quarantined: "outline",
  };
  return (
    <Badge variant={variants[status]} className="capitalize">
      {status.replace("_", " ")}
    </Badge>
  );
}

function getScoreBadge(score: number) {
  const isAboveThreshold = score >= 0.5;
  return (
    <Badge variant={isAboveThreshold ? "success" : "secondary"}>
      {(score * 100).toFixed(0)}%
      {!isAboveThreshold && <span className="ml-1 text-xs text-amber-400">Below 0.5 threshold — blocked from approval</span>}
    </Badge>
  );
}

function getSignalBreakdown(hit: number, fresh: number, centrality: number) {
  return (
    <div className="flex items-center gap-2 text-xs">
      <span className="flex items-center gap-1 text-emerald-400" title={`Watch Term Hit Rate: ${(hit * 100).toFixed(0)}%`}>
        <CheckCircle className="h-3 w-3" />
        {(hit * 100).toFixed(0)}%
      </span>
      <span className="flex items-center gap-1 text-blue-400" title={`Freshness: ${(fresh * 100).toFixed(0)}%`}>
        <Clock className="h-3 w-3" />
        {(fresh * 100).toFixed(0)}%
      </span>
      <span className="flex items-center gap-1 text-purple-400" title={`Link Centrality: ${(centrality * 100).toFixed(0)}%`}>
        <Brain className="h-3 w-3" />
        {(centrality * 100).toFixed(0)}%
      </span>
    </div>
  );
}

function getDiscoveredViaBadge(via: string, query: string | null) {
  const icons: Record<string, React.ReactNode> = {
    query: <Search className="h-3 w-3" />,
    link_graph: <Brain className="h-3 w-3" />,
    seed: <AlertTriangle className="h-3 w-3" />,
  };
  const labels: Record<string, string> = {
    query: "Query",
    link_graph: "Link Graph",
    seed: "Seed",
  };
  return (
    <div className="flex items-center gap-1">
      <Badge variant="outline" className="gap-1">
        {icons[via] || <Search className="h-3 w-3" />}
        {labels[via] || via}
      </Badge>
      {query && <span className="text-xs text-slate-400 font-mono max-w-xs truncate">"{query}"</span>}
    </div>
  );
}

function SourceForm({ onSubmit, onCancel, initialData, isSubmitting }: {
  onSubmit: (data: SourceFormData) => void;
  onCancel: () => void;
  initialData?: Partial<SourceFormData>;
  isSubmitting: boolean;
}) {
  const [formData, setFormData] = useState<SourceFormData>({
    name: "",
    source_type: "paste_site",
    network_tier: "clearnet",
    canonical_url_or_handle: "",
    politeness_delay_seconds: 30,
    max_circuits_per_source: 1,
    clearnet_fallback_allowed: true,
    tor_circuit_isolation_required: false,
  });

  useEffect(() => {
    if (initialData) {
      setFormData(prev => ({ ...prev, ...initialData }));
    }
  }, [initialData]);

  const handleChange = (field: keyof SourceFormData, value: string | number | boolean) => {
    setFormData(prev => ({ ...prev, [field]: value }));
    
    // Onion-strict UI guard: disable clearnet fallback when tor_onion is selected
    if (field === "network_tier" && value === "tor_onion") {
      setFormData(prev => ({ ...prev, clearnet_fallback_allowed: false, tor_circuit_isolation_required: true }));
    }
    if (field === "network_tier" && value !== "tor_onion") {
      setFormData(prev => ({ ...prev, clearnet_fallback_allowed: true, tor_circuit_isolation_required: false }));
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    onSubmit(formData);
  };

  return (
    <form onSubmit={handleSubmit} className="space-y-4" data-testid="source-form">
      <div className="grid gap-4 md:grid-cols-2">
        <div>
          <Label htmlFor="name">Source Name *</Label>
          <Input
            id="name"
            value={formData.name}
            onChange={(e: React.ChangeEvent<HTMLInputElement>) => handleChange("name", e.target.value)}
            placeholder="e.g., BreachForum Mirror"
            required
            data-testid="source-name-input"
          />
        </div>
        <div>
          <Label htmlFor="source_type">Source Type *</Label>
          <Select value={formData.source_type} onValueChange={v => handleChange("source_type", v as SourceType)}>
            <SelectTrigger id="source_type" data-testid="source-type-select">
              <SelectValue placeholder="Select type" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="paste_site">Paste Site</SelectItem>
              <SelectItem value="breach_forum">Breach Forum</SelectItem>
              <SelectItem value="leak_forum">Leak Forum</SelectItem>
              <SelectItem value="market_listing">Market Listing</SelectItem>
              <SelectItem value="telegram_channel">Telegram Channel</SelectItem>
              <SelectItem value="hibp_feed">HIBP Feed</SelectItem>
              <SelectItem value="local_corpus">Local Corpus</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div>
          <Label htmlFor="network_tier">Network Tier *</Label>
          <Select value={formData.network_tier} onValueChange={v => handleChange("network_tier", v as NetworkTier)}>
            <SelectTrigger id="network_tier" data-testid="network-tier-select">
              <SelectValue placeholder="Select tier" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="clearnet">Clearnet</SelectItem>
              <SelectItem value="tor_onion">Tor Onion</SelectItem>
              <SelectItem value="telegram_mtproto">Telegram MTProto</SelectItem>
              <SelectItem value="local">Local</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="md:col-span-2">
          <Label htmlFor="canonical_url_or_handle">Canonical URL or Handle *</Label>
          <Input
            id="canonical_url_or_handle"
            value={formData.canonical_url_or_handle}
            onChange={(e: React.ChangeEvent<HTMLInputElement>) => handleChange("canonical_url_or_handle", e.target.value)}
            placeholder="https://example.onion or @channel_handle"
            required
            data-testid="canonical-url-input"
          />
        </div>
        <div>
          <Label htmlFor="politeness_delay_seconds">Politeness Delay (seconds) *</Label>
          <Input
            id="politeness_delay_seconds"
            type="number"
            min="0"
            max="3600"
            value={formData.politeness_delay_seconds}
            onChange={(e: React.ChangeEvent<HTMLInputElement>) => handleChange("politeness_delay_seconds", parseInt(e.target.value) || 0)}
            data-testid="politeness-delay-input"
          />
        </div>
        <div>
          <Label htmlFor="max_circuits_per_source">Max Circuits per Source *</Label>
          <Input
            id="max_circuits_per_source"
            type="number"
            min="1"
            max="10"
            value={formData.max_circuits_per_source}
            onChange={(e: React.ChangeEvent<HTMLInputElement>) => handleChange("max_circuits_per_source", parseInt(e.target.value) || 1)}
            data-testid="max-circuits-input"
          />
        </div>
      </div>
      
      <Separator className="my-4" />
      
      <div className="grid gap-4 md:grid-cols-2">
        <div className="flex items-center gap-3">
          <Switch
            id="clearnet_fallback_allowed"
            checked={formData.clearnet_fallback_allowed}
            onCheckedChange={(checked: boolean) => handleChange("clearnet_fallback_allowed", checked)}
            disabled={formData.network_tier === "tor_onion"}
            data-testid="clearnet-fallback-switch"
          />
          <Label htmlFor="clearnet_fallback_allowed" className="cursor-pointer">
            Clearnet Fallback Allowed
            {formData.network_tier === "tor_onion" && (
              <span className="ml-2 text-xs text-amber-400">(disabled for Tor Onion)</span>
            )}
          </Label>
        </div>
        <div className="flex items-center gap-3">
          <Switch
            id="tor_circuit_isolation_required"
            checked={formData.tor_circuit_isolation_required}
            onCheckedChange={(checked: boolean) => handleChange("tor_circuit_isolation_required", checked)}
            data-testid="isolation-switch"
          />
          <Label htmlFor="tor_circuit_isolation_required" className="cursor-pointer">
            Tor Circuit Isolation Required
          </Label>
        </div>
      </div>

      <div className="flex gap-3 pt-4">
        <Button type="submit" disabled={isSubmitting} data-testid="source-form-submit">
          {isSubmitting ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : null}
          Register Source
        </Button>
        <Button type="button" variant="outline" onClick={onCancel} data-testid="source-form-cancel">
          Cancel
        </Button>
      </div>
    </form>
  );
}

interface SourceFormData {
  name: string;
  source_type: SourceType;
  network_tier: NetworkTier;
  canonical_url_or_handle: string;
  politeness_delay_seconds: number;
  max_circuits_per_source: number;
  clearnet_fallback_allowed: boolean;
  tor_circuit_isolation_required: boolean;
}

function SourcesTable({ sources, onStartCrawl, isStartingCrawl }: {
  sources: SourceRecord[];
  onStartCrawl: (sourceId: string) => void;
  isStartingCrawl: string | null;
}) {
  return (
    <div className="overflow-x-auto" data-testid="sources-table">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Name</TableHead>
            <TableHead>Type</TableHead>
            <TableHead>Network Tier</TableHead>
            <TableHead>Isolation</TableHead>
            <TableHead>Politeness (s)</TableHead>
            <TableHead>Score</TableHead>
            <TableHead>Enabled</TableHead>
            <TableHead className="text-right">Actions</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {sources.map(source => (
            <TableRow key={source.id} data-testid={`source-row-${source.id}`}>
              <TableCell className="font-mono text-sm">{source.name}</TableCell>
              <TableCell>
                <Badge variant="outline">{source.source_type}</Badge>
              </TableCell>
              <TableCell>{getNetworkTierBadge(source.network_tier)}</TableCell>
              <TableCell>{getIsolationBadge(source.tor_circuit_isolation_required)}</TableCell>
              <TableCell className="font-mono">{source.politeness_delay_seconds}</TableCell>
              <TableCell>
                <Badge variant={source.composite_score >= 0.5 ? "success" : "secondary"}>
                  {(source.composite_score * 100).toFixed(0)}%
                </Badge>
              </TableCell>
              <TableCell>
                <Badge variant={source.enabled ? "success" : "outline"}>
                  {source.enabled ? "Active" : "Disabled"}
                </Badge>
              </TableCell>
              <TableCell className="text-right">
                <Button
                  size="sm"
                  variant={source.enabled ? "default" : "outline"}
                  onClick={() => onStartCrawl(source.id)}
                  disabled={!source.enabled || isStartingCrawl === source.id}
                  data-testid={`start-crawl-${source.id}`}
                >
                  {isStartingCrawl === source.id ? (
                    <Loader2 className="h-4 w-4 animate-spin" />
                  ) : (
                    <>
                      <Play className="h-4 w-4 mr-1" />
                      Start Crawl
                    </>
                  )}
                </Button>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
        <TableFooter>
          <TableRow>
            <TableCell colSpan={8} className="text-slate-400">
              {sources.length === 0 ? "No approved sources found. Register a new source to get started." : `${sources.length} approved source(s)`}
            </TableCell>
          </TableRow>
        </TableFooter>
      </Table>
    </div>
  );
}

function ScoutCandidatesTable({
  candidates,
  onApprove,
  onReject,
  onQuarantine,
  isApproveOpen,
  approveCandidate,
  isSubmittingAction,
}: {
  candidates: SourceCandidateRecord[];
  onApprove: (candidate: SourceCandidateRecord | { candidate: SourceCandidateRecord; name: string; politeness_delay_seconds: number; max_circuits_per_source: number; enabled: boolean }) => void;
  onReject: (candidateId: string, reason?: string) => void;
  onQuarantine: (candidateId: string, reason?: string) => void;
  isApproveOpen: string | null;
  approveCandidate: SourceCandidateRecord | null;
  isSubmittingAction: string | null;
}) {
  return (
    <div className="overflow-x-auto" data-testid="scout-candidates-table">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>URL / Handle</TableHead>
            <TableHead>Type</TableHead>
            <TableHead>Network Tier</TableHead>
            <TableHead>Score</TableHead>
            <TableHead>Signals</TableHead>
            <TableHead>Discovered Via</TableHead>
            <TableHead>Reasoning</TableHead>
            <TableHead>Status</TableHead>
            <TableHead className="text-right">Actions</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {candidates.map(candidate => {
            const isApproved = candidate.status === "approved";
            const isQuarantined = candidate.status === "quarantined";
            const isBelowThreshold = candidate.composite_score < 0.5;
            const approveDisabled = isBelowThreshold || isApproved || isQuarantined;
            const showApproveForm = isApproveOpen === candidate.id && approveCandidate === candidate;
            
            return (
              <TableRow key={candidate.id} data-testid={`candidate-row-${candidate.id}`}>
                <TableCell className="font-mono text-sm max-w-md truncate">{candidate.canonical_url_or_handle}</TableCell>
                <TableCell>
                  <Badge variant="outline">{candidate.source_type}</Badge>
                </TableCell>
                <TableCell>{getNetworkTierBadge(candidate.network_tier)}</TableCell>
                <TableCell>{getScoreBadge(candidate.composite_score)}</TableCell>
                <TableCell>
                  {getSignalBreakdown(candidate.watch_term_hit_rate, candidate.freshness_score, candidate.link_centrality_score)}
                </TableCell>
                <TableCell>{getDiscoveredViaBadge(candidate.discovered_via, candidate.discovery_query)}</TableCell>
                <TableCell className="max-w-md truncate text-slate-300">{candidate.reasoning}</TableCell>
                <TableCell>{getCandidateStatusBadge(candidate.status)}</TableCell>
                <TableCell className="text-right">
                  {showApproveForm && (
                    <CandidateApproveForm
                      candidate={candidate}
                      onSubmit={onApprove}
                      onCancel={() => onApprove({ candidate: { id: "", source_type: "paste_site", network_tier: "clearnet", canonical_url_or_handle: "", discovered_via: "query", discovery_query: null, reasoning: "", watch_term_hit_rate: 0, freshness_score: 0, link_centrality_score: 0, composite_score: 0, admission_threshold: 0.5, auto_scrape_eligible: false, status: "discovered", tor_circuit_isolation_required: false, evidence_doc_ids: [], llm_run_id: null, discovered_at: "" } as SourceCandidateRecord, name: "", politeness_delay_seconds: 0, max_circuits_per_source: 0, enabled: false })}
                      isSubmitting={isSubmittingAction === candidate.id}
                    />
                  )}
                  {!showApproveForm && (
                    <div className="flex items-center justify-end gap-2">
                      <Button
                        size="sm"
                        variant={approveDisabled ? "outline" : "default"}
                        onClick={() => onApprove(candidate)}
                        disabled={approveDisabled || isSubmittingAction !== null}
                        data-testid={`approve-candidate-${candidate.id}`}
                      >
                        {isSubmittingAction === candidate.id ? (
                          <Loader2 className="h-4 w-4 animate-spin" />
                        ) : (
                          <>
                            <CheckCircle className="h-4 w-4 mr-1" />
                            Approve
                          </>
                        )}
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => onReject(candidate.id)}
                        disabled={isApproved || isSubmittingAction !== null}
                        data-testid={`reject-candidate-${candidate.id}`}
                      >
                        <X className="h-4 w-4 mr-1" />
                        Reject
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => onQuarantine(candidate.id)}
                        disabled={isApproved || isSubmittingAction !== null}
                        data-testid={`quarantine-candidate-${candidate.id}`}
                      >
                        <AlertTriangle className="h-4 w-4 mr-1" />
                        Quarantine
                      </Button>
                    </div>
                  )}
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
        <TableFooter>
          <TableRow>
            <TableCell colSpan={9} className="text-slate-400">
              {candidates.length === 0 ? "No candidates found. Run AI Scout Discovery to find new sources." : `${candidates.length} candidate(s)`}
            </TableCell>
          </TableRow>
        </TableFooter>
      </Table>
    </div>
  );
}

function CandidateApproveForm({
  candidate,
  onSubmit,
  onCancel,
  isSubmitting,
}: {
  candidate: SourceCandidateRecord;
  onSubmit: (data: { candidate: SourceCandidateRecord; name: string; politeness_delay_seconds: number; max_circuits_per_source: number; enabled: boolean }) => void;
  onCancel: () => void;
  isSubmitting: boolean;
}) {
  const [formData, setFormData] = useState({
    name: candidate.canonical_url_or_handle,
    politeness_delay_seconds: 30,
    max_circuits_per_source: candidate.network_tier === "tor_onion" ? 3 : 1,
    enabled: true,
  });

  const handleChange = (field: string, value: string | number | boolean) => {
    setFormData(prev => ({ ...prev, [field]: value }));
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    onSubmit({ candidate, ...formData });
  };

  return (
    <form onSubmit={handleSubmit} className="flex items-center gap-2 p-2 bg-slate-800/50 rounded border">
      <div className="flex items-center gap-2">
        <Label htmlFor="approve-name" className="text-xs">Name</Label>
        <Input
          id="approve-name"
          value={formData.name}
          onChange={(e) => handleChange("name", e.target.value)}
          className="w-48 text-xs"
          data-testid="approve-name-input"
        />
      </div>
      <div className="flex items-center gap-2">
        <Label htmlFor="approve-politeness" className="text-xs">Politeness (s)</Label>
        <Input
          id="approve-politeness"
          type="number"
          min="1"
          max="86400"
          value={formData.politeness_delay_seconds}
          onChange={(e) => handleChange("politeness_delay_seconds", parseInt(e.target.value) || 1)}
          className="w-24 text-xs"
          data-testid="approve-politeness-input"
        />
      </div>
      <div className="flex items-center gap-2">
        <Label htmlFor="approve-circuits" className="text-xs">Max Circuits</Label>
        <Input
          id="approve-circuits"
          type="number"
          min={candidate.network_tier === "tor_onion" ? 1 : 0}
          max={candidate.network_tier === "telegram_mtproto" || candidate.network_tier === "local" ? 0 : 8}
          value={formData.max_circuits_per_source}
          onChange={(e) => handleChange("max_circuits_per_source", parseInt(e.target.value) || 1)}
          className="w-20 text-xs"
          data-testid="approve-circuits-input"
        />
      </div>
      <div className="flex items-center gap-2">
        <input
          type="checkbox"
          id="approve-enabled"
          checked={formData.enabled}
          onChange={(e) => handleChange("enabled", e.target.checked)}
          data-testid="approve-enabled-checkbox"
        />
        <Label htmlFor="approve-enabled" className="text-xs cursor-pointer">Enabled</Label>
      </div>
      <Button type="submit" size="sm" disabled={isSubmitting} data-testid="approve-form-submit">
        {isSubmitting ? <Loader2 className="h-4 w-4 animate-spin" /> : "Confirm"}
      </Button>
      <Button type="button" size="sm" variant="ghost" onClick={onCancel} data-testid="approve-form-cancel">
        <X className="h-4 w-4" />
      </Button>
    </form>
  );
}

function ScoutRunsTable({ runs }: { runs: ScoutRunRecord[] }) {
  return (
    <div className="overflow-x-auto" data-testid="scout-runs-table">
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
          {runs.map(run => (
            <TableRow key={run.id} data-testid={`scout-run-row-${run.id}`}>
              <TableCell className="font-mono text-xs">{new Date(run.created_at).toLocaleString()}</TableCell>
              <TableCell className="font-mono text-sm">{run.provider} / {run.model}</TableCell>
              <TableCell>
                <Badge variant="outline" className="capitalize">{run.effort}</Badge>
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
              {runs.length === 0 ? "No discovery runs yet. Run AI Scout Discovery to see audit trail." : `${runs.length} run(s) logged`}
            </TableCell>
          </TableRow>
        </TableFooter>
      </Table>
    </div>
  );
}

function CrawlJobsTable({ jobs, onCancel, isCancelling }: {
  jobs: CrawlJobRecord[];
  onCancel: (jobId: string) => void;
  isCancelling: string | null;
}) {
  const activeJobs = jobs.filter(j => j.status === "queued" || j.status === "running");
  const completedJobs = jobs.filter(j => j.status === "succeeded" || j.status === "failed" || j.status === "cancelled");

  return (
    <div className="overflow-x-auto" data-testid="crawl-jobs-table">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Status</TableHead>
            <TableHead>Source ID</TableHead>
            <TableHead>Tor Circuit ID</TableHead>
            <TableHead>Pages Fetched</TableHead>
            <TableHead>Bytes Archived</TableHead>
            <TableHead>Error Detail</TableHead>
            <TableHead>Started</TableHead>
            <TableHead>Finished</TableHead>
            <TableHead className="text-right">Actions</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {activeJobs.length > 0 && (
            <>
              <TableRow>
                <TableCell colSpan={9} className="font-medium text-slate-300 py-2">Active Jobs</TableCell>
              </TableRow>
              {activeJobs.map(job => (
                <TableRow key={job.id} data-testid={`crawl-job-row-${job.id}`}>
                  <TableCell>{getStatusBadge(job.status)}</TableCell>
                  <TableCell className="font-mono text-sm">{job.source_id.slice(0, 8)}…</TableCell>
                  <TableCell className="font-mono text-sm">
                    {job.tor_circuit_id ? (
                      <span className="flex items-center gap-1 text-emerald-400">
                        <Wifi className="h-3 w-3" />
                        {job.tor_circuit_id.slice(0, 12)}…
                      </span>
                    ) : (
                      <span className="text-slate-500">—</span>
                    )}
                  </TableCell>
                  <TableCell className="font-mono">{job.pages_fetched}</TableCell>
                  <TableCell className="font-mono">{formatBytes(job.bytes_archived)}</TableCell>
                  <TableCell className="max-w-xs truncate text-slate-400">{job.error_detail ?? "—"}</TableCell>
                  <TableCell className="font-mono text-xs">{job.started_at ? new Date(job.started_at).toLocaleTimeString() : "—"}</TableCell>
                  <TableCell className="font-mono text-xs">{job.finished_at ? new Date(job.finished_at).toLocaleTimeString() : "—"}</TableCell>
                  <TableCell className="text-right">
                    {(job.status === "queued" || job.status === "running") && (
                      <Button
                        size="sm"
                        variant="destructive"
                        onClick={() => onCancel(job.id)}
                        disabled={isCancelling === job.id}
                        data-testid={`cancel-job-${job.id}`}
                      >
                        {isCancelling === job.id ? (
                          <Loader2 className="h-4 w-4 animate-spin" />
                        ) : (
                          <>
                            <X className="h-4 w-4 mr-1" />
                            Cancel
                          </>
                        )}
                      </Button>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </>
          )}
          {completedJobs.length > 0 && (
            <>
              <TableRow>
                <TableCell colSpan={9} className="font-medium text-slate-300 py-2 border-t">Completed Jobs</TableCell>
              </TableRow>
              {completedJobs.slice(0, 20).map(job => (
                <TableRow key={job.id} data-testid={`crawl-job-row-${job.id}`}>
                  <TableCell>{getStatusBadge(job.status)}</TableCell>
                  <TableCell className="font-mono text-sm">{job.source_id.slice(0, 8)}…</TableCell>
                  <TableCell className="font-mono text-sm">
                    {job.tor_circuit_id ? (
                      <span className="flex items-center gap-1">
                        <Wifi className="h-3 w-3" />
                        {job.tor_circuit_id.slice(0, 12)}…
                      </span>
                    ) : (
                      <span className="text-slate-500">—</span>
                    )}
                  </TableCell>
                  <TableCell className="font-mono">{job.pages_fetched}</TableCell>
                  <TableCell className="font-mono">{formatBytes(job.bytes_archived)}</TableCell>
                  <TableCell className="max-w-xs truncate text-slate-400">{job.error_detail ?? "—"}</TableCell>
                  <TableCell className="font-mono text-xs">{job.started_at ? new Date(job.started_at).toLocaleTimeString() : "—"}</TableCell>
                  <TableCell className="font-mono text-xs">{job.finished_at ? new Date(job.finished_at).toLocaleTimeString() : "—"}</TableCell>
                  <TableCell className="text-right">
                    <Button size="sm" variant="ghost" disabled data-testid={`cancel-job-${job.id}-disabled`}>
                      —
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </>
          )}
        </TableBody>
        <TableFooter>
          <TableRow>
            <TableCell colSpan={9} className="text-slate-400">
              {jobs.length === 0 ? "No crawl jobs yet. Start a crawl from the Sources tab." : `${activeJobs.length} active, ${completedJobs.length} completed`}
            </TableCell>
          </TableRow>
        </TableFooter>
      </Table>
    </div>
  );
}

export function SourcesWorkspace() {
  const [sources, setSources] = useState<SourceRecord[]>([]);
  const [jobs, setJobs] = useState<CrawlJobRecord[]>([]);
  const [candidates, setCandidates] = useState<SourceCandidateRecord[]>([]);
  const [runs, setRuns] = useState<ScoutRunRecord[]>([]);
  const [isLoadingSources, setIsLoadingSources] = useState(true);
  const [isLoadingJobs, setIsLoadingJobs] = useState(true);
  const [isLoadingCandidates, setIsLoadingCandidates] = useState(true);
  const [isLoadingRuns, setIsLoadingRuns] = useState(true);
  const [isSubmittingSource, setIsSubmittingSource] = useState(false);
  const [isStartingCrawl, setIsStartingCrawl] = useState<string | null>(null);
  const [isCancelling, setIsCancelling] = useState<string | null>(null);
  const [isSubmittingAction, setIsSubmittingAction] = useState<string | null>(null);
  const [isApproveOpen, setIsApproveOpen] = useState<string | null>(null);
  const [approveCandidate, setApproveCandidate] = useState<SourceCandidateRecord | null>(null);
  const [discoverIncludeSeeds, setDiscoverIncludeSeeds] = useState(false);
  const [candidateStatusFilter, setCandidateStatusFilter] = useState<string>("all");
  const [candidateMinScore, setCandidateMinScore] = useState<number>(0);
  const [toasts, setToasts] = useState<ToastData[]>([]);
  const pollRef = useRef<NodeJS.Timeout | null>(null);

  const showToast = useCallback((title: string, description: string, variant: "default" | "destructive" = "default") => {
    const id = Math.random().toString(36).slice(2);
    setToasts(prev => [...prev, { id, title, description, variant }]);
    setTimeout(() => setToasts(prev => prev.filter(t => t.id !== id)), 5000);
  }, []);

  const fetchSourcesData = useCallback(async () => {
    try {
      const response = await fetch("/api/sources", { cache: "no-store" });
      const envelope = await response.json();
      if (envelope.ok && envelope.data) {
        setSources(envelope.data.items);
      } else {
        showToast("Failed to load sources", envelope.error?.message ?? "Unknown error", "destructive");
      }
    } catch (error) {
      showToast("Failed to load sources", error instanceof Error ? error.message : "Network error", "destructive");
    } finally {
      setIsLoadingSources(false);
    }
  }, [showToast]);

  const fetchJobsData = useCallback(async () => {
    try {
      const response = await fetch("/api/crawl-jobs", { cache: "no-store" });
      const envelope = await response.json();
      if (envelope.ok && envelope.data) {
        setJobs(envelope.data.items);
      } else {
        showToast("Failed to load crawl jobs", envelope.error?.message ?? "Unknown error", "destructive");
      }
    } catch (error) {
      showToast("Failed to load crawl jobs", error instanceof Error ? error.message : "Network error", "destructive");
    } finally {
      setIsLoadingJobs(false);
    }
  }, [showToast]);

  const fetchCandidatesData = useCallback(async () => {
    try {
      const params = new URLSearchParams();
      if (candidateStatusFilter !== "all") params.set("status", candidateStatusFilter);
      if (candidateMinScore > 0) params.set("min_score", candidateMinScore.toString());
      const response = await fetch(`/api/scout/candidates?${params.toString()}`, { cache: "no-store" });
      const envelope = await response.json();
      if (envelope.ok && envelope.data) {
        setCandidates(envelope.data.items);
      } else {
        showToast("Failed to load scout candidates", envelope.error?.message ?? "Unknown error", "destructive");
      }
    } catch (error) {
      showToast("Failed to load scout candidates", error instanceof Error ? error.message : "Network error", "destructive");
    } finally {
      setIsLoadingCandidates(false);
    }
  }, [showToast, candidateStatusFilter, candidateMinScore]);

  const fetchRunsData = useCallback(async () => {
    try {
      const response = await fetch("/api/scout/runs", { cache: "no-store" });
      const envelope = await response.json();
      if (envelope.ok && envelope.data) {
        setRuns(envelope.data.items);
      } else {
        showToast("Failed to load scout runs", envelope.error?.message ?? "Unknown error", "destructive");
      }
    } catch (error) {
      showToast("Failed to load scout runs", error instanceof Error ? error.message : "Network error", "destructive");
    } finally {
      setIsLoadingRuns(false);
    }
  }, [showToast]);

  const refreshAll = useCallback(() => {
    fetchSourcesData();
    fetchJobsData();
    fetchCandidatesData();
    fetchRunsData();
  }, [fetchSourcesData, fetchJobsData, fetchCandidatesData, fetchRunsData]);

  useEffect(() => {
    refreshAll();
    pollRef.current = setInterval(refreshAll, POLL_INTERVAL_MS);
    return () => {
      if (pollRef.current) clearInterval(pollRef.current);
    };
  }, [refreshAll]);

  const handleSourceSubmit = async (data: SourceFormData) => {
    setIsSubmittingSource(true);
    try {
      const response = await fetch("/api/sources", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(data),
      });
      const envelope = await response.json();
      if (envelope.ok) {
        showToast("Source registered", `"${data.name}" has been added to the registry.`);
        fetchSourcesData();
      } else {
        showToast("Failed to register source", envelope.error?.message ?? "Unknown error", "destructive");
      }
    } catch (error) {
      showToast("Failed to register source", error instanceof Error ? error.message : "Network error", "destructive");
    } finally {
      setIsSubmittingSource(false);
    }
  };

  const handleStartCrawl = async (sourceId: string) => {
    setIsStartingCrawl(sourceId);
    try {
      const response = await fetch("/api/crawl-jobs", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ source_id: sourceId }),
      });
      const envelope = await response.json();
      if (envelope.ok) {
        showToast("Crawl started", `Job ${envelope.data.id.slice(0, 8)}… queued for source.`);
        fetchJobsData();
      } else {
        showToast("Failed to start crawl", envelope.error?.message ?? "Unknown error", "destructive");
      }
    } catch (error) {
      showToast("Failed to start crawl", error instanceof Error ? error.message : "Network error", "destructive");
    } finally {
      setIsStartingCrawl(null);
    }
  };

  const handleCancelJob = async (jobId: string) => {
    setIsCancelling(jobId);
    try {
      const response = await fetch(`/api/crawl-jobs/${encodeURIComponent(jobId)}/cancel`, {
        method: "POST",
      });
      const envelope = await response.json();
      if (envelope.ok) {
        showToast("Job cancelled", `Job ${jobId.slice(0, 8)}… has been cancelled.`);
        fetchJobsData();
      } else {
        showToast("Failed to cancel job", envelope.error?.message ?? "Unknown error", "destructive");
      }
    } catch (error) {
      showToast("Failed to cancel job", error instanceof Error ? error.message : "Network error", "destructive");
    } finally {
      setIsCancelling(null);
    }
  };

  const handleDiscover = async () => {
    setIsSubmittingAction("discover");
    try {
      const response = await fetch("/api/scout/discover", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ include_seeds: discoverIncludeSeeds }),
      });
      const envelope = await response.json();
      if (envelope.ok && envelope.data) {
        if (envelope.data.status === "queued") {
          showToast("Discovery queued", `Task ${envelope.data.task_id?.slice(0, 8) ?? "unknown"}… started.`);
        } else {
          showToast("Discovery unavailable", envelope.data.detail ?? "Scout service is not available", "destructive");
        }
        fetchCandidatesData();
        fetchRunsData();
      } else {
        showToast("Failed to start discovery", envelope.error?.message ?? "Unknown error", "destructive");
      }
    } catch (error) {
      showToast("Failed to start discovery", error instanceof Error ? error.message : "Network error", "destructive");
    } finally {
      setIsSubmittingAction(null);
    }
  };

  const handleApproveCandidate = async (candidate: SourceCandidateRecord | { candidate: SourceCandidateRecord; name: string; politeness_delay_seconds: number; max_circuits_per_source: number; enabled: boolean }) => {
    // Check if it's the form data object (has a nested candidate property)
    if ("candidate" in candidate) {
      const formData = candidate;
      const cand = formData.candidate;
      // Check for cancel signal (empty id)
      if (!cand.id) {
        setIsApproveOpen(null);
        setApproveCandidate(null);
        return;
      }
      setIsSubmittingAction(cand.id);
      try {
        const response = await fetch(`/api/scout/candidates/${encodeURIComponent(cand.id)}/approve`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ name: formData.name, politeness_delay_seconds: formData.politeness_delay_seconds, max_circuits_per_source: formData.max_circuits_per_source, enabled: formData.enabled }),
        });
        const envelope = await response.json();
        if (envelope.ok) {
          showToast("Candidate approved", `"${formData.name}" has been registered as a source.`);
          fetchSourcesData();
          fetchCandidatesData();
        } else {
          showToast("Failed to approve candidate", envelope.error?.message ?? "Unknown error", "destructive");
        }
      } catch (error) {
        showToast("Failed to approve candidate", error instanceof Error ? error.message : "Network error", "destructive");
      } finally {
        setIsSubmittingAction(null);
        setIsApproveOpen(null);
        setApproveCandidate(null);
      }
    } else {
      // It's a SourceCandidateRecord, open the approval form
      if (!candidate) {
        setIsApproveOpen(null);
        setApproveCandidate(null);
        return;
      }
      setIsApproveOpen(candidate.id);
      setApproveCandidate(candidate);
    }
  };

  const handleRejectCandidate = async (candidateId: string, reason?: string) => {
    setIsSubmittingAction(candidateId);
    try {
      const response = await fetch(`/api/scout/candidates/${encodeURIComponent(candidateId)}/reject`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ reason }),
      });
      const envelope = await response.json();
      if (envelope.ok) {
        showToast("Candidate rejected", "Candidate has been rejected.");
        fetchCandidatesData();
      } else {
        showToast("Failed to reject candidate", envelope.error?.message ?? "Unknown error", "destructive");
      }
    } catch (error) {
      showToast("Failed to reject candidate", error instanceof Error ? error.message : "Network error", "destructive");
    } finally {
      setIsSubmittingAction(null);
    }
  };

  const handleQuarantineCandidate = async (candidateId: string, reason?: string) => {
    setIsSubmittingAction(candidateId);
    try {
      const response = await fetch(`/api/scout/candidates/${encodeURIComponent(candidateId)}/quarantine`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ reason }),
      });
      const envelope = await response.json();
      if (envelope.ok) {
        showToast("Candidate quarantined", "Candidate has been quarantined.");
        fetchCandidatesData();
      } else {
        showToast("Failed to quarantine candidate", envelope.error?.message ?? "Unknown error", "destructive");
      }
    } catch (error) {
      showToast("Failed to quarantine candidate", error instanceof Error ? error.message : "Network error", "destructive");
    } finally {
      setIsSubmittingAction(null);
    }
  };

  return (
    <div className="space-y-6" data-testid="sources-workspace">
      <ToastProvider>
        {toasts.map(toast => (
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

      <Tabs defaultValue="sources" className="space-y-4" data-testid="sources-tabs">
        <TabsList>
          <TabsTrigger value="sources" data-testid="tab-sources">
            Approved Sources
          </TabsTrigger>
          <TabsTrigger value="register" data-testid="tab-register">
            Register Source
          </TabsTrigger>
          <TabsTrigger value="jobs" data-testid="tab-jobs">
            Crawl Jobs Queue
          </TabsTrigger>
          <TabsTrigger value="scout" data-testid="tab-scout">
            AI Scout Queue
          </TabsTrigger>
          <TabsTrigger value="scout-runs" data-testid="tab-scout-runs">
            Discovery Runs
          </TabsTrigger>
        </TabsList>

        <TabsContent value="sources" data-testid="tab-content-sources">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <CardTitle>Approved Crawl Sources</CardTitle>
              <div className="flex items-center gap-2">
                <Button variant="outline" size="sm" onClick={refreshAll} disabled={isLoadingSources} data-testid="refresh-sources">
                  <RefreshCw className={`h-4 w-4 ${isLoadingSources ? "animate-spin" : ""}`} />
                </Button>
                <Button onClick={() => {}} data-testid="add-source-btn">
                  <span className="mr-1">+</span> Add Source
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              {isLoadingSources ? (
                <div className="flex h-48 items-center justify-center" data-testid="sources-loading">
                  <Loader2 className="h-8 w-8 animate-spin text-slate-400" />
                </div>
              ) : (
                <SourcesTable
                  sources={sources}
                  onStartCrawl={handleStartCrawl}
                  isStartingCrawl={isStartingCrawl}
                />
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="register" data-testid="tab-content-register">
          <Card>
            <CardHeader>
              <CardTitle>Register New Defensive Source</CardTitle>
            </CardHeader>
            <CardContent>
              <Alert variant="outline" className="mb-4">
                <AlertTitle>Onion-Strict Policy</AlertTitle>
                <AlertDescription>
                  When registering a <strong>Tor Onion</strong> source, clearnet fallback is automatically disabled
                  and circuit isolation is enforced. This ensures all traffic routes exclusively through Tor.
                </AlertDescription>
              </Alert>
              <SourceForm
                onSubmit={handleSourceSubmit}
                onCancel={() => {}}
                isSubmitting={isSubmittingSource}
              />
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="jobs" data-testid="tab-content-jobs">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <CardTitle>Live Crawl Jobs Queue</CardTitle>
              <Button variant="outline" size="sm" onClick={refreshAll} disabled={isLoadingJobs} data-testid="refresh-jobs">
                <RefreshCw className={`h-4 w-4 ${isLoadingJobs ? "animate-spin" : ""}`} />
              </Button>
            </CardHeader>
            <CardContent>
              {isLoadingJobs ? (
                <div className="flex h-48 items-center justify-center" data-testid="jobs-loading">
                  <Loader2 className="h-8 w-8 animate-spin text-slate-400" />
                </div>
              ) : (
                <CrawlJobsTable
                  jobs={jobs}
                  onCancel={handleCancelJob}
                  isCancelling={isCancelling}
                />
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="scout" data-testid="tab-content-scout">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <CardTitle>AI Scout Candidate Queue</CardTitle>
              <div className="flex items-center gap-2">
                <Button variant="outline" size="sm" onClick={refreshAll} disabled={isLoadingCandidates} data-testid="refresh-candidates">
                  <RefreshCw className={`h-4 w-4 ${isLoadingCandidates ? "animate-spin" : ""}`} />
                </Button>
                <Button onClick={handleDiscover} disabled={isSubmittingAction === "discover"} data-testid="run-discovery-btn">
                  {isSubmittingAction === "discover" ? (
                    <Loader2 className="h-4 w-4 animate-spin mr-2" />
                  ) : (
                    <>
                      <Brain className="h-4 w-4 mr-1" />
                      Run AI Scout Discovery
                    </>
                  )}
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              <div className="flex flex-wrap items-center gap-4 mb-4">
                <div className="flex items-center gap-2">
                  <Label htmlFor="status-filter" className="text-sm">Status</Label>
                  <Select value={candidateStatusFilter} onValueChange={setCandidateStatusFilter} data-testid="status-filter-select">
                    <SelectTrigger id="status-filter" className="w-40">
                      <SelectValue placeholder="All" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All</SelectItem>
                      <SelectItem value="discovered">Discovered</SelectItem>
                      <SelectItem value="pending_review">Pending Review</SelectItem>
                      <SelectItem value="approved">Approved</SelectItem>
                      <SelectItem value="rejected">Rejected</SelectItem>
                      <SelectItem value="quarantined">Quarantined</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="flex items-center gap-2">
                  <Label htmlFor="min-score-filter" className="text-sm">Min Score</Label>
                  <Input
                    id="min-score-filter"
                    type="number"
                    min="0"
                    max="1"
                    step="0.05"
                    value={candidateMinScore}
                    onChange={(e) => setCandidateMinScore(parseFloat(e.target.value) || 0)}
                    className="w-24"
                    data-testid="min-score-input"
                  />
                </div>
                <div className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    id="include-seeds"
                    checked={discoverIncludeSeeds}
                    onChange={(e) => setDiscoverIncludeSeeds(e.target.checked)}
                    data-testid="include-seeds-checkbox"
                  />
                  <Label htmlFor="include-seeds" className="text-sm cursor-pointer">Include Seeds</Label>
                </div>
              </div>
              {isLoadingCandidates ? (
                <div className="flex h-48 items-center justify-center" data-testid="candidates-loading">
                  <Loader2 className="h-8 w-8 animate-spin text-slate-400" />
                </div>
              ) : (
                <ScoutCandidatesTable
                  candidates={candidates}
                  onApprove={handleApproveCandidate}
                  onReject={handleRejectCandidate}
                  onQuarantine={handleQuarantineCandidate}
                  isApproveOpen={isApproveOpen}
                  approveCandidate={approveCandidate}
                  isSubmittingAction={isSubmittingAction}
                />
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="scout-runs" data-testid="tab-content-scout-runs">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <CardTitle>Discovery Runs (LLM Audit Trail)</CardTitle>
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
                <ScoutRunsTable runs={runs} />
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}