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
import { Loader2, X, Play, RefreshCw, CheckCircle, Wifi, Shield, Zap } from "lucide-react";
import type { SourceRecord, CrawlJobRecord, SourceType, NetworkTier, CrawlJobStatus } from "@sentinelforge/shared-ts";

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
  const [isLoadingSources, setIsLoadingSources] = useState(true);
  const [isLoadingJobs, setIsLoadingJobs] = useState(true);
  const [isSubmittingSource, setIsSubmittingSource] = useState(false);
  const [isStartingCrawl, setIsStartingCrawl] = useState<string | null>(null);
  const [isCancelling, setIsCancelling] = useState<string | null>(null);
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

  const refreshAll = useCallback(() => {
    fetchSourcesData();
    fetchJobsData();
  }, [fetchSourcesData, fetchJobsData]);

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
      </Tabs>
    </div>
  );
}