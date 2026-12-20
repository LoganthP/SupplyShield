import { covered } from '../history';
import { useEffect, useState } from 'react';
import { Link, useParams, useNavigate } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  ArrowLeft,
  Ban,
  CheckCircle2,
  Circle,
  Clock,
  FileBox,
  GitBranch,
  Loader2,
  RefreshCw,
  Scale,
  ShieldAlert,
  Terminal,
  XCircle,
} from 'lucide-react';
import { api, apiUrl } from '@/api/client';
import type { ScanEvent } from '@/types';
import { Badge, Button, Card, Skeleton } from '@/components/ui/primitives';
import { useToast } from '@/components/ui/Toast';
import {
  cn,
  formatDate,
  formatDuration,
  isTerminalStatus,
  riskGradeClass,
  scanStatusClass,
  scanStatusLabel,
} from '@/lib/utils';

const STAGES = [
  'queued',
  'preparing_workspace',
  'detecting_ecosystems',
  'generating_sbom',
  'analyzing_vulnerabilities',
  'inspecting_licenses',
  'normalizing_results',
  'finalizing_report',
];

export function ScanDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { toast } = useToast();
  const navigate = useNavigate();
  const [pending, setPending] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const qc = useQueryClient();
  const [events, setEvents] = useState<ScanEvent[]>([]);
  const [logError, setLogError] = useState(false);
  const [logsExpanded, setLogsExpanded] = useState(true);

  const {
    data: scan,
    isLoading,
    error,
    refetch,
  } = useQuery({
    queryKey: ['scan', id],
    queryFn: () => api.getScan(id!),
    enabled: Boolean(id),
    refetchInterval: (query) => {
      const st = query.state.data?.status;
      return st && isTerminalStatus(st) ? false : 2500;
    },
  });

  const { data: ecoData } = useQuery({
    queryKey: ['scan-ecosystems', id],
    queryFn: () => api.scanEcosystems(id!),
    enabled: Boolean(id) && Boolean(scan && isTerminalStatus(scan.status)),
  });

  // Real Server-Sent Events stream with polling fallback
  useEffect(() => {
    if (!id) return;
    setPending(false);
    setEvents([]);
    let es: EventSource | null = null;
    let pollTimer: number | null = null;
    let stopped = false;
    function refreshLogs() {
      api
        .scanEvents(id!)
        .then((res) => {
          if (!stopped) {
            setLogError(false);
            setEvents((prev) =>
              [...new Map([...prev, ...res.events].map((e) => [e.id, e])).values()].sort(
                (a, b) => a.id - b.id,
              ),
            );
          }
        })
        .catch(() => {
          if (!stopped) setLogError(true);
        });
    }

    refreshLogs();

    try {
      es = new EventSource(apiUrl(`/scans/${id}/events`));
      es.addEventListener('scan_event', (ev) => {
        try {
          const parsed = JSON.parse((ev as MessageEvent).data) as ScanEvent;
          setEvents((prev) => (prev.some((x) => x.id === parsed.id) ? prev : [...prev, parsed]));
        } catch {
          // ignore malformed SSE event
        }
      });
      es.addEventListener('status', (ev) => {
        try {
          const parsed = JSON.parse((ev as MessageEvent).data) as { status: string };
          if (isTerminalStatus(parsed.status)) {
            void qc.invalidateQueries({ queryKey: ['scan', id] });
            void qc.invalidateQueries({ queryKey: ['scan-ecosystems', id] });
            void qc.invalidateQueries({ queryKey: ['history'] });
            void qc.invalidateQueries({ queryKey: ['projects'] });
            refreshLogs();
            es?.close();
          }
        } catch {
          // ignore
        }
      });
      es.onerror = () => {
        es?.close();
        if (!pollTimer) {
          pollTimer = window.setInterval(() => {
            refreshLogs();
          }, 3000);
        }
      };
    } catch {
      pollTimer = window.setInterval(() => {
        refreshLogs();
      }, 3000);
    }

    return () => {
      stopped = true;
      es?.close();
      if (pollTimer) window.clearInterval(pollTimer);
    };
  }, [id, qc]);

  const handleCancel = async () => {
    if (!id) return;
    try {
      await api.cancelScan(id);
      toast('Cancellation requested', 'The worker will stop at the next safe checkpoint.', 'info');
      void refetch();
    } catch (err) {
      toast('Could not cancel scan', (err as Error).message, 'error');
    }
  };

  const handleRetry = async () => {
    if (!id) return;
    try {
      setPending(true);
      const next = await api.retryScan(id);
      navigate('/scans/' + next.id);
      void qc.invalidateQueries();
      toast('Scan re-queued', 'Retrying with a fresh isolated workspace.', 'success');
      void refetch();
    } catch (err) {
      setPending(false);
      toast('Could not retry scan', (err as Error).message, 'error');
    }
  };

  const handleRetryLicenses = async () => {
    if (!id) return;
    try {
      setPending(true);
      const next = await api.retryLicenses(id);
      navigate('/scans/' + next.id);
      void qc.invalidateQueries();
      toast('License-only retry queued', 'Reusing preserved SBOM and vulnerability evidence.', 'success');
    } catch (err) {
      setPending(false);
      toast('Could not retry license stage', (err as Error).message, 'error');
    }
  };

  useEffect(() => {
    if (!scan || isTerminalStatus(scan.status)) return;
    const t = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [scan]);

  if (error) return <p role="alert">{error.message}</p>;
  if (isLoading || !scan) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-16 w-full" />
        <Skeleton className="h-44 w-full" />
        <Skeleton className="h-64 w-full" />
      </div>
    );
  }

  const currentStageIdx = STAGES.indexOf(scan.status);
  const terminal = isTerminalStatus(scan.status);
  const breakdown = (scan.risk_breakdown || {}) as Record<string, unknown>;
  const licProg = scan.stage_progress?.licenses;
  const licStageStatus =
    scan.stage_progress?.license_stage_status ||
    (typeof breakdown.license_stage_status === 'string' ? breakdown.license_stage_status : undefined);
  const canRetryLicenses =
    terminal &&
    scan.source_type !== 'sbom' &&
    scan.status.startsWith('completed') &&
    (licStageStatus === 'timed_out' || licStageStatus === 'failed' || licStageStatus === 'incomplete');

  const lastActivityIso = licProg?.last_activity_at || scan.last_heartbeat_at || scan.updated_at;
  const lastActivityAgeSec = Math.max(0, Math.floor((nowMs - new Date(lastActivityIso).getTime()) / 1000));
  const activityHealth = (() => {
    if (scan.status === 'failed') return { label: 'Failed', cls: 'bg-red-500/12 text-red-700 border-red-500/25 dark:text-red-300' };
    if (scan.status === 'cancelled') return { label: 'Cancelled', cls: 'bg-slate-500/12 text-slate-700 border-slate-500/25 dark:text-slate-300' };
    if (terminal) {
      if (licStageStatus === 'timed_out') return { label: 'License stage timed out', cls: 'bg-amber-500/12 text-amber-800 border-amber-500/30 dark:text-amber-300' };
      if (licStageStatus === 'failed' || licStageStatus === 'incomplete') return { label: 'License stage incomplete', cls: 'bg-amber-500/12 text-amber-800 border-amber-500/30 dark:text-amber-300' };
      return { label: 'Completed', cls: 'bg-emerald-500/12 text-emerald-700 border-emerald-500/25 dark:text-emerald-300' };
    }
    if (lastActivityAgeSec >= 90) return { label: 'No progress heartbeat', cls: 'bg-red-500/12 text-red-700 border-red-500/25 dark:text-red-300' };
    if (lastActivityAgeSec >= 30) return { label: 'Slow but active', cls: 'bg-amber-500/12 text-amber-800 border-amber-500/30 dark:text-amber-300' };
    return { label: 'Running', cls: 'bg-indigo-500/12 text-indigo-700 border-indigo-500/25 dark:text-indigo-300' };
  })();
  const liveElapsedMS = terminal
    ? scan.duration_ms ?? 0
    : scan.started_at
      ? Math.max(0, nowMs - new Date(scan.started_at).getTime())
      : 0;
  const hasExactLicensePct = Boolean(licProg && (licProg.files_eligible ?? 0) > 0);
  const licensePct = hasExactLicensePct
    ? Math.min(100, Math.round(((licProg?.files_processed ?? 0) / (licProg?.files_eligible ?? 1)) * 100))
    : 0;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div>
          <Link
            to="/projects"
            className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground hover:text-foreground"
          >
            <ArrowLeft className="h-3 w-3" /> Back to Projects
          </Link>
          <div className="mt-1.5 flex flex-wrap items-center gap-2.5">
            <h1 className="text-2xl font-bold tracking-tight text-foreground">
              {scan.project_name || 'Security Scan'}
            </h1>
            <Badge className={scanStatusClass(scan.status)}>
              {!terminal && <Loader2 className="h-3 w-3 animate-spin" />}
              {scanStatusLabel(scan.status)}
            </Badge>
            {scan.risk_score != null && (
              <Badge className={cn('text-xs tabular-nums', riskGradeClass(scan.risk_grade))}>
                Risk {scan.risk_score.toFixed(1)} · Grade {scan.risk_grade}
              </Badge>
            )}
          </div>
          <p className="mt-1 text-xs text-muted-foreground font-mono break-all">
            Scan {scan.id} · Source: {scan.source_type.toUpperCase()}{' '}
            {scan.source_ref ? `(${scan.source_ref})` : ''}
            {scan.commit_sha ? ` · ${scan.commit_sha.slice(0, 7)}` : ''} · {formatDuration(scan.duration_ms)}
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          {!terminal && (
            <Button
              variant="outline"
              size="sm"
              disabled={scan.cancel_requested}
              onClick={handleCancel}
              className="gap-1.5"
            >
              <Ban className="h-3.5 w-3.5" /> Cancel
            </Button>
          )}
          {(scan.status === 'failed' ||
            scan.status === 'cancelled' ||
            scan.status === 'completed_with_warnings' ||
            scan.status === 'completed') && (
            <Button variant="outline" size="sm" disabled={pending} onClick={handleRetry} className="gap-1.5">
              <RefreshCw className="h-3.5 w-3.5" />{' '}
              {scan.status.startsWith('completed') ? 'Rescan' : 'Retry Scan'}
            </Button>
          )}
          {canRetryLicenses && (
            <Button variant="outline" size="sm" disabled={pending} onClick={handleRetryLicenses} className="gap-1.5">
              <Scale className="h-3.5 w-3.5" /> Retry License Stage
            </Button>
          )}
          {terminal && scan.status !== 'failed' && scan.status !== 'cancelled' && (
            <>
              <Link className="control" to={'/journey?project=' + scan.project_id}>
                Security Journey
              </Link>
              <Link className="control" to={'/reports?scan_id=' + scan.id}>
                Reports
              </Link>{' '}
            </>
          )}
        </div>
      </div>

      {/* Stage Timeline driven strictly by actual backend status */}
      <Card className="p-5">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-foreground">Pipeline Stages</h2>
          <span className="text-xs text-muted-foreground">
            Started {formatDate(scan.started_at || scan.created_at)}
          </span>
        </div>
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-8">
          {STAGES.map((stage, idx) => {
            const done =
              scan.status === 'completed' ||
              scan.status === 'completed_with_warnings' ||
              (currentStageIdx > idx && currentStageIdx !== -1);
            const active = scan.status === stage && !terminal;
            const failed =
              scan.status === 'failed' && events.some((e) => e.stage === stage && e.level === 'error');
            return (
              <div
                key={stage}
                className={cn(
                  'rounded-lg border p-2.5 text-center transition-colors',
                  done && 'border-emerald-500/30 bg-emerald-500/8 text-emerald-700 dark:text-emerald-300',
                  active && 'border-primary/40 bg-accent text-accent-foreground',
                  failed && 'border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300',
                  !done && !active && !failed && 'border-border bg-secondary/30 text-muted-foreground',
                )}
              >
                <div className="flex justify-center mb-1">
                  {done ? (
                    <CheckCircle2 className="h-4 w-4" />
                  ) : active ? (
                    <Loader2 className="h-4 w-4 animate-spin" />
                  ) : failed ? (
                    <XCircle className="h-4 w-4" />
                  ) : (
                    <Circle className="h-4 w-4 opacity-50" />
                  )}
                </div>
                <div className="text-[11px] font-medium leading-tight">{scanStatusLabel(stage)}</div>
                <small>
                  {events.find((e) => e.stage === stage)?.created_at &&
                    new Date(events.find((e) => e.stage === stage)!.created_at).toLocaleTimeString()}
                </small>
              </div>
            );
          })}
        </div>
      </Card>

      {/* Honest Real-Time Stage Progress & Diagnostics */}
      {(licProg || !terminal || scan.parent_scan_id) && (
        <Card className="p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <h2 className="text-sm font-semibold text-foreground">Stage Progress &amp; License Telemetry</h2>
              <Badge className={activityHealth.cls}>{activityHealth.label}</Badge>
              {scan.retry_scope === 'licenses_only' && scan.parent_scan_id && (
                <Link
                  to={`/scans/${scan.parent_scan_id}`}
                  className="text-[11px] font-medium text-primary hover:underline"
                >
                  License-only retry of {scan.parent_scan_id.slice(0, 8)}
                </Link>
              )}
            </div>
            <div className="text-xs text-muted-foreground tabular-nums">
              Elapsed: <strong className="text-foreground">{formatDuration(liveElapsedMS)}</strong>
              {!terminal && lastActivityIso && (
                <span> · Last heartbeat {lastActivityAgeSec}s ago</span>
              )}
            </div>
          </div>

          {licProg && (
            <>
              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-muted-foreground truncate pr-4">
                    {licProg.current_operation || scanStatusLabel(scan.status)}
                  </span>
                  <span className="font-mono font-semibold text-foreground shrink-0 tabular-nums">
                    {hasExactLicensePct
                      ? `${licProg.files_processed ?? 0} / ${licProg.files_eligible ?? 0} (${licensePct}%)`
                      : 'Indeterminate'}
                  </span>
                </div>
                <div className="h-2 w-full overflow-hidden rounded-full bg-secondary">
                  {hasExactLicensePct ? (
                    <div
                      className={cn(
                        'h-full rounded-full transition-all duration-300',
                        licStageStatus === 'timed_out' || licStageStatus === 'failed'
                          ? 'bg-amber-500'
                          : 'bg-primary',
                      )}
                      style={{ width: `${licensePct}%` }}
                    />
                  ) : (
                    <div className="h-full w-1/3 animate-pulse rounded-full bg-primary/60" />
                  )}
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4 lg:grid-cols-8 text-xs">
                <div className="rounded-lg border border-border bg-secondary/35 p-2.5">
                  <div className="text-[10px] uppercase text-muted-foreground">Discovered</div>
                  <div className="mt-0.5 text-sm font-bold tabular-nums">{licProg.files_discovered ?? 0}</div>
                </div>
                <div className="rounded-lg border border-border bg-secondary/35 p-2.5">
                  <div className="text-[10px] uppercase text-muted-foreground">Eligible</div>
                  <div className="mt-0.5 text-sm font-bold tabular-nums">{licProg.files_eligible ?? 0}</div>
                </div>
                <div className="rounded-lg border border-border bg-secondary/35 p-2.5">
                  <div className="text-[10px] uppercase text-muted-foreground">Processed</div>
                  <div className="mt-0.5 text-sm font-bold tabular-nums">{licProg.files_processed ?? 0}</div>
                </div>
                <div className="rounded-lg border border-border bg-secondary/35 p-2.5">
                  <div className="text-[10px] uppercase text-muted-foreground">Remaining</div>
                  <div className="mt-0.5 text-sm font-bold tabular-nums">{licProg.files_remaining ?? 0}</div>
                </div>
                <div className="rounded-lg border border-border bg-secondary/35 p-2.5">
                  <div className="text-[10px] uppercase text-muted-foreground">Skipped</div>
                  <div className="mt-0.5 text-sm font-bold tabular-nums">{licProg.files_skipped ?? 0}</div>
                </div>
                <div className="rounded-lg border border-border bg-secondary/35 p-2.5">
                  <div className="text-[10px] uppercase text-muted-foreground">Cache Hits</div>
                  <div className="mt-0.5 text-sm font-bold tabular-nums text-emerald-600 dark:text-emerald-400">
                    {licProg.cache_hits ?? 0}
                  </div>
                </div>
                <div className="rounded-lg border border-border bg-secondary/35 p-2.5">
                  <div className="text-[10px] uppercase text-muted-foreground">Dedup Hits</div>
                  <div className="mt-0.5 text-sm font-bold tabular-nums">{licProg.dedup_hits ?? 0}</div>
                </div>
                <div className="rounded-lg border border-border bg-secondary/35 p-2.5">
                  <div className="text-[10px] uppercase text-muted-foreground">Batches</div>
                  <div className="mt-0.5 text-sm font-bold tabular-nums">
                    {licProg.batches_completed ?? 0}/{licProg.batches_total ?? 0}
                  </div>
                </div>
              </div>

              <details className="text-xs text-muted-foreground">
                <summary className="cursor-pointer font-medium hover:text-foreground">
                  Diagnostic details (file filter breakdown, timing &amp; cache config)
                </summary>
                <div className="mt-2.5 grid gap-3 rounded-lg border border-border bg-secondary/20 p-3 sm:grid-cols-2">
                  <div className="space-y-1">
                    <div>Scanner: <span className="font-mono text-foreground">{licProg.scanner_version || '—'}</span></div>
                    <div>Config hash: <span className="font-mono text-foreground">{licProg.config_hash || '—'}</span></div>
                    <div>Cache enabled: <span className="text-foreground">{licProg.cache_enabled ? 'Yes' : 'No'}</span></div>
                    <div>Started: <span className="text-foreground">{formatDate(licProg.started_at)}</span></div>
                    <div>Last activity: <span className="text-foreground">{formatDate(licProg.last_activity_at)}</span></div>
                    <div>Stage elapsed: <span className="text-foreground">{formatDuration(licProg.elapsed_ms)}</span></div>
                  </div>
                  <div>
                    <div className="font-medium text-foreground mb-1">Skipped files by reason</div>
                    {licProg.skipped_by_reason && Object.keys(licProg.skipped_by_reason).length > 0 ? (
                      <div className="grid grid-cols-2 gap-x-3 gap-y-0.5 font-mono text-[11px]">
                        {Object.entries(licProg.skipped_by_reason)
                          .sort((a, b) => b[1] - a[1])
                          .map(([reason, count]) => (
                            <div key={reason} className="flex justify-between gap-2">
                              <span className="truncate">{reason}</span>
                              <span className="font-semibold text-foreground tabular-nums">{count}</span>
                            </div>
                          ))}
                      </div>
                    ) : (
                      <span>No files skipped.</span>
                    )}
                  </div>
                </div>
              </details>
            </>
          )}
        </Card>
      )}

      {/* Error / Warnings */}
      {scan.error_message && (
        <Card className="border-red-500/35 bg-red-500/8 p-4 text-sm text-red-800 dark:text-red-200 flex items-start gap-2.5">
          <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-500" />
          <div>
            <div className="font-semibold">Scan Failed</div>
            <div className="mt-0.5 text-xs">{scan.error_message}</div>
          </div>
        </Card>
      )}
      {scan.warnings?.length > 0 && (
        <Card className="border-amber-500/35 bg-amber-500/8 p-4 text-sm text-amber-900 dark:text-amber-200">
          <div className="flex items-center gap-2 font-semibold">
            <AlertTriangle className="h-4 w-4 text-amber-500" />
            Partial Coverage &amp; Scanner Warnings ({scan.warnings.length})
          </div>
          <ul className="mt-2 list-disc pl-5 space-y-1 text-xs">
            {scan.warnings.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        </Card>
      )}

      {/* Results Quick Navigation */}
      {terminal && (scan.status === 'completed' || scan.status === 'completed_with_warnings') && (
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <QuickNavCard
            to={`/vulnerabilities?scan_id=${scan.id}`}
            icon={<ShieldAlert className="h-5 w-5 text-red-500" />}
            title="Vulnerabilities"
            value={covered(scan) ? scan.summary.total_vulnerabilities : '—'}
            subtitle={
              !covered(scan)
                ? 'Coverage unavailable'
                : `${scan.summary.critical} critical · ${scan.summary.high} high · ${scan.summary.fixable_vulnerabilities} fixable`
            }
          />
          <QuickNavCard
            to={`/dependencies?scan_id=${scan.id}`}
            icon={<GitBranch className="h-5 w-5 text-sky-500" />}
            title="Dependencies"
            value={scan.summary.total_components}
            subtitle={`${scan.summary.direct_components} direct · ${scan.summary.relationship_count} edges`}
          />
          <QuickNavCard
            to={`/licenses?scan_id=${scan.id}`}
            icon={<Scale className="h-5 w-5 text-violet-500" />}
            title="Licenses"
            value={scan.summary.license_findings}
            subtitle={`${scan.summary.license_denied + scan.summary.license_restricted} restricted/denied · ${scan.summary.license_unknown} unknown · ${scan.summary.license_not_inspected ?? '—'} uninspected`}
          />
          <QuickNavCard
            to={`/sbom?scan_id=${scan.id}`}
            icon={<FileBox className="h-5 w-5 text-emerald-500" />}
            title="Ecosystems"
            value={scan.summary.ecosystem_count}
            subtitle="View available SBOM artifacts"
          />
        </div>
      )}

      {/* Explainable Risk Breakdown & Ecosystems */}
      {scan.status.startsWith('completed') && (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card className="p-5 space-y-3">
            <h2 className="text-sm font-semibold text-foreground">Explainable Risk Score Breakdown</h2>
            <p className="text-xs text-muted-foreground">
              {typeof breakdown.explanation === 'string'
                ? breakdown.explanation
                : 'Deterministic score computed from verified scanner findings, policy weights, and metadata coverage.'}
            </p>
            <div className="grid grid-cols-3 gap-2.5 text-xs">
              <div className="rounded-lg border border-border bg-secondary/40 p-3">
                <div className="text-muted-foreground">Vulnerability pts</div>
                <div className="mt-1 text-base font-bold tabular-nums">
                  {String(breakdown.vulnerability_points ?? 0)}
                </div>
              </div>
              <div className="rounded-lg border border-border bg-secondary/40 p-3">
                <div className="text-muted-foreground">License pts</div>
                <div className="mt-1 text-base font-bold tabular-nums">
                  {String(breakdown.license_points ?? 0)}
                </div>
              </div>
              <div className="rounded-lg border border-border bg-secondary/40 p-3">
                <div className="text-muted-foreground">Metadata pts</div>
                <div className="mt-1 text-base font-bold tabular-nums">
                  {String(breakdown.metadata_points ?? 0)}
                </div>
              </div>
            </div>
            <div className="text-[11px] text-muted-foreground flex flex-wrap gap-x-4 gap-y-1">
              <span>Rule v{String(breakdown.rule_version ?? '1.0.0')}</span>
              <details className="w-full">
                <summary>Scoring rules and retained evidence</summary>
                <p>
                  Grades change at 20, 40, 60 and 80 points. Direct and unfixed multipliers apply per finding.
                  Metadata contributes up to 15 points. Risk caps at 100.
                </p>
                <pre className="overflow-auto whitespace-pre-wrap break-all">
                  {JSON.stringify(breakdown, null, 2)}
                </pre>
              </details>
              <span>Policy v{scan.policy_version}</span>
              <span>
                Scanners:{' '}
                {Object.entries(scan.scanner_versions || {})
                  .map(([k, v]) => `${k} (${v})`)
                  .join(', ') || '—'}
              </span>
            </div>
          </Card>

          <Card className="p-5 space-y-3">
            <h2 className="text-sm font-semibold text-foreground">Detected Ecosystems</h2>
            {(ecoData?.ecosystems?.length ?? 0) === 0 ? (
              <p className="text-xs text-muted-foreground">No manifest ecosystems recorded for this scan.</p>
            ) : (
              <div className="space-y-2">
                {ecoData?.ecosystems.map((eco) => (
                  <div key={eco.id} className="rounded-lg border border-border bg-secondary/25 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <div className="text-xs font-semibold text-foreground capitalize">
                        {eco.name}{' '}
                        <span className="font-normal text-muted-foreground">({eco.package_manager})</span>
                      </div>
                      <Badge
                        className={cn(
                          eco.support_level === 'supported' &&
                            'bg-emerald-500/12 text-emerald-700 border-emerald-500/25 dark:text-emerald-300',
                          eco.support_level === 'partial' &&
                            'bg-amber-500/12 text-amber-800 border-amber-500/30 dark:text-amber-300',
                          eco.support_level === 'unsupported' &&
                            'bg-red-500/12 text-red-700 border-red-500/25 dark:text-red-300',
                        )}
                      >
                        {eco.support_level}
                      </Badge>
                    </div>
                    <p className="mt-1 text-[11px] text-muted-foreground">{eco.notes}</p>
                    {eco.manifest_paths?.length > 0 && (
                      <div className="mt-1.5 font-mono text-[10px] text-muted-foreground truncate">
                        {eco.manifest_paths.slice(0, 3).join(', ')}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </Card>
        </div>
      )}

      {/* Live Execution Logs */}
      <Card className="overflow-hidden">
        <button
          type="button"
          onClick={() => setLogsExpanded((v) => !v)}
          className="flex w-full items-center justify-between border-b border-border px-5 py-3 text-left hover:bg-secondary/35 transition-colors"
        >
          <span className="flex items-center gap-2 text-sm font-semibold text-foreground">
            <Terminal className="h-4 w-4 text-primary" />
            Live Execution Events ({events.length})
          </span>
          <span className="text-xs text-muted-foreground">{logsExpanded ? 'Hide' : 'Show'}</span>
        </button>
        <button
          className="control m-3"
          disabled={!events.length}
          onClick={async () => {
            try {
              await navigator.clipboard.writeText(
                events.map((e) => [e.created_at, e.stage, e.message].join(' ')).join('\n'),
              );
              toast('Logs copied', '', 'success');
            } catch {
              toast('Copy failed', 'Select log text manually.', 'error');
            }
          }}
        >
          Copy logs
        </button>
        {logError && <p role="alert">Unable to refresh logs. Check the connection.</p>}
        {logsExpanded && (
          <div
            tabIndex={0}
            className="max-h-80 overflow-y-auto bg-slate-950 p-4 font-mono text-xs text-slate-200 space-y-1.5"
          >
            {events.length === 0 ? (
              <div className="text-slate-400 flex items-center gap-2">
                <Clock className="h-3.5 w-3.5" /> Waiting for worker events…
              </div>
            ) : (
              events.map((ev) => (
                <div key={ev.id} className="flex flex-wrap gap-2 leading-relaxed">
                  <span className="shrink-0 text-slate-400">
                    {new Date(ev.created_at).toLocaleTimeString()}
                  </span>
                  <span
                    className={cn(
                      'shrink-0 uppercase font-semibold w-12',
                      ev.level === 'error' && 'text-red-400',
                      ev.level === 'warn' && 'text-amber-400',
                      ev.level === 'info' && 'text-sky-400',
                    )}
                  >
                    {ev.level}
                  </span>
                  <span className="shrink-0 text-indigo-300">[{ev.stage}]</span>
                  <span className="text-slate-200 break-all">{ev.message}</span>
                </div>
              ))
            )}
          </div>
        )}
      </Card>
    </div>
  );
}

function QuickNavCard({
  to,
  icon,
  title,
  value,
  subtitle,
}: {
  to: string;
  icon: React.ReactNode;
  title: string;
  value: number | string;
  subtitle: string;
}) {
  return (
    <Link to={to}>
      <Card className="p-4 hover:border-primary/40 hover:shadow-elevated transition-all h-full">
        <div className="flex items-center justify-between">
          <span className="text-xs font-medium text-muted-foreground">{title}</span>
          {icon}
        </div>
        <div className="mt-2 text-2xl font-bold tabular-nums text-foreground">{value}</div>
        <div className="mt-1 text-[11px] text-muted-foreground">{subtitle}</div>
      </Card>
    </Link>
  );
}
