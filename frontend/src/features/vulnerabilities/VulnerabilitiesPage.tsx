import { useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { flexRender, getCoreRowModel, useReactTable, type ColumnDef } from '@tanstack/react-table';
import { AnimatePresence, motion } from 'framer-motion';
import {
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  ExternalLink,
  Search,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { api } from '@/api/client';
import { useDebounce } from '@/hooks/useDebounce';
import type { VulnerabilityFinding } from '@/types';
import { Badge, Button, Card, EmptyState, Input, Skeleton, Textarea } from '@/components/ui/primitives';
import { useToast } from '@/components/ui/Toast';
import { cn, formatDate, severityClass } from '@/lib/utils';

export function VulnerabilitiesPage() {
  const [searchParams] = useSearchParams();
  const scanId = searchParams.get('scan_id') || '';
  const { toast } = useToast();
  const qc = useQueryClient();

  const [search, setSearch] = useState(searchParams.get('search') || '');
  const debouncedSearch = useDebounce(search, 250);
  const [severity, setSeverity] = useState(searchParams.get('severity') || 'ALL');
  const [ecosystem, setEcosystem] = useState(searchParams.get('ecosystem') || 'all');
  const [directFilter, setDirectFilter] = useState('all');
  const [fixFilter, setFixFilter] = useState('all');
  const [sort, setSort] = useState('severity');
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState<VulnerabilityFinding | null>(null);
  const [triageStatus, setTriageStatus] = useState('open');
  const [triageReason, setTriageReason] = useState('');
  useEffect(() => {
    const escape = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setSelected(null);
    };
    window.addEventListener('keydown', escape);
    return () => window.removeEventListener('keydown', escape);
  }, []);
  const [copied, setCopied] = useState(false);

  const { data, isLoading, error } = useQuery({
    queryKey: ['vulnerabilities', scanId, debouncedSearch, severity, ecosystem, directFilter, fixFilter, sort, page],
    queryFn: () =>
      api.listVulnerabilities({
        scan_id: scanId || undefined,
        search: debouncedSearch,
        severity,
        ecosystem,
        direct: directFilter,
        fix_available: fixFilter,
        sort,
        page,
        page_size: 25,
      }),
  });

  const audit = useQuery({ queryKey: ['triage-history'], queryFn: api.audit, enabled: !!selected });
  const triageMut = useMutation({
    mutationFn: ({ id, status, reason }: { id: string; status: string; reason: string }) =>
      api.triageFinding(id, status, reason),
    onSuccess: (res) => {
      toast('Triage updated', `Marked finding as ${res.status.replace('_', ' ')}.`, 'success');
      setSelected((prev) =>
        prev
          ? {
              ...prev,
              triage_status: res.status as VulnerabilityFinding['triage_status'],
              triage_reason: res.reason,
            }
          : prev,
      );
      void qc.invalidateQueries({ queryKey: ['vulnerabilities'] });
      void qc.invalidateQueries({ queryKey: ['triage-history'] });
    },
    onError: (err) => toast('Could not update triage', (err as Error).message, 'error'),
  });

  const openDetail = (finding: VulnerabilityFinding) => {
    setSelected(finding);
    setTriageStatus(finding.triage_status);
    setTriageReason(finding.triage_reason || '');
    setCopied(false);
  };

  const columns = useMemo<ColumnDef<VulnerabilityFinding>[]>(
    () => [
      {
        header: 'Severity',
        cell: ({ row }) => (
          <Badge className={severityClass(row.original.severity)}>
            {row.original.severity}
            {row.original.cvss_score != null ? ` ${row.original.cvss_score.toFixed(1)}` : ''}
          </Badge>
        ),
      },
      {
        header: 'Advisory ID',
        cell: ({ row }) => (
          <div>
            <div className="font-mono text-xs font-semibold text-foreground">{row.original.primary_id}</div>
            {row.original.aliases.length > 0 && (
              <div className="font-mono text-[10px] text-muted-foreground">{row.original.aliases[0]}</div>
            )}
          </div>
        ),
      },
      {
        header: 'Package',
        cell: ({ row }) => (
          <div>
            <div className="font-medium text-xs text-foreground">{row.original.package_name}</div>
            <div className="text-[11px] font-mono text-muted-foreground">
              {row.original.installed_version} · {row.original.ecosystem}
            </div>
          </div>
        ),
      },
      {
        header: 'Type',
        cell: ({ row }) => (
          <span
            className={cn(
              'text-xs',
              row.original.is_direct ? 'font-medium text-foreground' : 'text-muted-foreground',
            )}
          >
            {row.original.is_direct
              ? 'Direct'
              : row.original.dependency_path?.length > 1
                ? 'Indirect path'
                : 'Unclassified'}
          </span>
        ),
      },
      {
        header: 'Fixed Version',
        cell: ({ row }) =>
          row.original.fixed_version ? (
            <span className="font-mono text-xs font-medium text-emerald-600 dark:text-emerald-400">
              {row.original.fixed_version}
            </span>
          ) : (
            <span className="text-xs text-muted-foreground">No verified fix</span>
          ),
      },
      {
        header: 'Triage',
        cell: ({ row }) => (
          <Badge className="bg-secondary text-secondary-foreground border-border capitalize">
            {row.original.triage_status.replace('_', ' ')}
          </Badge>
        ),
      },
      {
        header: 'Title',
        cell: ({ row }) => (
          <span className="block max-w-xs truncate text-xs text-muted-foreground">{row.original.title}</span>
        ),
      },
    ],
    [],
  );

  const table = useReactTable({
    data: data?.findings ?? [],
    columns,
    getCoreRowModel: getCoreRowModel(),
  });

  const totalPages = Math.max(1, Math.ceil((data?.total ?? 0) / 25));

  const copyCommand = async (cmd: string) => {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      toast('Copy failed', 'Please copy the command manually.', 'error');
    }
  };

  if (error) return <p role="alert">{error.message}</p>;
  return (
    <div className="space-y-5">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wider text-primary">
            Vulnerability Intelligence Center
          </p>
          <h1 className="mt-1 text-2xl font-bold tracking-tight text-foreground">
            Verified Vulnerability Findings
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            {scanId
              ? `Filtered to scan ${scanId.slice(0, 8)}…`
              : 'Showing findings from the latest completed scan per project.'}{' '}
            Click any finding for remediation guidance and triage.
          </p>
        </div>
        {scanId && (
          <Link to="/vulnerabilities">
            <Button variant="outline" size="sm">
              View All Latest Projects
            </Button>
          </Link>
        )}
      </div>

      {/* Filters */}
      <Card className="p-4">
        <div className="grid gap-3 md:grid-cols-6">
          <div className="relative md:col-span-2">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-muted-foreground" />
            <Input
              placeholder="Search CVE, GHSA, OSV, package…"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              className="pl-9"
            />
          </div>
          <select
            aria-label="severity"
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value);
              setPage(1);
            }}
            className="h-9 rounded-lg border border-input bg-card px-3 text-xs text-foreground"
          >
            <option value="ALL">All severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
            <option value="UNKNOWN">Unknown</option>
          </select>
          <select
            aria-label="ecosystem"
            value={ecosystem}
            onChange={(e) => {
              setEcosystem(e.target.value);
              setPage(1);
            }}
            className="h-9 rounded-lg border border-input bg-card px-3 text-xs text-foreground"
          >
            <option value="all">All ecosystems</option>
            <option value="npm">npm</option>
            <option value="PyPI">PyPI</option>
            <option value="Go">Go</option>
            <option value="Maven">Maven</option>
            <option value="crates.io">crates.io</option>
          </select>
          <select
            aria-label="directFilter"
            value={directFilter}
            onChange={(e) => {
              setDirectFilter(e.target.value);
              setPage(1);
            }}
            className="h-9 rounded-lg border border-input bg-card px-3 text-xs text-foreground"
          >
            <option value="all">Direct &amp; transitive</option>
            <option value="true">Direct only</option>
            <option value="false">Transitive only</option>
          </select>
          <select
            aria-label="fixFilter"
            value={fixFilter}
            onChange={(e) => {
              setFixFilter(e.target.value);
              setPage(1);
            }}
            className="h-9 rounded-lg border border-input bg-card px-3 text-xs text-foreground"
          >
            <option value="all">Any fix status</option>
            <option value="true">Fix available</option>
            <option value="false">No verified fix</option>
          </select>
        </div>
        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
          <span className="tabular-nums">{data?.total ?? 0} finding(s)</span>
          <div className="flex items-center gap-2">
            <span>Sort:</span>
            <select
              aria-label="sort"
              value={sort}
              onChange={(e) => setSort(e.target.value)}
              className="h-7 rounded-md border border-input bg-card px-2 text-xs text-foreground"
            >
              <option value="severity">Severity &amp; CVSS</option>
              <option value="cvss">CVSS score</option>
              <option value="package">Package name</option>
              <option value="newest">Most recent</option>
            </select>
          </div>
        </div>
      </Card>

      {/* Table */}
      {isLoading ? (
        <Skeleton className="h-72 w-full" />
      ) : (data?.findings?.length ?? 0) === 0 ? (
        <EmptyState
          icon={<ShieldCheck className="h-6 w-6 text-emerald-500" />}
          title="No vulnerability findings match"
          description="Check the filters and scan coverage. A missing or incomplete vulnerability scan cannot establish a clean result."
        />
      ) : (
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="bg-secondary/50 text-xs font-medium text-muted-foreground">
                {table.getHeaderGroups().map((hg) => (
                  <tr key={hg.id}>
                    {hg.headers.map((h) => (
                      <th key={h.id} className="px-4 py-2.5 text-left whitespace-nowrap">
                        {flexRender(h.column.columnDef.header, h.getContext())}
                      </th>
                    ))}
                  </tr>
                ))}
              </thead>
              <tbody className="divide-y divide-border">
                {table.getRowModel().rows.map((row) => (
                  <tr
                    key={row.id}
                    tabIndex={0}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') openDetail(row.original);
                    }}
                    onClick={() => openDetail(row.original)}
                    className="cursor-pointer hover:bg-secondary/40 transition-colors"
                  >
                    {row.getVisibleCells().map((cell) => (
                      <td key={cell.id} className="px-4 py-3 align-middle">
                        {flexRender(cell.column.columnDef.cell, cell.getContext())}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-between border-t border-border px-4 py-2.5 text-xs text-muted-foreground">
            <span>
              Page {page} of {totalPages}
            </span>
            <div className="flex gap-1.5">
              <Button variant="outline" size="sm" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>
                <ChevronLeft className="h-3.5 w-3.5" /> Prev
              </Button>
              <Button
                variant="outline"
                size="sm"
                disabled={page >= totalPages}
                onClick={() => setPage((p) => p + 1)}
              >
                Next <ChevronRight className="h-3.5 w-3.5" />
              </Button>
            </div>
          </div>
        </Card>
      )}

      {/* Investigation Detail Drawer */}
      <AnimatePresence>
        {selected && (
          <div className="fixed inset-0 z-50 flex justify-end">
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              className="absolute inset-0 bg-slate-950/40 backdrop-blur-[2px]"
              onClick={() => setSelected(null)}
            />
            <motion.aside
              initial={{ x: '100%' }}
              animate={{ x: 0 }}
              exit={{ x: '100%' }}
              transition={{ type: 'spring', stiffness: 360, damping: 36 }}
              className="relative z-10 flex h-full w-full max-w-xl flex-col border-l border-border bg-card shadow-elevated"
              role="dialog"
              aria-label={`Vulnerability details for ${selected.primary_id}`}
            >
              <div className="flex items-start justify-between border-b border-border px-6 py-4">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge className={severityClass(selected.severity)}>
                      {selected.severity}
                      {selected.cvss_score != null ? ` · CVSS ${selected.cvss_score.toFixed(1)}` : ''}
                    </Badge>
                    <span className="font-mono text-sm font-bold text-foreground">{selected.primary_id}</span>
                  </div>
                  <h2 className="mt-1.5 text-sm font-semibold text-foreground">{selected.title}</h2>
                </div>
                <Button
                  variant="ghost"
                  size="icon"
                  onClick={() => setSelected(null)}
                  aria-label="Close drawer"
                >
                  <X className="h-4 w-4" />
                </Button>
              </div>

              <div className="flex-1 overflow-y-auto px-6 py-5 space-y-5 text-sm">
                <section className="grid grid-cols-2 gap-3 rounded-xl border border-border bg-secondary/35 p-3.5 text-xs">
                  <div>
                    <div className="text-muted-foreground">Package</div>
                    <div className="font-semibold text-foreground mt-0.5">{selected.package_name}</div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">Installed Version</div>
                    <div className="font-mono font-semibold text-foreground mt-0.5">
                      {selected.installed_version}
                    </div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">Affected Range</div>
                    <div className="font-mono text-foreground mt-0.5">
                      {selected.affected_range || 'See advisory'}
                    </div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">Fixed Version</div>
                    <div className="font-mono font-semibold text-emerald-600 dark:text-emerald-400 mt-0.5">
                      {selected.fixed_version || 'Not published'}
                    </div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">Dependency Type</div>
                    <div className="text-foreground mt-0.5">
                      {selected.is_direct
                        ? 'Direct'
                        : selected.dependency_path?.length > 1
                          ? 'Indirect path'
                          : 'Unclassified'}{' '}
                      · {selected.ecosystem}
                    </div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">Scanner Provenance</div>
                    <div className="text-foreground mt-0.5">
                      {selected.scanner_name} {selected.scanner_version || ''}
                    </div>
                  </div>
                </section>

                <section>
                  <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                    Advisory Description
                  </h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-foreground whitespace-pre-wrap">
                    {selected.description || 'No detailed description provided by advisory source.'}
                  </p>
                  {selected.aliases?.length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {selected.aliases.map((a) => (
                        <Badge
                          key={a}
                          className="bg-secondary text-secondary-foreground border-border font-mono"
                        >
                          {a}
                        </Badge>
                      ))}
                    </div>
                  )}
                </section>

                {selected.dependency_path.length > 0 && (
                  <section>
                    <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                      Dependency Path
                    </h3>
                    <div className="mt-1.5 rounded-lg border border-border bg-secondary/30 p-3 font-mono text-[11px] text-foreground break-words">
                      {selected.dependency_path.join('  →  ')}
                    </div>
                  </section>
                )}

                <section className="rounded-xl border border-indigo-500/25 bg-accent/40 p-4 space-y-2">
                  <div className="flex items-center justify-between">
                    <h3 className="text-xs font-semibold uppercase tracking-wide text-primary">
                      Remediation Guidance
                    </h3>
                    <Badge
                      className={
                        selected.remediation?.verified_fix
                          ? 'bg-emerald-500/12 text-emerald-700 border-emerald-500/25'
                          : 'bg-amber-500/12 text-amber-800 border-amber-500/30'
                      }
                    >
                      {selected.remediation?.verified_fix
                        ? 'Verified fix available'
                        : 'Suggested investigation'}
                    </Badge>
                  </div>
                  <p className="text-xs text-foreground leading-relaxed">
                    {selected.remediation?.recommendation}
                  </p>
                  {selected.remediation?.command && (
                    <div className="flex items-center justify-between gap-2 rounded-lg bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100">
                      <code className="truncate">{selected.remediation.command}</code>
                      <button
                        onClick={() => copyCommand(selected.remediation.command!)}
                        className="shrink-0 rounded p-1 hover:bg-slate-800 text-slate-300"
                        aria-label="Copy remediation command"
                      >
                        {copied ? (
                          <Check className="h-3.5 w-3.5 text-emerald-400" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" />
                        )}
                      </button>
                    </div>
                  )}
                  <p className="text-[11px] text-muted-foreground">
                    SupplyShield never executes commands or modifies repositories automatically.
                  </p>
                </section>

                <details>
                  <summary className="cursor-pointer">Recent triage history</summary>
                  <p className="note">From the most recent 100 workspace actions</p>
                  {audit.error ? (
                    <p role="alert">{audit.error.message}</p>
                  ) : (
                    audit.data?.logs
                      .filter((l) => l.entity_id === selected.id && l.action === 'finding.triaged')
                      .map((l) => (
                        <p key={l.id} className="border-b py-2 text-xs">
                          {new Date(l.created_at).toLocaleString()} · {l.actor} · {l.metadata.status} ·{' '}
                          {l.metadata.reason}
                        </p>
                      ))
                  )}
                </details>
                {/* Triage Form */}
                <section className="space-y-3 border-t border-border pt-4">
                  <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground flex items-center gap-1.5">
                    <ShieldAlert className="h-3.5 w-3.5" /> Triage Decision (Preserves Original Finding)
                  </h3>
                  <select
                    aria-label="Triage status"
                    value={triageStatus}
                    onChange={(e) => setTriageStatus(e.target.value)}
                    className="h-9 w-full rounded-lg border border-input bg-card px-3 text-xs text-foreground"
                  >
                    <option value="open">Open</option>
                    <option value="in_progress">In progress</option>
                    <option value="accepted_risk">Accepted risk (reason required)</option>
                    <option value="false_positive">False positive (reason required)</option>
                    <option value="resolved">Resolved</option>
                  </select>
                  <Textarea
                    placeholder="Document justification, compensating controls, or upgrade ticket…"
                    value={triageReason}
                    onChange={(e) => setTriageReason(e.target.value)}
                  />
                  <Button
                    size="sm"
                    disabled={triageMut.isPending}
                    onClick={() =>
                      triageMut.mutate({ id: selected.id, status: triageStatus, reason: triageReason })
                    }
                  >
                    {triageMut.isPending ? 'Saving…' : 'Save Triage Decision'}
                  </Button>
                </section>

                <Link
                  className="jump"
                  to={
                    '/dependencies?scan_id=' +
                    selected.scan_id +
                    '&package=' +
                    encodeURIComponent(selected.package_name)
                  }
                >
                  Explore package ↗
                </Link>
                {selected.references?.length > 0 && (
                  <section>
                    <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                      External References
                    </h3>
                    <ul className="mt-1.5 space-y-1">
                      {selected.references
                        .filter((r) => /^https?:\/\//i.test(r.url))
                        .slice(0, 8)
                        .map((ref, idx) => (
                          <li key={idx}>
                            <a
                              href={ref.url}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-1 text-xs text-primary hover:underline break-all"
                            >
                              {ref.url} <ExternalLink className="h-3 w-3 shrink-0" />
                            </a>
                          </li>
                        ))}
                    </ul>
                  </section>
                )}

                <div className="text-[11px] text-muted-foreground border-t border-border pt-3 flex flex-wrap gap-x-4 gap-y-1">
                  <span>Published: {formatDate(selected.published_at)}</span>
                  <span>Modified: {formatDate(selected.modified_at)}</span>
                  {selected.cvss_source && <span>CVSS Source: {selected.cvss_source}</span>}
                </div>
              </div>
            </motion.aside>
          </div>
        )}
      </AnimatePresence>
    </div>
  );
}
