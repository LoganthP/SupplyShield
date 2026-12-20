import { useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { Info, Scale, Search } from 'lucide-react';
import { api } from '@/api/client';
import { Badge, Button, Card, EmptyState, Input, Skeleton } from '@/components/ui/primitives';
import { policyStatusClass } from '@/lib/utils';

export function LicensesPage() {
  const [searchParams] = useSearchParams();
  const scanId = searchParams.get('scan_id') || undefined;
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');

  const { data, isLoading, error } = useQuery({
    queryKey: ['licenses', scanId],
    queryFn: () => api.licenses(scanId),
  });

  const rows = useMemo(() => {
    return (data?.licenses ?? []).filter((l) => {
      if (
        statusFilter !== 'all' &&
        (l.detection_source === 'not-inspected' ? 'uninspected' : l.policy_status) !== statusFilter
      )
        return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        return (
          l.package_name.toLowerCase().includes(q) ||
          l.spdx_id.toLowerCase().includes(q) ||
          l.license_expression.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [data, search, statusFilter]);

  const counts = useMemo(() => {
    const out = { allowed: 0, review_required: 0, restricted: 0, denied: 0, unknown: 0, uninspected: 0 };
    (data?.licenses ?? []).forEach((l) => {
      if (l.detection_source === 'not-inspected') {
        out.uninspected++;
        return;
      }
      out[l.policy_status] = (out[l.policy_status] ?? 0) + 1;
    });
    return out;
  }, [data]);

  if (error) return <p role="alert">{error.message}</p>;
  return (
    <div className="space-y-5">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wider text-primary">
            License Compliance Inspector
          </p>
          <h1 className="mt-1 text-2xl font-bold tracking-tight text-foreground">
            License Detection &amp; Policy Review
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Combining ScanCode Toolkit file evidence and declared package metadata. Unknown licenses are never
            treated as permissive.
          </p>
        </div>
        <Link to="/settings">
          <Button variant="outline" size="sm">
            Configure Policy Lists
          </Button>
        </Link>
      </div>

      <Card className="border-sky-500/25 bg-sky-500/5 px-4 py-3 text-xs text-foreground flex items-start gap-2.5">
        <Info className="h-4 w-4 shrink-0 text-sky-500 mt-0.5" />
        <span>
          Detected license identifiers originate from ScanCode Toolkit and SBOM metadata. Policy statuses
          reflect your configurable organizational rules and <strong>do not constitute legal advice</strong>.
        </span>
      </Card>

      {/* Counts */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
        {[
          { k: 'allowed', label: 'Allowed', val: counts.allowed },
          { k: 'review_required', label: 'Review Required', val: counts.review_required },
          { k: 'restricted', label: 'Restricted', val: counts.restricted },
          { k: 'denied', label: 'Denied', val: counts.denied },
          { k: 'uninspected', label: 'Not inspected', val: counts.uninspected },
          { k: 'unknown', label: 'Unknown', val: counts.unknown },
        ].map((item) => (
          <button
            key={item.k}
            onClick={() => setStatusFilter((curr) => (curr === item.k ? 'all' : item.k))}
            className="text-left"
          >
            <Card
              className={`p-3.5 transition-all hover:border-primary/40 ${statusFilter === item.k ? 'ring-2 ring-primary/40' : ''}`}
            >
              <div className="text-[11px] uppercase text-muted-foreground">{item.label}</div>
              <div className="mt-1 text-xl font-bold tabular-nums">{item.val}</div>
            </Card>
          </button>
        ))}
      </div>

      <Card className="p-3 flex flex-wrap gap-3 items-center justify-between">
        <div className="relative w-full sm:w-80">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-muted-foreground" />
          <Input
            placeholder="Search package or SPDX ID…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="pl-9"
          />
        </div>
        <select
          aria-label="License policy status"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="h-9 rounded-lg border border-input bg-card px-3 text-xs text-foreground"
        >
          <option value="all">All policy statuses</option>
          <option value="denied">Denied</option>
          <option value="restricted">Restricted</option>
          <option value="review_required">Review required</option>
          <option value="uninspected">Not inspected</option>
          <option value="unknown">Unknown</option>
          <option value="allowed">Allowed</option>
        </select>
      </Card>

      {isLoading ? (
        <Skeleton className="h-72 w-full" />
      ) : rows.length === 0 ? (
        <EmptyState
          icon={<Scale className="h-6 w-6" />}
          title="No license findings match"
          description="Run a scan with license analysis enabled to inspect SPDX identifiers and ScanCode evidence."
        />
      ) : (
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="bg-secondary/50 text-xs font-medium text-muted-foreground">
                <tr>
                  <th className="px-4 py-2.5 text-left">Package / File</th>
                  <th className="px-4 py-2.5 text-left">SPDX ID</th>
                  <th className="px-4 py-2.5 text-left">Policy Status</th>
                  <th className="px-4 py-2.5 text-left">Source</th>
                  <th className="px-4 py-2.5 text-left">Evidence / Next Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border text-xs">
                {rows.map((l) => (
                  <tr key={l.id} className="hover:bg-secondary/35 align-top">
                    <td className="px-4 py-3">
                      <div className="font-medium text-foreground">{l.package_name}</div>
                      <div className="text-[11px] text-muted-foreground font-mono">
                        {l.package_version || 'source'} · {l.ecosystem}
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono font-semibold text-foreground">
                      {l.spdx_id}
                      {l.license_expression !== l.spdx_id && <p>{l.license_expression}</p>}
                      {l.confidence != null && l.confidence > 0 && (
                        <div className="text-[10px] font-normal text-muted-foreground">
                          {l.confidence.toFixed(0)}% match
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      <Badge className={policyStatusClass(l.policy_status)}>
                        {l.detection_source === 'not-inspected'
                          ? 'Not inspected'
                          : l.policy_status.replace('_', ' ')}
                      </Badge>
                    </td>
                    <td className="px-4 py-3 text-muted-foreground">{l.detection_source}</td>
                    <td className="px-4 py-3 max-w-md space-y-1">
                      {l.conflict_reason && <div className="text-foreground">{l.conflict_reason}</div>}
                      {l.suggested_action && (
                        <div className="text-muted-foreground">{l.suggested_action}</div>
                      )}
                      {l.evidence_path && (
                        <div className="font-mono text-[10px] text-muted-foreground truncate">
                          {l.evidence_path}
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
