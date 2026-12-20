import { Link, useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { Download, FileBarChart2, Plus } from 'lucide-react';
import { api, downloadArtifact } from '@/api/client';
import { Badge, Button, Card, EmptyState, Skeleton } from '@/components/ui/primitives';
import { useToast } from '@/components/ui/Toast';
import { cn, formatBytes, formatDate, riskGradeClass, scanStatusClass, scanStatusLabel } from '@/lib/utils';

export function ReportsPage() {
  const [searchParams] = useSearchParams();
  const { toast } = useToast();
  const filter = searchParams.get('scan_id');
  const {
    data: raw,
    error,
    isLoading,
  } = useQuery({
    queryKey: ['reports'],
    queryFn: api.listReports,
  });

  const data = raw && { reports: raw.reports.filter((x) => !filter || x.scan_id === filter) };
  if (error) return <p role="alert">{error.message}</p>;
  return (
    <div className="space-y-6">
      {filter && (
        <div className="bar">
          Scan {filter.slice(0, 8)}
          <Link className="jump" to="/reports">
            Show all
          </Link>
        </div>
      )}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wider text-primary">
            Scan History &amp; Reports
          </p>
          <h1 className="mt-1 text-2xl font-bold tracking-tight text-foreground">
            Audit-Ready Security Reports
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Download JSON, CSV, and self-contained HTML reports generated strictly from stored scanner
            results.
          </p>
        </div>
        <Link to="/scan">
          <Button className="gap-1.5">
            <Plus className="h-4 w-4" /> New Scan
          </Button>
        </Link>
      </div>

      {isLoading ? (
        <Skeleton className="h-64 w-full" />
      ) : (data?.reports?.length ?? 0) === 0 ? (
        <EmptyState
          icon={<FileBarChart2 className="h-6 w-6" />}
          title="No reports generated yet"
          description="Completed scans automatically produce downloadable JSON, CSV, and HTML security reports alongside SBOM files."
          action={
            <Link to="/scan">
              <Button className="gap-1.5">
                <Plus className="h-4 w-4" /> Run First Scan
              </Button>
            </Link>
          }
        />
      ) : (
        <Card className="overflow-hidden">
          <div className="border-b border-border px-5 py-3.5">
            <h2 className="text-sm font-semibold text-foreground">
              Generated Report Artifacts ({data?.reports?.length ?? 0})
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="bg-secondary/50 text-xs font-medium text-muted-foreground">
                <tr>
                  <th className="px-5 py-2.5 text-left">Project</th>
                  <th className="px-4 py-2.5 text-left">Format</th>
                  <th className="px-4 py-2.5 text-left">Scan Status</th>
                  <th className="px-4 py-2.5 text-right">Risk</th>
                  <th className="px-4 py-2.5 text-right">Size</th>
                  <th className="px-4 py-2.5 text-right">Generated</th>
                  <th className="px-5 py-2.5 text-right">Download</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border text-xs">
                {data?.reports.map((rep) => (
                  <tr key={rep.id} className="hover:bg-secondary/35">
                    <td className="px-5 py-3">
                      <Link
                        to={`/scans/${rep.scan_id}`}
                        className="font-medium text-foreground hover:text-primary"
                      >
                        {rep.project_name || rep.scan_id.slice(0, 8)}
                      </Link>
                      <div className="font-mono text-[10px] text-muted-foreground">
                        {rep.scan_id.slice(0, 8)}…
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono font-semibold uppercase">{rep.format}</td>
                    <td className="px-4 py-3">
                      {rep.scan_status ? (
                        <Badge className={scanStatusClass(rep.scan_status)}>
                          {scanStatusLabel(rep.scan_status)}
                        </Badge>
                      ) : (
                        '—'
                      )}
                    </td>
                    <td className="px-4 py-3 text-right">
                      {rep.risk_score != null ? (
                        <span
                          className={cn(
                            'rounded-md border px-2 py-0.5 font-semibold tabular-nums',
                            riskGradeClass(rep.risk_grade),
                          )}
                        >
                          {rep.risk_score.toFixed(1)} {rep.risk_grade}
                        </span>
                      ) : (
                        '—'
                      )}
                    </td>
                    <td className="px-4 py-3 text-right tabular-nums text-muted-foreground">
                      {formatBytes(rep.size_bytes)}
                    </td>
                    <td className="px-4 py-3 text-right text-muted-foreground whitespace-nowrap">
                      {formatDate(rep.created_at)}
                    </td>
                    <td className="px-5 py-3 text-right">
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-7 px-2.5 text-xs gap-1"
                        onClick={() =>
                          downloadArtifact(
                            `/api/reports/${rep.id}`,
                            `supplyshield-report-${rep.scan_id.slice(0, 8)}.${rep.format}`,
                          ).catch((err: Error) => toast('Report download failed', err.message, 'error'))
                        }
                      >
                        <Download className="h-3 w-3" /> {rep.format.toUpperCase()}
                      </Button>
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
