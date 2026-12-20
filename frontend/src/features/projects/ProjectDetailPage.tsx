import { Link, useParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { ArrowLeft, ExternalLink } from 'lucide-react';
import { api } from '@/api/client';
import { Badge, Card, Skeleton } from '@/components/ui/primitives';
import {
  cn,
  formatDate,
  formatDuration,
  riskGradeClass,
  scanStatusClass,
  scanStatusLabel,
} from '@/lib/utils';

export function ProjectDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { data: project, isLoading } = useQuery({
    queryKey: ['project', id],
    queryFn: () => api.getProject(id!),
    enabled: Boolean(id),
  });

  const { data: historyData } = useQuery({
    queryKey: ['project-history', id],
    queryFn: () => api.projectHistory(id!),
    enabled: Boolean(id),
  });

  if (isLoading || !project) {
    return <Skeleton className="h-64 w-full" />;
  }

  return (
    <div className="space-y-6">
      <div>
        <Link
          to="/projects"
          className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground hover:text-foreground"
        >
          <ArrowLeft className="h-3 w-3" /> Back to Projects
        </Link>
        <div className="mt-1.5 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-foreground">{project.name}</h1>
            <p className="mt-0.5 text-xs text-muted-foreground">
              {project.source_type.toUpperCase()}
              {project.default_branch ? ` · Branch: ${project.default_branch}` : ''}
              {project.repository_url && (
                <>
                  {' · '}
                  <a
                    href={project.repository_url}
                    target="_blank"
                    rel="noreferrer"
                    className="text-primary hover:underline inline-flex items-center gap-1"
                  >
                    {project.repository_url} <ExternalLink className="h-3 w-3" />
                  </a>
                </>
              )}
            </p>
          </div>
          {project.latest_risk_score != null && (
            <div
              className={cn(
                'rounded-xl border px-4 py-2 text-right',
                riskGradeClass(project.latest_risk_grade),
              )}
            >
              <div className="text-[10px] uppercase tracking-wider font-semibold">Latest Risk</div>
              <div className="text-xl font-bold tabular-nums">
                {project.latest_risk_score.toFixed(1)} ({project.latest_risk_grade})
              </div>
            </div>
          )}
        </div>
      </div>

      <div className="bar">
        <Link className="control" to={'/journey?project=' + id}>
          Security Journey &amp; comparison
        </Link>
        <Link className="control" to={'/intelligence?project=' + id}>
          Executive Intelligence
        </Link>
        {project.latest_scan_id && (
          <Link className="control" to={'/scans/' + project.latest_scan_id}>
            Latest scan &amp; rescan
          </Link>
        )}
        {project.source_type !== 'github' && (
          <Link className="action" to={'/scan?project=' + id + '&source=' + project.source_type}>
            Upload next release
          </Link>
        )}
      </div>
      <Card className="overflow-hidden">
        <div className="border-b border-border px-5 py-3.5">
          <h2 className="text-sm font-semibold text-foreground">
            Scan History ({historyData?.scans?.length ?? 0})
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="bg-secondary/50 text-xs font-medium text-muted-foreground">
              <tr>
                <th className="px-5 py-2.5 text-left">Scan</th>
                <th className="px-4 py-2.5 text-left">Status</th>
                <th className="px-4 py-2.5 text-left">Commit</th>
                <th className="px-4 py-2.5 text-right">Deps</th>
                <th className="px-4 py-2.5 text-right">Vulns</th>
                <th className="px-4 py-2.5 text-right">Risk</th>
                <th className="px-4 py-2.5 text-right">Duration</th>
                <th className="px-5 py-2.5 text-right">Date</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {(historyData?.scans ?? []).map((s) => (
                <tr key={s.id} className="hover:bg-secondary/30">
                  <td className="px-5 py-3 font-mono text-xs">
                    <Link to={`/scans/${s.id}`} className="text-primary hover:underline">
                      {s.id.slice(0, 8)}…
                    </Link>
                  </td>
                  <td className="px-4 py-3">
                    <Badge className={scanStatusClass(s.status)}>{scanStatusLabel(s.status)}</Badge>
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-muted-foreground">
                    {s.commit_sha?.slice(0, 7) || '—'}
                  </td>
                  <td className="px-4 py-3 text-right tabular-nums">{s.summary.total_components}</td>
                  <td className="px-4 py-3 text-right tabular-nums font-medium">
                    {s.summary.total_vulnerabilities}
                  </td>
                  <td className="px-4 py-3 text-right tabular-nums">{s.risk_score?.toFixed(1) ?? '—'}</td>
                  <td className="px-4 py-3 text-right text-xs tabular-nums text-muted-foreground">
                    {formatDuration(s.duration_ms)}
                  </td>
                  <td className="px-5 py-3 text-right text-xs text-muted-foreground">
                    {formatDate(s.created_at)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
