import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { FolderGit2, Github, Plus, Search, Archive, ExternalLink } from 'lucide-react';
import { api } from '@/api/client';
import { Badge, Button, Card, EmptyState, Input, Skeleton } from '@/components/ui/primitives';
import { useToast } from '@/components/ui/Toast';
import { cn, formatDate, riskGradeClass, scanStatusClass, scanStatusLabel } from '@/lib/utils';

export function ProjectsPage() {
  const { toast } = useToast();
  const qc = useQueryClient();
  const [search, setSearch] = useState('');

  const { data, isLoading, error } = useQuery({
    queryKey: ['projects'],
    queryFn: api.listProjects,
    refetchInterval: 12000,
  });

  const deleteMut = useMutation({
    mutationFn: api.deleteProject,
    onSuccess: () => {
      toast('Project archived', 'All evidence remains available in Security Journey.', 'success');
      void qc.invalidateQueries({ queryKey: ['projects'] });
      void qc.invalidateQueries();
    },
    onError: (err) => toast('Archive failed', (err as Error).message, 'error'),
  });

  const projects = (data?.projects ?? []).filter(
    (p) =>
      p.name.toLowerCase().includes(search.toLowerCase()) ||
      (p.repository_url ?? '').toLowerCase().includes(search.toLowerCase()),
  );

  if (error) return <p role="alert">{error.message}</p>;
  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wider text-primary">Inventory</p>
          <h1 className="mt-1 text-2xl font-bold tracking-tight text-foreground">Projects</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Manage scanned repositories, uploaded archives, and SBOM assessments.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <div className="relative w-64">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-muted-foreground" />
            <Input
              placeholder="Search projects…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="pl-9"
            />
          </div>
          <Link to="/scan">
            <Button className="gap-1.5">
              <Plus className="h-4 w-4" /> New Scan
            </Button>
          </Link>
        </div>
      </div>

      {isLoading ? (
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
          {Array.from({ length: 3 }).map((_, i) => (
            <Skeleton key={i} className="h-44" />
          ))}
        </div>
      ) : projects.length === 0 ? (
        <EmptyState
          icon={<FolderGit2 className="h-6 w-6" />}
          title={search ? 'No matching projects' : 'No projects yet'}
          description={
            search
              ? 'Try a different search query.'
              : 'Run your first repository, ZIP, or SBOM scan to populate the project inventory.'
          }
          action={
            !search && (
              <Link to="/scan">
                <Button className="gap-1.5">
                  <Plus className="h-4 w-4" /> Scan Project
                </Button>
              </Link>
            )
          }
        />
      ) : (
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
          {projects.map((p) => (
            <Card key={p.id} className="flex flex-col p-5 hover:border-primary/35 transition-colors">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <Link
                    to={`/projects/${p.id}`}
                    className="text-base font-semibold text-foreground hover:text-primary truncate block"
                  >
                    {p.name}
                  </Link>
                  <div className="mt-1 flex items-center gap-1.5 text-xs text-muted-foreground">
                    {p.source_type === 'github' && <Github className="h-3.5 w-3.5" />}
                    <span className="uppercase">{p.source_type}</span>
                    {p.default_branch && <span>· {p.default_branch}</span>}
                  </div>
                </div>
                {p.latest_risk_score != null && (
                  <span
                    className={cn(
                      'rounded-lg border px-2 py-0.5 text-xs font-bold tabular-nums',
                      riskGradeClass(p.latest_risk_grade),
                    )}
                  >
                    {p.latest_risk_score.toFixed(1)} {p.latest_risk_grade}
                  </span>
                )}
              </div>

              {p.repository_url && (
                <a
                  href={p.repository_url}
                  target="_blank"
                  rel="noreferrer"
                  className="mt-2 inline-flex items-center gap-1 truncate text-xs text-primary hover:underline"
                >
                  {p.repository_url} <ExternalLink className="h-3 w-3 shrink-0" />
                </a>
              )}

              <div className="mt-4 flex flex-wrap items-center gap-1.5 text-xs">
                {p.latest_status && (
                  <Badge className={scanStatusClass(p.latest_status)}>
                    {scanStatusLabel(p.latest_status)}
                  </Badge>
                )}
                {p.latest_summary && (
                  <>
                    <Badge className="bg-secondary text-secondary-foreground border-border tabular-nums">
                      {p.latest_summary.total_components} deps
                    </Badge>
                    {p.latest_summary.critical > 0 && (
                      <Badge className="bg-red-500/12 text-red-700 border-red-500/25 dark:text-red-300 tabular-nums">
                        {p.latest_summary.critical} crit
                      </Badge>
                    )}
                    {p.latest_summary.high > 0 && (
                      <Badge className="bg-orange-500/12 text-orange-700 border-orange-500/25 dark:text-orange-300 tabular-nums">
                        {p.latest_summary.high} high
                      </Badge>
                    )}
                  </>
                )}
              </div>

              <div className="mt-auto pt-4 flex items-center justify-between border-t border-border/70 text-xs text-muted-foreground">
                <span>
                  {p.scan_count} scan(s) · {formatDate(p.latest_scan_date || p.updated_at)}
                </span>
                <div className="flex items-center gap-1">
                  <Link to={`/projects/${p.id}`}>
                    <Button variant="ghost" size="sm" className="h-7 px-2 text-xs">
                      View
                    </Button>
                  </Link>
                  <Button
                    variant="ghost"
                    size="icon"
                    disabled={deleteMut.isPending}
                    className="h-7 w-7 text-muted-foreground hover:text-red-600"
                    aria-label={`Archive project ${p.name}`}
                    onClick={() => {
                      if (deleteMut.isPending) return;
                      if (window.confirm(`Archive "${p.name}" and keep its history?`)) {
                        deleteMut.mutate(p.id);
                      }
                    }}
                  >
                    <Archive className="h-3.5 w-3.5" />
                  </Button>
                </div>
              </div>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
