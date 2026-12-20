import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { CheckCircle2, Download, Eye, FileBox, Plus, X } from 'lucide-react';
import { api, downloadArtifact } from '@/api/client';
import { Badge, Button, Card, EmptyState, Skeleton } from '@/components/ui/primitives';
import { useToast } from '@/components/ui/Toast';
import { formatBytes, formatDate, truncateHash } from '@/lib/utils';

export function SBOMPage() {
  const [previewTitle, setPreviewTitle] = useState('');
  const [previewContent, setPreviewContent] = useState('');
  const [previewOpen, setPreviewOpen] = useState(false);
  const [searchParams] = useSearchParams();
  const { toast } = useToast();

  const filter = searchParams.get('scan_id');
  const {
    data: raw,
    error,
    isLoading,
  } = useQuery({
    queryKey: ['sboms'],
    queryFn: api.listSBOMs,
  });

  const handlePreview = async (scanId: string, format: 'cyclonedx-json' | 'spdx-json') => {
    try {
      const txt = await api.previewSBOM(scanId, format);
      setPreviewTitle(`${format} · Scan ${scanId.slice(0, 8)}`);
      setPreviewContent(
        txt.length > 80_000
          ? txt.slice(0, 80_000) + '\n\n… (truncated for preview; download full file)'
          : txt,
      );
      setPreviewOpen(true);
    } catch {
      setPreviewTitle('Preview unavailable');
      setPreviewContent('Could not load SBOM artifact content.');
      setPreviewOpen(true);
    }
  };

  const data = raw && { sboms: raw.sboms.filter((x) => !filter || x.scan_id === filter) };
  if (error) return <p role="alert">{error.message}</p>;
  return (
    <div className="space-y-6">
      {filter && (
        <div className="bar">
          Scan {filter.slice(0, 8)}
          <Link className="jump" to="/sbom">
            Show all
          </Link>
        </div>
      )}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wider text-primary">SBOM Studio</p>
          <h1 className="mt-1 text-2xl font-bold tracking-tight text-foreground">
            Software Bill of Materials
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            CycloneDX and SPDX documents from Syft and imported inventories. Validation covers basic structure
            only.
          </p>
        </div>
        <Link to="/scan">
          <Button className="gap-1.5">
            <Plus className="h-4 w-4" /> Import or Generate SBOM
          </Button>
        </Link>
      </div>

      {isLoading ? (
        <Skeleton className="h-64 w-full" />
      ) : (data?.sboms?.length ?? 0) === 0 ? (
        <EmptyState
          icon={<FileBox className="h-6 w-6" />}
          title="No SBOMs stored yet"
          description="Generate a real CycloneDX or SPDX SBOM by scanning a repository, or upload an existing SBOM JSON file."
          action={
            <Link to="/scan">
              <Button className="gap-1.5">
                <Plus className="h-4 w-4" /> New Scan
              </Button>
            </Link>
          }
        />
      ) : (
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="bg-secondary/50 text-xs font-medium text-muted-foreground">
                <tr>
                  <th className="px-5 py-2.5 text-left">Project</th>
                  <th className="px-4 py-2.5 text-left">Format</th>
                  <th className="px-4 py-2.5 text-left">Spec</th>
                  <th className="px-4 py-2.5 text-left">Tool</th>
                  <th className="px-4 py-2.5 text-right">Components</th>
                  <th className="px-4 py-2.5 text-right">Edges</th>
                  <th className="px-4 py-2.5 text-left">SHA-256</th>
                  <th className="px-4 py-2.5 text-left">Status</th>
                  <th className="px-5 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border text-xs">
                {data?.sboms.map((sb) => (
                  <tr key={sb.id} className="hover:bg-secondary/35">
                    <td className="px-5 py-3">
                      <Link
                        to={`/scans/${sb.scan_id}`}
                        className="font-medium text-foreground hover:text-primary"
                      >
                        {sb.project_name || sb.scan_id.slice(0, 8)}
                      </Link>
                      <div className="text-[10px] text-muted-foreground">
                        {formatDate(sb.created_at)} · {formatBytes(sb.size_bytes)}
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono font-medium">{sb.format}</td>
                    <td className="px-4 py-3 font-mono text-muted-foreground">{sb.spec_version || '—'}</td>
                    <td className="px-4 py-3 text-muted-foreground">
                      {sb.tool_name} {sb.tool_version}
                    </td>
                    <td className="px-4 py-3 text-right tabular-nums font-semibold">{sb.component_count}</td>
                    <td className="px-4 py-3 text-right tabular-nums text-muted-foreground">
                      {sb.relationship_count}
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-muted-foreground">
                      <span title={sb.content_hash}>{truncateHash(sb.content_hash)}</span>
                    </td>
                    <td className="px-4 py-3">
                      <Badge
                        className={
                          sb.validation_status === 'valid'
                            ? 'bg-emerald-500/12 text-emerald-700 border-emerald-500/25 dark:text-emerald-300'
                            : 'text-red-600'
                        }
                      >
                        {sb.validation_status === 'valid' && <CheckCircle2 className="h-3 w-3" />}{' '}
                        {sb.validation_status}
                      </Badge>
                    </td>
                    <td className="px-5 py-3 text-right whitespace-nowrap space-x-1">
                      <Link className="jump" to={'/dependencies?scan_id=' + sb.scan_id}>
                        Inventory
                      </Link>
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => handlePreview(sb.scan_id, sb.format)}
                        className="h-7 px-2 text-xs gap-1"
                      >
                        <Eye className="h-3 w-3" /> Preview
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-7 px-2 text-xs gap-1"
                        onClick={() =>
                          downloadArtifact(
                            `/api/scans/${sb.scan_id}/sbom/download?format=${sb.format}`,
                            `supplyshield-${sb.scan_id.slice(0, 8)}-${sb.format}.json`,
                          ).catch((err: Error) => toast('SBOM download failed', err.message, 'error'))
                        }
                      >
                        <Download className="h-3 w-3" /> Download
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {previewOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4 backdrop-blur-[2px]">
          <Card className="flex max-h-[85vh] w-full max-w-4xl flex-col overflow-hidden shadow-elevated">
            <div className="flex items-center justify-between border-b border-border px-5 py-3.5">
              <div className="text-sm font-semibold font-mono text-foreground">{previewTitle}</div>
              <Button
                variant="ghost"
                size="icon"
                onClick={() => setPreviewOpen(false)}
                aria-label="Close preview"
              >
                <X className="h-4 w-4" />
              </Button>
            </div>
            <pre className="flex-1 overflow-auto bg-slate-950 p-4 text-[11px] font-mono text-slate-200 leading-relaxed">
              {previewContent}
            </pre>
          </Card>
        </div>
      )}
    </div>
  );
}
