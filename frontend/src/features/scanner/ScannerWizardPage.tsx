import { readOptions } from '../settings/preferences';
import { useEffect, useRef, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { z } from 'zod';
import {
  CheckCircle2,
  FileJson,
  FileUp,
  FolderArchive,
  Github,
  Loader2,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { api, type UploadLimits } from '@/api/client';
import type { ScanOptions } from '@/types';
import { Button, Card, Input, Textarea } from '@/components/ui/primitives';
import { useToast } from '@/components/ui/Toast';
import { cn, formatBytes } from '@/lib/utils';

const githubUrlSchema = z
  .string()
  .trim()
  .regex(/^https:\/\/github\.com\/[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/[A-Za-z0-9._-]{1,100}(?:\.git)?\/?$/, {
    message: 'Enter a valid public GitHub repository URL (https://github.com/owner/repository)',
  });

type SourceMode = 'github' | 'zip' | 'sbom';

export function ScannerWizardPage() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const { toast } = useToast();
  const fileRef = useRef<HTMLInputElement>(null);

  const [sourceType, setSourceType] = useState<SourceMode>(
    searchParams.get('source') === 'zip'
      ? 'zip'
      : searchParams.get('source') === 'sbom'
        ? 'sbom'
        : 'github',
  );
  const [repoUrl, setRepoUrl] = useState('');
  const [projectName, setProjectName] = useState('');
  const [description, setDescription] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [validationError, setValidationError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const [limits, setLimits] = useState<UploadLimits>();
  const [uploaded, setUploaded] = useState(0);
  const [loadingError, setLoadingError] = useState('');
  const [refresh, setRefresh] = useState(0);
  useEffect(() => {
    if (sourceType === 'github') return;
    let live = true;
    setLoadingError('');
    api
      .uploadLimits()
      .then((data) => {
        if (live) setLimits(data);
      })
      .catch(() => {
        if (live) setLoadingError('Cannot load upload limits.');
      });
    return () => {
      live = false;
    };
  }, [sourceType, refresh]);
  const cap = sourceType === 'github' ? undefined : limits?.[sourceType];
  const fileError =
    file && cap && file.size > cap
      ? `This file is ${(file.size / 1048576).toFixed(1)} MiB. The ${sourceType.toUpperCase()} limit is ${cap / 1048576} MiB.`
      : file?.size === 0
        ? 'Select a non-empty file.'
        : '';
  const [options, setOptions] = useState<ScanOptions>(readOptions);
  const toggleOption = (key: keyof ScanOptions) => setOptions((prev) => ({ ...prev, [key]: !prev[key] }));

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    if (submitting) return;
    setDragActive(false);
    const f = e.dataTransfer.files?.[0];
    if (f) {
      setFile(f);
      setValidationError('');
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setValidationError('');

    if (sourceType === 'github') {
      const parsed = githubUrlSchema.safeParse(repoUrl);
      if (!parsed.success) {
        setValidationError(parsed.error.issues[0].message);
        return;
      }
    } else if (!file) {
      setValidationError(
        sourceType === 'zip' ? 'Select a ZIP archive to scan.' : 'Select a CycloneDX or SPDX JSON SBOM file.',
      );
      return;
    }

    if (submitting || fileError || (sourceType !== 'github' && !limits)) return;
    setUploaded(0);
    if (
      sourceType !== 'sbom' &&
      !options.vulnerability_analysis &&
      !options.sbom_generation &&
      !options.dependency_graph &&
      !options.license_analysis
    ) {
      setValidationError('Enable at least one scanner.');
      return;
    }
    setSubmitting(true);
    try {
      const result =
        sourceType === 'github'
          ? await api.createGitHubScan({
              repository_url: repoUrl.trim(),
              project_name: projectName.trim() || undefined,
              description: description.trim() || undefined,
              options,
            })
          : await api.createFileScan({
              source_type: sourceType,
              project_id:
                sourceType === new URLSearchParams(location.search).get('source')
                  ? new URLSearchParams(location.search).get('project') || undefined
                  : undefined,
              file: file!,
              limits: limits!,
              onProgress: setUploaded,
              project_name: projectName.trim() || undefined,
              description: description.trim() || undefined,
              options,
            });
      toast('Scan queued', 'Streaming live execution stages from background worker.', 'success');
      navigate(`/scans/${result.id}`);
    } catch (err) {
      const msg = (err as Error).message;
      setValidationError(msg);
      toast('Failed to start scan', msg, 'error');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <div>
        <p className="text-xs font-semibold uppercase tracking-wider text-primary">Repository Scanner</p>
        <h1 className="mt-1 text-2xl font-bold tracking-tight text-foreground">New security scan</h1>
        <p className="mt-1 text-sm text-muted-foreground">
          Inspect manifests and lockfiles without running project scripts. Coverage depends on what the
          scanners recognize.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="space-y-5">
        {/* Step 1: Select Source */}
        <Card className="p-5 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-foreground">
            <span className="flex h-6 w-6 items-center justify-center rounded-full bg-primary/10 text-xs font-bold text-primary">
              1
            </span>
            Select Source Type
          </div>
          <div className="grid gap-3 sm:grid-cols-3">
            {[
              {
                id: 'github' as const,
                label: 'GitHub Repository',
                desc: 'Public HTTPS repo',
                icon: Github,
              },
              {
                id: 'zip' as const,
                label: 'ZIP Archive',
                desc: 'Upload source snapshot',
                icon: FolderArchive,
              },
              {
                id: 'sbom' as const,
                label: 'Import SBOM',
                desc: 'CycloneDX / SPDX JSON',
                icon: FileJson,
              },
            ].map(({ id, label, desc, icon: Icon }) => {
              const active = sourceType === id;
              return (
                <button
                  key={id}
                  disabled={submitting}
                  type="button"
                  onClick={() => {
                    setSourceType(id);
                    setFile(null);
                    setValidationError('');
                  }}
                  className={cn(
                    'flex flex-col items-start rounded-xl border p-4 text-left transition-all',
                    active
                      ? 'border-primary bg-accent/60 ring-1 ring-primary/40'
                      : 'border-border bg-card hover:bg-secondary/50',
                  )}
                >
                  <Icon className={cn('h-5 w-5', active ? 'text-primary' : 'text-muted-foreground')} />
                  <span className="mt-2.5 text-sm font-semibold text-foreground">{label}</span>
                  <span className="text-xs text-muted-foreground">{desc}</span>
                </button>
              );
            })}
          </div>
        </Card>

        {/* Step 2: Provide Source Input */}
        <Card className="p-5 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-foreground">
            <span className="flex h-6 w-6 items-center justify-center rounded-full bg-primary/10 text-xs font-bold text-primary">
              2
            </span>
            {sourceType === 'github'
              ? 'Repository URL'
              : sourceType === 'zip'
                ? 'Upload Project ZIP'
                : 'Upload SBOM Document'}
          </div>

          {sourceType === 'github' ? (
            <div className="space-y-3">
              <div>
                <label htmlFor="repo-url" className="text-xs font-medium text-foreground">
                  Public GitHub HTTPS URL
                </label>
                <Input
                  id="repo-url"
                  placeholder="https://github.com/owner/repository"
                  value={repoUrl}
                  onChange={(e) => setRepoUrl(e.target.value)}
                  className="mt-1.5 font-mono text-xs"
                  autoComplete="off"
                />
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="proj-name" className="text-xs font-medium text-foreground">
                    Project Name (optional)
                  </label>
                  <Input
                    id="proj-name"
                    placeholder="Defaults to owner/repository"
                    value={projectName}
                    onChange={(e) => setProjectName(e.target.value)}
                    className="mt-1.5"
                  />
                </div>
                <div>
                  <label htmlFor="proj-desc" className="text-xs font-medium text-foreground">
                    Notes (optional)
                  </label>
                  <Input
                    id="proj-desc"
                    placeholder="Service or release label"
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                    className="mt-1.5"
                  />
                </div>
              </div>
            </div>
          ) : (
            <div className="space-y-4">
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragActive(true);
                }}
                onDragLeave={() => setDragActive(false)}
                onDrop={handleDrop}
                onClick={() => fileRef.current?.click()}
                className={cn(
                  'cursor-pointer rounded-xl border-2 border-dashed p-8 text-center transition-colors',
                  dragActive
                    ? 'border-primary bg-accent/60'
                    : 'border-border hover:border-primary/50 hover:bg-secondary/35',
                )}
              >
                <input
                  ref={fileRef}
                  type="file"
                  disabled={submitting}
                  accept={sourceType === 'zip' ? '.zip,application/zip' : '.json,application/json'}
                  className="hidden"
                  onChange={(e) => {
                    const selected = e.target.files?.[0] ?? null;
                    setFile(selected);
                    setValidationError('');
                  }}
                />
                {file ? (
                  <div className="flex flex-col items-center">
                    {!fileError && cap && <CheckCircle2 className="h-8 w-8 text-emerald-500" />}
                    <p className="mt-2 text-sm font-semibold text-foreground">{file.name}</p>
                    <p className="text-xs text-muted-foreground">
                      {formatBytes(file.size)} · Click to replace
                    </p>
                  </div>
                ) : (
                  <div className="flex flex-col items-center">
                    <FileUp className="h-8 w-8 text-muted-foreground" />
                    <p className="mt-2 text-sm font-medium text-foreground">
                      Drag and drop your {sourceType === 'zip' ? '.zip archive' : 'CycloneDX or SPDX .json'}{' '}
                      here
                    </p>
                    <p className="mt-1 text-xs text-muted-foreground">Files are checked before analysis.</p>
                  </div>
                )}
              </div>

              {loadingError ? (
                <p role="alert">
                  {loadingError}{' '}
                  <button type="button" className="jump" onClick={() => setRefresh((n) => n + 1)}>
                    Retry
                  </button>
                </p>
              ) : limits && cap ? (
                <p className="note">
                  {sourceType.toUpperCase()} limit {cap / 1048576} MiB
                  {sourceType === 'zip' ? ` · ${limits.extracted / 1048576} MiB extracted` : ''}
                </p>
              ) : (
                <p role="status">Checking upload limits…</p>
              )}
              {fileError && (
                <p role="alert" className="text-red-600">
                  {fileError}
                </p>
              )}
              {submitting && file && sourceType === 'zip' && limits && file.size > limits.part && (
                <div role="status" className="space-y-1">
                  <progress
                    aria-label="ZIP upload"
                    className="w-full accent-primary"
                    value={uploaded}
                    max={file.size}
                  />
                  <p>
                    {formatBytes(uploaded)} of {formatBytes(file.size)} uploaded
                  </p>
                </div>
              )}
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="upload-proj-name" className="text-xs font-medium text-foreground">
                    Project Name (optional)
                  </label>
                  <Input
                    id="upload-proj-name"
                    placeholder="Defaults to filename"
                    value={projectName}
                    onChange={(e) => setProjectName(e.target.value)}
                    className="mt-1.5"
                  />
                </div>
                <div>
                  <label htmlFor="upload-proj-desc" className="text-xs font-medium text-foreground">
                    Description (optional)
                  </label>
                  <Textarea
                    id="upload-proj-desc"
                    placeholder="Optional release or branch context"
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                    className="mt-1.5 min-h-[38px]"
                  />
                </div>
              </div>
            </div>
          )}
        </Card>

        <details className="panel">
          <summary className="cursor-pointer font-semibold">Ecosystems and coverage</summary>
          <p className="note mt-2">
            Sources include npm, Python, Go, Java and Rust manifests. An inventory can include components
            without vulnerability or license evidence. Direct scope requires root or manifest evidence. Graph
            generation uses Syft and produces SBOM artifacts.
          </p>
        </details>
        {/* Step 3: Options */}
        <Card className="p-5 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-foreground">
            <span className="flex h-6 w-6 items-center justify-center rounded-full bg-primary/10 text-xs font-bold text-primary">
              3
            </span>
            Configure Scan Engines
          </div>
          <div className="grid gap-2.5 sm:grid-cols-2">
            {[
              {
                key: 'vulnerability_analysis' as const,
                label: 'Vulnerability analysis',
                desc: 'OSV-Scanner + OSV.dev advisory enrichment',
              },
              {
                key: 'sbom_generation' as const,
                label: 'SBOM generation',
                desc: 'Anchore Syft CycloneDX & SPDX JSON',
              },
              {
                key: 'license_analysis' as const,
                label: 'License inspection',
                desc: 'ScanCode Toolkit license & copyright evidence',
              },
              {
                key: 'dependency_graph' as const,
                label: 'Dependency graph',
                desc: 'Resolve direct & transitive component relationships',
              },
              {
                key: 'include_dev_dependencies' as const,
                label: 'Include dev dependencies',
                desc: 'Analyze development/test packages when tagged',
              },
            ].map((item) => (
              <label
                key={item.key}
                className="flex cursor-pointer items-start gap-3 rounded-lg border border-border bg-secondary/25 p-3 hover:bg-secondary/50 transition-colors"
              >
                <input
                  type="checkbox"
                  checked={options[item.key]}
                  onChange={() => toggleOption(item.key)}
                  className="mt-0.5 h-4 w-4 rounded border-input accent-indigo-600"
                />
                <div className="leading-tight">
                  <div className="text-xs font-semibold text-foreground">{item.label}</div>
                  <div className="mt-0.5 text-[11px] text-muted-foreground">{item.desc}</div>
                </div>
              </label>
            ))}
          </div>
        </Card>

        {validationError && (
          <div
            className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-700 dark:text-red-300"
            role="alert"
          >
            {validationError}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-xs text-muted-foreground">
            <ShieldCheck className="h-4 w-4 text-emerald-500" />
            Read-only static analysis · Zero arbitrary code execution
          </div>
          <Button
            type="submit"
            size="lg"
            disabled={submitting || !!fileError || (sourceType !== 'github' && (!limits || !!loadingError))}
            className="gap-2"
          >
            {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <Sparkles className="h-4 w-4" />}
            {submitting
              ? file && uploaded < file.size
                ? 'Uploading…'
                : 'Queuing Scan…'
              : 'Start Security Scan'}
          </Button>
        </div>
      </form>
    </div>
  );
}
