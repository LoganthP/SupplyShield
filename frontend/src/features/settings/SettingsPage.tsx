import { useTheme } from '@/components/layout/ThemeProvider';
import { readOptions } from './preferences';
import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Activity, CheckCircle2, Save, ShieldAlert } from 'lucide-react';
import { api } from '@/api/client';
import type { RiskWeights } from '@/types';
import { Badge, Button, Card, Input, Skeleton, Textarea } from '@/components/ui/primitives';
import { useToast } from '@/components/ui/Toast';
import { formatDate } from '@/lib/utils';

export function SettingsPage() {
  const { toast } = useToast();
  const [options, setOptions] = useState(readOptions);
  const { theme, toggleTheme } = useTheme();
  const qc = useQueryClient();

  const { data: health } = useQuery({ queryKey: ['health'], queryFn: api.health, refetchInterval: 15_000 });
  const { data: policy, isLoading, error } = useQuery({ queryKey: ['policy'], queryFn: api.getPolicy });

  const [version, setVersion] = useState('1.0.0');
  const [allowed, setAllowed] = useState('');
  const [review, setReview] = useState('');
  const [restricted, setRestricted] = useState('');
  const [denied, setDenied] = useState('');
  const [notes, setNotes] = useState('');
  const [weights, setWeights] = useState<RiskWeights>({
    critical_vuln_weight: 20,
    high_vuln_weight: 10,
    medium_vuln_weight: 4,
    low_vuln_weight: 1,
    direct_vuln_multiplier: 1.25,
    unfixed_vuln_multiplier: 1.15,
    denied_license_weight: 12,
    restricted_license_weight: 6,
    unknown_license_weight: 1,
    missing_metadata_weight: 0.5,
    max_score: 100,
  });

  useEffect(() => {
    if (!policy) return;
    setVersion(policy.version);
    setAllowed((policy.allowed_licenses || []).join(', '));
    setReview((policy.review_licenses || []).join(', '));
    setRestricted((policy.restricted_licenses || []).join(', '));
    setDenied((policy.denied_licenses || []).join(', '));
    setNotes(policy.notes || '');
    setWeights(policy.risk_weights);
  }, [policy]);

  const splitList = (s: string) =>
    s
      .split(',')
      .map((x) => x.trim())
      .filter(Boolean);

  const saveMut = useMutation({
    mutationFn: () =>
      api.updatePolicy({
        version: version.trim() || '1.0.1',
        allowed_licenses: splitList(allowed),
        review_licenses: splitList(review),
        restricted_licenses: splitList(restricted),
        denied_licenses: splitList(denied),
        risk_weights: weights,
        notes: notes.trim(),
      }),
    onSuccess: () => {
      toast(
        'Policy saved',
        'New scans will evaluate licenses and risk using this updated policy.',
        'success',
      );
      void qc.invalidateQueries({ queryKey: ['policy'] });
    },
    onError: (err) => toast('Save failed', (err as Error).message, 'error'),
  });

  if (error) return <p role="alert">{error.message}</p>;
  if (isLoading) return <Skeleton className="h-96 w-full" />;

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div>
        <p className="text-xs font-semibold uppercase tracking-wider text-primary">Configuration</p>
        <h1 className="mt-1 text-2xl font-bold tracking-tight text-foreground">
          Policies &amp; System Health
        </h1>
        <p className="mt-1 text-sm text-muted-foreground">
          Customize SPDX license classifications and transparent risk scoring weights. Policies are versioned
          for reproducible historical assessments.
        </p>
      </div>

      <section className="panel space-y-4">
        <div className="bar justify-between">
          <h2>Workspace preferences</h2>
          <button className="control" onClick={toggleTheme}>
            Use {theme === 'dark' ? 'light' : 'dark'} theme
          </button>
        </div>
        <p className="note">
          Default settings for new scans in this browser. Rescans keep their original settings.
        </p>
        <div className="bar">
          {(
            [
              'vulnerability_analysis',
              'sbom_generation',
              'license_analysis',
              'dependency_graph',
              'include_dev_dependencies',
            ] as const
          ).map((k) => (
            <label key={k} className="bar control capitalize">
              <input
                type="checkbox"
                checked={options[k]}
                onChange={() => {
                  const changed = { ...options, [k]: !options[k] };
                  try {
                    localStorage.setItem('supplyshield-scan-options', JSON.stringify(changed));
                    setOptions(changed);
                  } catch {
                    toast('Unable to store preferences', 'Check browser storage permissions.', 'error');
                  }
                }}
              />
              {k.replaceAll('_', ' ')}
            </label>
          ))}
        </div>
        <p className="note">
          Completed evidence is retained when a project is archived. Configure API access and scanner
          credentials on the server.
        </p>
      </section>
      {/* Health Status */}
      <Card className="p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <Activity className="h-5 w-5 text-primary" />
          <div>
            <div className="text-sm font-semibold text-foreground">Platform Runtime Status</div>
            <div className="text-xs text-muted-foreground">
              PostgreSQL: {health?.database ? 'Connected' : 'Checking…'} · Queued jobs:{' '}
              {health?.queued_jobs ?? 0}
              {health?.last_worker_heartbeat
                ? ` · Last heartbeat: ${formatDate(health.last_worker_heartbeat)}`
                : ''}
            </div>
          </div>
        </div>
        <Badge
          className={
            health?.database
              ? 'bg-emerald-500/12 text-emerald-700 border-emerald-500/25 dark:text-emerald-300'
              : 'bg-amber-500/12 text-amber-800 border-amber-500/30'
          }
        >
          <CheckCircle2 className="h-3 w-3" /> {health?.status || 'unknown'}
        </Badge>
      </Card>

      {/* License Policy */}
      <Card className="p-5 space-y-4">
        <div className="flex items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-foreground">Configurable License Policy</h2>
            <p className="text-xs text-muted-foreground">
              Comma-separated SPDX identifiers. Unlisted licenses remain classified as unknown (never
              permissive).
            </p>
          </div>
          <div className="w-28">
            <label className="text-[10px] uppercase text-muted-foreground">Policy Version</label>
            <Input
              aria-label="version"
              value={version}
              onChange={(e) => setVersion(e.target.value)}
              className="h-8 font-mono text-xs"
            />
          </div>
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label className="text-xs font-medium text-emerald-700 dark:text-emerald-400">
              Allowed Licenses
            </label>
            <Textarea
              aria-label="allowed"
              value={allowed}
              onChange={(e) => setAllowed(e.target.value)}
              className="mt-1 font-mono text-xs"
            />
          </div>
          <div>
            <label className="text-xs font-medium text-amber-700 dark:text-amber-400">Review Required</label>
            <Textarea
              aria-label="review"
              value={review}
              onChange={(e) => setReview(e.target.value)}
              className="mt-1 font-mono text-xs"
            />
          </div>
          <div>
            <label className="text-xs font-medium text-orange-700 dark:text-orange-400">
              Restricted Licenses
            </label>
            <Textarea
              aria-label="restricted"
              value={restricted}
              onChange={(e) => setRestricted(e.target.value)}
              className="mt-1 font-mono text-xs"
            />
          </div>
          <div>
            <label className="text-xs font-medium text-red-700 dark:text-red-400">Denied Licenses</label>
            <Textarea
              aria-label="denied"
              value={denied}
              onChange={(e) => setDenied(e.target.value)}
              className="mt-1 font-mono text-xs"
            />
          </div>
        </div>
        <div>
          <label className="text-xs font-medium text-foreground">Policy Notes</label>
          <Input
            aria-label="notes"
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            className="mt-1 text-xs"
          />
        </div>
      </Card>

      {/* Risk Weights */}
      <Card className="p-5 space-y-4">
        <div className="flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 text-primary" />
          <div>
            <h2 className="text-sm font-semibold text-foreground">Explainable Risk Scoring Weights</h2>
            <p className="text-xs text-muted-foreground">
              Deterministic formula capped at max score (0–100). No opaque or AI-invented scores.
            </p>
          </div>
        </div>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 md:grid-cols-4">
          {(
            [
              ['critical_vuln_weight', 'Critical Vuln Weight'],
              ['high_vuln_weight', 'High Vuln Weight'],
              ['medium_vuln_weight', 'Medium Vuln Weight'],
              ['low_vuln_weight', 'Low Vuln Weight'],
              ['direct_vuln_multiplier', 'Direct Multiplier'],
              ['unfixed_vuln_multiplier', 'Unfixed Multiplier'],
              ['denied_license_weight', 'Denied License'],
              ['restricted_license_weight', 'Restricted License'],
              ['unknown_license_weight', 'Unknown license'],
              ['missing_metadata_weight', 'Missing metadata'],
            ] as [keyof RiskWeights, string][]
          ).map(([key, label]) => (
            <div key={key}>
              <label className="text-[11px] text-muted-foreground">{label}</label>
              <Input
                type="number"
                step="0.05"
                aria-label={label}
                value={weights[key]}
                onChange={(e) => setWeights((prev) => ({ ...prev, [key]: Number(e.target.value) || 0 }))}
                className="mt-1 h-8 font-mono text-xs tabular-nums"
              />
            </div>
          ))}
        </div>
        <div className="flex justify-end pt-2">
          <Button onClick={() => saveMut.mutate()} disabled={saveMut.isPending} className="gap-2">
            <Save className="h-4 w-4" />
            {saveMut.isPending ? 'Saving…' : 'Save Policy Configuration'}
          </Button>
        </div>
      </Card>
    </div>
  );
}
