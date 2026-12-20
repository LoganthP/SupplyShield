import { useQuery } from '@tanstack/react-query';
import { api } from '@/api/client';
import type { Scan, VulnerabilityFinding } from '@/types';
import { lazy } from 'react';
export const EChartWrapper = lazy(() =>
  import('@/components/charts/EChartWrapper').then((m) => ({ default: m.EChartWrapper })),
);
import { useTheme } from '@/components/layout/ThemeProvider';

export type RecordScan = Scan & { archived?: boolean };
export const done = (s: Scan) => ['completed', 'completed_with_warnings'].includes(s.status);
export const covered = (s: Scan) =>
  done(s) &&
  !!s.options.vulnerability_analysis &&
  !!s.scanner_versions['osv-scanner'] &&
  s.scanner_versions['osv-scanner'] !== 'error' &&
  !s.risk_breakdown.unrated &&
  !s.warnings?.some((w) =>
    /no supported dependency|vulnerability coverage unavailable|vulnerability analysis could not complete/i.test(
      w,
    ),
  );
export const stamp = (s: Scan) => new Date(s.completed_at || s.created_at).toLocaleString();
export const when = (s: Scan) => Date.parse(s.completed_at || s.created_at);
export const label = (s: Scan) => stamp(s) + ' · ' + (s.commit_sha || s.id).slice(0, 8);
export const ordered = (all: RecordScan[]) =>
  all.filter(done).sort((a, b) => when(a) - when(b) || a.id.localeCompare(b.id));
export const latest = (all: RecordScan[]) =>
  Array.from(
    new Map(
      ordered(all)
        .filter((s) => !s.archived)
        .map((s) => [s.project_id, s]),
    ).values(),
  ).sort((a, b) => (b.risk_score ?? -1) - (a.risk_score ?? -1));
export function useHistoryData() {
  return useQuery({
    queryKey: ['history'],
    refetchInterval: 12000,
    queryFn: async () => {
      const [{ scans }, { projects }] = await Promise.all([api.listScans(), api.listProjects()]);
      const active = new Set(projects.map((p) => p.id));
      return scans.map((s) => ({ ...s, archived: !active.has(s.project_id) }));
    },
  });
}
export function download(name: string, content: unknown) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(content, null, 2)], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name + '.json';
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}
export async function findings(s: Scan) {
  const records: VulnerabilityFinding[] = [];
  if (!covered(s)) return records;
  for (let page = 1; ; page++) {
    const result = await api.listVulnerabilities({ scan_id: s.id, page, page_size: 200 });
    records.push(...result.findings);
    if (records.length >= result.total || !result.findings.length) break;
  }
  if (records.length !== s.summary.total_vulnerabilities)
    throw Error('Stored finding count differs from summary. Comparison suspended.');
  return records;
}
export function useSeries(scans: Scan[]) {
  return useQuery({
    queryKey: ['observations', ...scans.map((s) => s.id)],
    enabled: !!scans.length,
    staleTime: 60000,
    queryFn: async () => {
      const sets: VulnerabilityFinding[][] = [];
      for (const scan of scans) sets.push(await findings(scan));
      return sets;
    },
  });
}
export function comparable(a: Scan, b: Scan) {
  return (
    covered(a) &&
    covered(b) &&
    a.project_id === b.project_id &&
    a.source_type === b.source_type &&
    (a.source_type !== 'github' || a.source_ref === b.source_ref) &&
    a.options.include_dev_dependencies === b.options.include_dev_dependencies &&
    ![a, b].some((s) => s.warnings?.some((w) => /osv|vulnerab|unsupported|timeout/i.test(w)))
  );
}
export const issue = (v: VulnerabilityFinding) => JSON.stringify([v.primary_id, v.ecosystem, v.package_name]);
export function delta(a: VulnerabilityFinding[], b: VulnerabilityFinding[]) {
  const before = new Map(a.map((v) => [issue(v), v])),
    after = new Map(b.map((v) => [issue(v), v]));
  const title = (v: VulnerabilityFinding) => v.primary_id + ' · ' + v.ecosystem + '/' + v.package_name;
  return {
    New: [...after.values()].filter((v) => !before.has(issue(v))).map(title),
    Resolved: [...before.values()].filter((v) => !after.has(issue(v))).map(title),
    Severity: [...after.values()]
      .filter((v) => before.has(issue(v)) && before.get(issue(v))?.severity !== v.severity)
      .map((v) => title(v) + ' · ' + before.get(issue(v))?.severity + ' → ' + v.severity),
  };
}
export function Trends({ scans, sets }: { scans: Scan[]; sets?: VulnerabilityFinding[][] }) {
  const { theme } = useTheme();
  const ink = theme === 'dark' ? '#c2d8d2' : '#46615a';
  if (scans.length < 2)
    return <p className="note">Two completed scans of this project are needed for a trend.</p>;
  const series = ['Risk / 100', 'Findings', 'Components', 'New issues', 'Resolved issues'];
  return (
    <div className="min-w-0">
      <h2>Release progression</h2>
      <p className="note">
        Completed snapshots · Local time · Left axis counts, right axis risk points. Select a legend item to
        filter.
      </p>
      <EChartWrapper
        height={300}
        option={{
          animation: !matchMedia('(prefers-reduced-motion: reduce)').matches,
          tooltip: { trigger: 'axis', renderMode: 'richText' },
          color: ['#da6576', '#e59a40', '#229f93', '#8e82e5', '#58a749'],
          legend: { type: 'scroll', bottom: 0, textStyle: { color: ink } },
          grid: { left: 46, right: 40, bottom: 65, top: 20 },
          xAxis: { type: 'time', axisLabel: { color: ink } },
          yAxis: [
            {
              type: 'value',
              minInterval: 1,
              axisLabel: { color: ink },
              splitLine: { lineStyle: { color: ink, opacity: 0.14 } },
            },
            { type: 'value', max: 100, min: 0, axisLabel: { color: ink }, splitLine: { show: false } },
          ],
          series: series.map((name, j) => ({
            type: 'line' as const,
            name,
            symbolSize: 8,
            yAxisIndex: j === 0 ? 1 : 0,
            data: scans.map((s, i) => {
              const d = i && sets && comparable(scans[i - 1], s) ? delta(sets[i - 1], sets[i]) : null;
              return [
                when(s),
                [
                  covered(s) ? s.risk_score : undefined,
                  covered(s) ? s.summary.total_vulnerabilities : undefined,
                  s.summary.total_components || undefined,
                  d?.New.length,
                  d?.Resolved.length,
                ][j] ?? '-',
              ];
            }),
          })),
        }}
      />
    </div>
  );
}
