import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import type { Scan, VulnerabilityFinding } from '@/types';
import { api } from '@/api/client';
import {
  comparable,
  covered,
  delta,
  download,
  issue,
  latest,
  ordered,
  stamp,
  Trends,
  useHistoryData,
  useSeries,
  when,
} from './history';
import { EChartWrapper } from './history';
import { kind } from './dependencies/space';

const day = 86400000;
function mean(values: number[]) {
  return values.length
    ? (values.reduce((n, v) => n + v, 0) / values.length / day).toFixed(2) + ' d'
    : 'Unavailable';
}
export function remediation(scans: Scan[], sets: VulnerabilityFinding[][], threshold: number) {
  const active = new Map<string, { start: number; critical: boolean }>();
  const times: number[] = [],
    critical: number[] = [];
  let intervals = 0,
    elapsed = 0;
  for (let i = 0; i < scans.length; i++) {
    const time = when(scans[i]);
    if (!i || !comparable(scans[i - 1], scans[i])) active.clear();
    else {
      intervals++;
      elapsed += time - when(scans[i - 1]);
    }
    const found = new Set(sets[i].map(issue));
    for (const [key, p] of active)
      if (!found.has(key)) {
        times.push(time - p.start);
        if (p.critical) critical.push(time - p.start);
        active.delete(key);
      }
    for (const v of sets[i]) {
      const key = issue(v);
      if (!active.has(key)) active.set(key, { start: time, critical: false });
      if (v.severity === 'CRITICAL') active.get(key)!.critical = true;
    }
  }
  const ages = [...active.values()].map((p) => when(scans.at(-1)!) - p.start);
  return {
    'Open issues': active.size,
    'Mean time to absence': mean(times),
    'Critical mean': mean(critical),
    'Mean observed age': intervals ? mean(ages) : 'Unavailable',
    'Over review age': intervals ? ages.filter((t) => t >= threshold * day).length : 'Unavailable',
    'Resolved / week': elapsed > 0 ? ((times.length * 7 * day) / elapsed).toFixed(2) : 'Unavailable',
  };
}
function rank(values: string[]) {
  const map = new Map<string, number>();
  for (const x of values) map.set(x, (map.get(x) || 0) + 1);
  return [...map].sort((a, b) => b[1] - a[1]);
}
function readiness(s: Scan) {
  const m = s.summary;
  if (m.critical || m.high || m.license_denied || m.license_restricted) return 'Hold';
  if (
    !covered(s) ||
    s.status !== 'completed' ||
    !s.options.license_analysis ||
    m.license_unknown ||
    m.license_review ||
    m.unknown ||
    !m.license_findings
  )
    return 'Review';
  return 'Pass';
}
export function Intelligence() {
  const history = useHistoryData(),
    navigate = useNavigate(),
    [params, setParams] = useSearchParams();
  const [range, setRange] = useState(0),
    [threshold, setThreshold] = useState(30);
  const records = (history.data || []).filter((s) => !range || when(s) >= Date.now() - day * range);
  const portfolio = latest(records),
    id = params.get('project') || portfolio[0]?.project_id;
  const scans = ordered(records.filter((s) => s.project_id === id));
  const current = scans.at(-1),
    series = useSeries(scans);
  const inventory = useQuery({
    queryKey: ['dependencies', current?.id],
    queryFn: () => api.dependencies(current!.id),
    enabled: !!current,
  });
  const licenses = useQuery({
    queryKey: ['licenses', current?.id],
    queryFn: () => api.licenses(current!.id),
    enabled: !!current,
  });
  const [group, setGroup] = useState('Package'),
    [chart, setChart] = useState('Concentration');
  const error = history.error || series.error || inventory.error || licenses.error;
  const sets = series.data,
    findings = sets?.at(-1) || [],
    m = current?.summary;
  const flow = new Map<string, { source: string; target: string; value: number }>();
  for (const f of findings) {
    const target = f.fix_available ? 'Fix listed' : 'No listed fix';
    for (const [from, to] of [
      ['Package · ' + f.ecosystem, f.severity],
      [f.severity, target],
    ]) {
      const k = JSON.stringify([from, to]);
      flow.set(k, { source: from, target: to, value: 1 + (flow.get(k)?.value || 0) });
    }
  }
  const flowLinks = [...flow.values()];
  const flowNodes = [...new Set(flowLinks.flatMap((e) => [e.source, e.target]))].map((name) => ({ name }));
  const ranked = rank(findings.map((v) => (group === 'Package' ? v.package_name : v.ecosystem)));
  const metrics = sets && current && covered(current) ? remediation(scans, sets, threshold) : undefined;
  const prev = scans.at(-2);
  const change = sets && current && prev && comparable(prev, current) ? delta(sets.at(-2)!, findings) : null;
  const insights: string[] = [];
  if (current && m) {
    if (m.fixable_vulnerabilities)
      insights.push(
        m.fixable_vulnerabilities +
          ' of ' +
          m.total_vulnerabilities +
          ' findings list a patch. Prioritize upgrades on critical paths and verify with a rescan.',
      );
    if (ranked.length)
      insights.push(
        ranked[0][0] +
          ' accounts for ' +
          ranked[0][1] +
          ' of ' +
          findings.length +
          ' findings. Review this concentration before release.',
      );
    if (m.license_unknown || m.license_not_inspected)
      insights.push(
        m.license_unknown +
          ' unknown license records and ' +
          (m.license_not_inspected ?? 'unrecorded') +
          ' uninspected components limit compliance assurance. Request upstream SPDX declarations.',
      );
    if (change && prev)
      insights.push(
        'Since ' +
          stamp(prev) +
          ', ' +
          change.New.length +
          ' new and ' +
          change.Resolved.length +
          ' absent issues. Confirm changes against the release diff before closing tickets.',
      );
  }
  const nodes = inventory.data?.components || [];
  const scope = rank(nodes.map(kind));
  const licenseRows = licenses.data?.licenses || [];
  const exposure = rank(
    licenseRows.map(
      (l) =>
        l.ecosystem + ' · ' + (l.detection_source === 'not-inspected' ? 'Not inspected' : l.policy_status),
    ),
  );
  const distribution = rank(
    licenseRows.map((l) => (l.detection_source === 'not-inspected' ? 'Not inspected' : l.license_expression)),
  );
  return (
    <div className="stack">
      <div className="bar justify-between">
        <div>
          <div className="eyebrow">Decision brief</div>
          <h1>Executive Intelligence</h1>
        </div>
        <div className="bar">
          <select
            aria-label="Date range"
            className="field"
            value={range}
            onChange={(e) => setRange(+e.target.value)}
          >
            {[0, 7, 30, 90, 365].map((v) => (
              <option key={v} value={v}>
                {v ? 'Last ' + v + ' days' : 'All time'}
              </option>
            ))}
          </select>
          <button className="control" onClick={() => window.print()}>
            Print / PDF
          </button>
          {current && sets && !error && (
            <button
              className="control"
              onClick={() =>
                download('executive-summary', {
                  portfolio,
                  scans,
                  insights,
                  metrics,
                  threshold,
                  change,
                  scope,
                  exposure,
                  distribution,
                })
              }
            >
              Export JSON
            </button>
          )}
        </div>
      </div>
      {error && <p role="alert">{error.message}</p>}
      {history.isLoading ? (
        <p>Reading scans…</p>
      ) : (
        <section className="panel">
          <h2>Release readiness</h2>
          <p className="note">
            Active projects · Latest completed scan within period · Higher risk is worse. Hold for critical or
            high findings or restricted or denied licenses. Review incomplete coverage and uncertain policy
            results.
          </p>
          {!portfolio.length ? (
            <p>No completed scans in this period.</p>
          ) : (
            <div className="overflow-auto">
              <table className="ledger">
                <thead>
                  <tr>
                    {[
                      'Project',
                      'Risk / 100',
                      'Grade',
                      'Critical',
                      'High',
                      'Fixable',
                      'Dependencies',
                      'License flags',
                      'Decision',
                    ].map((n) => (
                      <th key={n}>{n}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {portfolio.map((s) => (
                    <tr key={s.id} className={s.project_id === id ? 'bg-secondary' : ''}>
                      <td>
                        <button className="jump" onClick={() => setParams({ project: s.project_id })}>
                          {s.project_name}
                        </button>
                      </td>
                      <td title={stamp(s)}>
                        <div className="bar">
                          <div className="w-20 rounded bg-secondary overflow-hidden">
                            <div
                              className="h-2"
                              style={{
                                width: (covered(s) ? s.risk_score || 0 : 0) + '%',
                                background: (s.risk_score || 0) >= 60 ? '#e57b62' : '#2aa58a',
                              }}
                            />
                          </div>
                          {covered(s) ? (s.risk_score ?? '—') : '—'}
                        </div>
                      </td>
                      <td>{covered(s) ? s.risk_grade || '—' : '—'}</td>
                      {(['critical', 'high', 'fixable_vulnerabilities'] as const).map((k) => (
                        <td
                          key={k}
                          title={k + ' · ' + stamp(s)}
                          style={{
                            backgroundColor:
                              'rgba(229,121,82,' +
                              Math.min(0.38, s.summary[k] / Math.max(1, s.summary.total_vulnerabilities)) +
                              ')',
                          }}
                        >
                          {covered(s) ? s.summary[k] : '—'}
                        </td>
                      ))}
                      <td>{s.summary.total_components || '—'}</td>
                      <td>
                        {s.options.license_analysis
                          ? s.summary.license_denied + s.summary.license_restricted
                          : '—'}
                      </td>
                      <td>
                        <strong>{readiness(s)}</strong>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
      {current && m ? (
        <>
          <div className="bar justify-between">
            <div>
              <div className="eyebrow">Evidence through {stamp(current)}</div>
              <h2>
                {current.project_name} · Grade{' '}
                {covered(current) ? current.risk_grade || 'unavailable' : 'unavailable'}
              </h2>
            </div>
            <Link className="jump" to={'/journey?project=' + id}>
              Review history ↗
            </Link>
            <Link className="jump" to={'/scans/' + current.id}>
              Policy {current.policy_version} · Scan evidence ↗
            </Link>
          </div>
          <div className="split">
            <section className="panel">
              <Trends scans={scans} sets={sets} />
              <h2 className="mt-6">Remediation</h2>
              <label className="bar note my-3">
                Review age{' '}
                <select className="field" value={threshold} onChange={(e) => setThreshold(+e.target.value)}>
                  {[7, 14, 30, 60, 90].map((t) => (
                    <option key={t} value={t}>
                      {t} days
                    </option>
                  ))}
                </select>
              </label>
              {metrics ? (
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-4">
                  {Object.entries(metrics).map(([k, v]) => (
                    <div key={k} className="border-t pt-2">
                      <div className="note">{k}</div>
                      <strong className="text-lg">{v}</strong>
                    </div>
                  ))}
                </div>
              ) : (
                <p>{series.isLoading ? 'Reading findings…' : 'Vulnerability evidence unavailable.'}</p>
              )}
              <p className="note mt-4">
                Measured between comparable scans from first observation to first absence, by advisory and
                package. This estimates remediation time. Actual fix dates and pre-baseline age are unknown.
              </p>
            </section>
            <aside className="panel space-y-4">
              <div className="eyebrow">Recommended actions</div>
              {insights.length ? (
                insights.map((x) => (
                  <p className="border-b pb-4" key={x}>
                    {x}
                  </p>
                ))
              ) : (
                <p>Insufficient evidence for recommendations.</p>
              )}
              <Link className="jump" to={'/vulnerabilities?scan_id=' + current.id}>
                Open remediation queue ↗
              </Link>
            </aside>
          </div>
          <div className="split">
            <div className="panel">
              <div className="bar justify-between">
                <h2>Finding concentration</h2>
                <select
                  aria-label="Chart"
                  className="field"
                  value={chart}
                  onChange={(e) => setChart(e.target.value)}
                >
                  <option>Concentration</option>
                  <option>Fix availability</option>
                </select>
                {chart === 'Concentration' && (
                  <select
                    className="field"
                    aria-label="Group by"
                    value={group}
                    onChange={(e) => setGroup(e.target.value)}
                  >
                    <option>Package</option>
                    <option>Ecosystem</option>
                  </select>
                )}
              </div>
              {chart === 'Fix availability' ? (
                <>
                  <p className="note">
                    Flow width represents findings by ecosystem, severity and advisory fix availability in
                    this scan.
                  </p>
                  {flowLinks.length ? (
                    <EChartWrapper
                      height={300}
                      option={{
                        animation: false,
                        tooltip: { renderMode: 'richText' },
                        series: [
                          {
                            type: 'sankey',
                            nodeAlign: 'justify',
                            data: flowNodes,
                            links: flowLinks,
                            emphasis: { focus: 'adjacency' },
                            lineStyle: { color: 'gradient', opacity: 0.55 },
                            left: 6,
                            right: '25%',
                            label: { color: '#edfdf6', backgroundColor: '#16463e', padding: 3, fontSize: 10 },
                          },
                        ],
                      }}
                    />
                  ) : (
                    <p>No findings available for this chart.</p>
                  )}
                </>
              ) : (
                <>
                  <p className="note">
                    Area represents finding count in this scan. Select a tile to investigate.
                  </p>
                  {!!ranked.length ? (
                    <EChartWrapper
                      option={{
                        animation: false,
                        tooltip: { renderMode: 'richText' },
                        series: [
                          {
                            type: 'treemap',
                            roam: false,
                            nodeClick: false,
                            breadcrumb: { show: false },
                            left: 0,
                            right: 0,
                            top: 16,
                            bottom: 0,
                            color: ['#236b62', '#24586b', '#874740', '#745578', '#3e6477'],
                            label: { formatter: '{b}  {c}' },
                            data: ranked.map(([name, value], i) => ({
                              name,
                              value,
                              itemStyle: {
                                color: ['#236b62', '#24586b', '#874740', '#745578', '#3e6477'][i % 5],
                                borderColor: '#ffffff40',
                                borderWidth: 1,
                              },
                            })),
                          },
                        ],
                      }}
                      onNodeClick={(p) => {
                        if (p.name)
                          navigate(
                            '/vulnerabilities?scan_id=' +
                              current.id +
                              '&' +
                              (group === 'Package' ? 'search' : 'ecosystem') +
                              '=' +
                              encodeURIComponent(String(p.name)),
                          );
                      }}
                    />
                  ) : (
                    <p>No findings available for this chart.</p>
                  )}
                </>
              )}
              <h2 className="mt-4">Dependency exposure</h2>
              {scope.map(([k, v]) => (
                <p key={k} className="border-t py-2">
                  {k} · {v} packages · {nodes.filter((n) => kind(n) === k && n.vuln_count).length} affected
                </p>
              ))}
              <Link className="jump" to={'/dependencies?scan_id=' + current.id}>
                Investigate paths ↗
              </Link>
            </div>
            <section className="panel">
              <h2>License evidence</h2>
              <p className="note">Occurrences by ecosystem and policy · Latest scan</p>
              {[exposure, distribution].map((list, i) => (
                <div key={i} tabIndex={0} className="my-4 max-h-52 overflow-auto">
                  {list.length
                    ? list.map(([name, n]) => (
                        <div className="bar justify-between py-2 border-t" key={name}>
                          <span className="break-all">{name}</span>
                          <strong>{n}</strong>
                        </div>
                      ))
                    : 'No license evidence available.'}
                </div>
              ))}
              <Link className="jump" to={'/licenses?scan_id=' + current.id}>
                Review license records ↗
              </Link>
            </section>
          </div>
        </>
      ) : (
        <p>Select a project with completed scans in this period.</p>
      )}
    </div>
  );
}
