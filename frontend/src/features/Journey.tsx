import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { api } from '@/api/client';
import { formatDuration, scanStatusLabel } from '@/lib/utils';
import type { Scan, VulnerabilityFinding } from '@/types';
import {
  comparable,
  covered,
  delta,
  done,
  download,
  label,
  ordered,
  stamp,
  Trends,
  useHistoryData,
  useSeries,
  when,
} from './history';

export async function inventory(id: string) {
  const [graph, licenses] = await Promise.all([api.dependencies(id), api.licenses(id)]);
  const names = new Map(
    graph.components.map((c) => [c.bom_ref, c.ecosystem + '/' + c.name + '@' + c.version]),
  );
  return {
    packages: graph.components.map((c) => ({ name: c.ecosystem + '/' + c.name, version: c.version })),
    sbom: graph.components
      .filter((c) => c.source_scanner !== 'osv-scanner')
      .map((c) => names.get(c.bom_ref)!),
    edges: graph.edges.map(
      (e) =>
        (names.get(e.parent_bom_ref) || e.parent_bom_ref) +
        ' → ' +
        (names.get(e.child_bom_ref) || e.child_bom_ref),
    ),
    licenses: licenses.licenses.map(
      (l) =>
        l.ecosystem +
        '/' +
        l.package_name +
        ' · ' +
        l.license_expression +
        ' · ' +
        l.policy_status +
        ' · ' +
        l.detection_source,
    ),
  };
}
type Inventory = Awaited<ReturnType<typeof inventory>>;
function changes(a: string[], b: string[]) {
  const A = new Set(a),
    B = new Set(b);
  return [
    ...b.filter((x) => !A.has(x)).map((x) => '+ ' + x),
    ...a.filter((x) => !B.has(x)).map((x) => '− ' + x),
  ];
}
export function diffInventory(a: Inventory, b: Inventory) {
  function groups(i: Inventory) {
    const map = new Map<string, Set<string>>();
    for (const p of i.packages) {
      if (!map.has(p.name)) map.set(p.name, new Set());
      map.get(p.name)!.add(p.version);
    }
    return new Map([...map].map(([k, v]) => [k, [...v].sort().join(', ')]));
  }
  const A = groups(a),
    B = groups(b);
  return {
    Introduced: [...B].filter(([n]) => !A.has(n)).map(([n, v]) => n + '@' + v),
    Removed: [...A].filter(([n]) => !B.has(n)).map(([n, v]) => n + '@' + v),
    Updated: [...B]
      .filter(([n, v]) => A.has(n) && A.get(n) !== v)
      .map(([n, v]) => n + ' · ' + A.get(n) + ' → ' + v),
    'SBOM components': a.sbom.length && b.sbom.length ? changes(a.sbom, b.sbom) : null,
    Relationships: a.edges.length && b.edges.length ? changes(a.edges, b.edges) : null,
    'License evidence and policy':
      a.licenses.length && b.licenses.length ? changes(a.licenses, b.licenses) : null,
  };
}
function Compare({ scans, sets }: { scans: Scan[]; sets?: VulnerabilityFinding[][] }) {
  const [left, setLeft] = useState(''),
    [right, setRight] = useState('');
  const a = scans.find((s) => s.id === left) || scans[0],
    b = scans.find((s) => s.id === right) || scans.at(-1)!;
  const pair = useQuery({
    queryKey: ['diff', a.id, b.id],
    queryFn: () => Promise.all([inventory(a.id), inventory(b.id)]),
    enabled: a !== b,
  });
  const issues = sets && comparable(a, b) ? delta(sets[scans.indexOf(a)], sets[scans.indexOf(b)]) : null;
  const diff = pair.data ? { ...diffInventory(pair.data[0], pair.data[1]), ...issues } : null;
  const score = a.risk_score != null && b.risk_score != null ? b.risk_score - a.risk_score : null;
  return (
    <section className="panel stack">
      <div className="bar justify-between">
        <h2>Release comparison</h2>
        {diff && (
          <button
            className="control"
            onClick={() => download('comparison', { base: a, target: b, diff, issues })}
          >
            Export JSON
          </button>
        )}
      </div>
      <div className="bar">
        {[a, b].map((s, i) => (
          <label className="grid gap-1 min-w-0 grow note" key={i}>
            {i ? 'Target' : 'Reference'}
            <select className="field" value={s.id} onChange={(e) => (i ? setRight : setLeft)(e.target.value)}>
              {scans.map((v, j) => (
                <option value={v.id} key={v.id}>
                  {!j ? 'Baseline · ' : ''}
                  {label(v)}
                </option>
              ))}
            </select>
          </label>
        ))}
      </div>
      {a === b ? (
        <p>Choose two different scans.</p>
      ) : (
        <>
          <div className="bar">
            <strong>
              Risk {a.risk_grade || '—'} → {b.risk_grade || '—'}
            </strong>
            <span className={score === null ? '' : score > 0 ? 'text-rose-600' : 'text-primary'}>
              {score === null
                ? 'Unrated'
                : score > 0
                  ? 'Increased by ' + score.toFixed(2)
                  : score < 0
                    ? 'Improved by ' + (-score).toFixed(2)
                    : 'Unchanged'}
            </span>
            <span>
              Policy {a.policy_version} → {b.policy_version} · Rule{' '}
              {String(a.risk_breakdown.rule_version || '—')} → {String(b.risk_breakdown.rule_version || '—')}
            </span>
          </div>
          <p className="note">
            Issue identity uses advisory, ecosystem and package across versions. Resolved means absent in the
            target. Inventory differences can also reflect scanner coverage. Missing evidence is unavailable.
          </p>
          {!issues && <p>Issue changes unavailable until comparable vulnerability results are loaded.</p>}
          {pair.error ? (
            <p role="alert">{pair.error.message}</p>
          ) : !diff ? (
            <p>Reading inventories…</p>
          ) : (
            <div className="grid sm:grid-cols-2 gap-x-6">
              {Object.entries(diff).map(([name, list]) => (
                <details key={name} className="border-t py-3 min-w-0">
                  <summary className="cursor-pointer">
                    {name} · {list?.length ?? 'Unavailable'}
                  </summary>
                  <div tabIndex={0} className="max-h-52 overflow-auto">
                    {list?.map((x, i) => (
                      <div key={i} className="break-all py-1 font-mono text-xs">
                        {x}
                      </div>
                    ))}
                  </div>
                </details>
              ))}
            </div>
          )}
        </>
      )}
    </section>
  );
}
export function Journey() {
  const history = useHistoryData(),
    all = history.data || [];
  const [params, setParams] = useSearchParams();
  const project = params.get('project') || '';
  const [term, search] = useState(''),
    [branch, setBranch] = useState(''),
    [status, setStatus] = useState(''),
    [date, setDate] = useState(''),
    [until, setUntil] = useState(''),
    [table, toggle] = useState(false);
  const byProject = all.filter((s) => !project || s.project_id === project);
  const completed = ordered(byProject),
    baseline = new Map(
      ordered(all)
        .reverse()
        .map((s) => [s.project_id, s.id]),
    );
  const matches = (s: Scan) => {
    const day = new Date(when(s)).toLocaleDateString('sv-SE');
    return (!branch || s.source_ref === branch) && (!date || day >= date) && (!until || day <= until);
  };
  const rows = byProject.filter(
    (s) =>
      matches(s) &&
      (!status || status === s.status) &&
      [s.id, s.project_name, s.source_ref, s.commit_sha].join(' ').toLowerCase().includes(term.toLowerCase()),
  );
  const scans = project ? completed.filter(matches) : [];
  const series = useSeries(scans);
  if (history.error) return <p role="alert">{history.error.message}</p>;
  return (
    <div className="stack">
      <div className="bar justify-between">
        <div>
          <div className="eyebrow">Analysis archive</div>
          <h1>Security Journey</h1>
        </div>
        <button className="control" onClick={() => window.print()}>
          Print / PDF
        </button>
      </div>
      <div className="bar no-print">
        <select
          className="field"
          aria-label="Project"
          value={project}
          onChange={(e) => {
            setParams({ project: e.target.value });
            setBranch('');
          }}
        >
          <option value="">All projects</option>
          {[...new Map(all.map((s) => [s.project_id, s])).values()].map((s) => (
            <option key={s.project_id} value={s.project_id}>
              {s.project_name}
              {s.archived ? ' · Archived' : ''}
            </option>
          ))}
        </select>
        <input
          className="field"
          placeholder="Search scans or commits"
          aria-label="Search scans"
          value={term}
          onChange={(e) => search(e.target.value)}
        />
        <select
          className="field"
          aria-label="Branch"
          value={branch}
          onChange={(e) => setBranch(e.target.value)}
        >
          <option value="">All branches</option>
          {[
            ...new Set(
              byProject
                .filter((s) => s.source_type === 'github')
                .map((s) => s.source_ref)
                .filter(Boolean),
            ),
          ].map((x) => (
            <option key={x}>{x}</option>
          ))}
        </select>
        <select
          className="field"
          aria-label="Status"
          value={status}
          onChange={(e) => setStatus(e.target.value)}
        >
          <option value="">All statuses</option>
          {[...new Set(all.map((s) => s.status))].map((x) => (
            <option key={x} value={x}>
              {scanStatusLabel(x)}
            </option>
          ))}
        </select>
        <input
          className="field"
          type="date"
          aria-label="From"
          value={date}
          onChange={(e) => setDate(e.target.value)}
        />
        –
        <input
          className="field"
          type="date"
          aria-label="Through"
          value={until}
          onChange={(e) => setUntil(e.target.value)}
        />
      </div>
      {project ? (
        <>
          <div className="panel">
            <Trends scans={scans} sets={series.data} />
            {series.error && <p role="alert">{series.error.message}</p>}
          </div>
          {completed.length > 1 && <ComparisonWithBaseline key={project} scans={completed} />}
        </>
      ) : (
        <p className="note">
          Select a project to compare releases and chart its history. Each baseline is the earliest completed
          analysis, including results with warnings.
        </p>
      )}
      <div className="bar justify-between">
        <h2>Scan records · {rows.length}</h2>
        <button className="control" onClick={() => toggle(!table)}>
          {table ? 'Timeline' : 'Table'}
        </button>
      </div>
      {!rows.length ? (
        <p>{history.isLoading ? 'Loading history…' : 'No scans match this view.'}</p>
      ) : (
        <div className={table ? 'panel overflow-auto' : 'border-l-2 ml-2 pl-5 space-y-4'}>
          <table className={table ? 'ledger' : 'block w-full'}>
            <thead className={table ? '' : 'sr-only'}>
              <tr>
                {[
                  'Project',
                  'Time / duration',
                  'Status',
                  'Grade',
                  'Critical / high / medium / low',
                  'Inventory',
                  'License flags',
                  'Evidence',
                ].map((k) => (
                  <th key={k}>{k}</th>
                ))}
              </tr>
            </thead>
            <tbody className={table ? '' : 'block space-y-4'}>
              {rows.map((s) => {
                const m = s.summary;
                const i = scans.indexOf(s);
                const previous = scans[i - 1];
                const change =
                  previous && series.data && comparable(previous, s)
                    ? delta(series.data[i - 1], series.data[i])
                    : null;
                return (
                  <tr
                    key={s.id}
                    className={
                      table
                        ? ''
                        : 'panel bar relative before:absolute before:-left-7 before:w-3 before:h-3 before:bg-primary before:rounded-full'
                    }
                  >
                    <td className="grid gap-1 mr-auto">
                      <Link className="jump" to={'/scans/' + s.id}>
                        {s.project_name} ↗
                      </Link>
                      <code className="text-xs break-all">
                        {s.source_ref} · {(s.commit_sha || s.id).slice(0, 8)}
                      </code>
                      {baseline.get(s.project_id) === s.id && <span className="eyebrow">Baseline</span>}
                    </td>
                    <td className="note" title={s.created_at}>
                      {stamp(s)} · {formatDuration(s.duration_ms)}
                    </td>
                    <td>{scanStatusLabel(s.status)}</td>
                    <td>
                      <b>
                        {s.risk_grade || '—'} {s.risk_score}
                      </b>
                    </td>
                    <td className="number">
                      {covered(s) ? [m.critical, m.high, m.medium, m.low].join(' / ') : '—'}{' '}
                      <small>C/H/M/L</small>
                    </td>
                    <td>
                      <Link className="jump" to={'/dependencies?scan_id=' + s.id}>
                        {done(s) ? m.total_components : '—'} packages
                      </Link>
                    </td>
                    <td>
                      {done(s) && s.options.license_analysis ? m.license_denied + m.license_restricted : '—'}{' '}
                      license flags
                    </td>
                    <td>
                      {change && (
                        <div className="note">
                          {change.New.length} new · {change.Resolved.length} resolved ·{' '}
                          {m.total_components - previous.summary.total_components >= 0 ? '+' : ''}
                          {m.total_components - previous.summary.total_components} net packages
                        </div>
                      )}
                      <div className="bar">
                        <Link className="jump" to={'/journey?project=' + s.project_id}>
                          History
                        </Link>
                        {done(s) && (
                          <Link className="jump" to={'/reports?scan_id=' + s.id}>
                            Reports ↗
                          </Link>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
function ComparisonWithBaseline({ scans }: { scans: Scan[] }) {
  const sets = useSeries(scans);
  return <Compare scans={scans} sets={sets.data} />;
}
