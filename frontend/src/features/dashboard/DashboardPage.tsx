import { Link } from 'react-router-dom';

import { scanStatusLabel } from '@/lib/utils';
import { Orbit, ArrowUpRight } from 'lucide-react';
import { useState } from 'react';
import { latest, useHistoryData, stamp, covered } from '../history';

export function DashboardPage() {
  const history = useHistoryData();
  const [project, setProject] = useState('');
  if (history.error) return <p role="alert">Unable to load portfolio. {history.error?.message}</p>;
  if (history.isLoading) return <p role="status">Reading scan history…</p>;
  const all = history.data || [],
    active = latest(all),
    scans = active.filter((s) => !project || s.project_id === project);
  const bands = ['critical', 'high', 'medium', 'low', 'unknown'] as const;
  const colors = ['#ff796f', '#ffb467', '#f3dc85', '#74e1c0', '#b3bfcb'];
  const counts = bands.map((b) => scans.filter(covered).reduce((v, s) => v + s.summary[b], 0));
  const total = counts.reduce((a, b) => a + b, 0);
  const partial = scans.some((s) => s.status !== 'completed' || !covered(s));
  return (
    <div className="stack">
      <div className="bar justify-between">
        <div>
          <div className="eyebrow">Supply chain observatory</div>
          <h1>Security overview</h1>
        </div>
        {!!active.length && (
          <select
            className="field"
            aria-label="Project"
            value={project}
            onChange={(e) => setProject(e.target.value)}
          >
            <option value="">All active projects</option>
            {active.map((s) => (
              <option key={s.id} value={s.project_id}>
                {s.project_name}
              </option>
            ))}
          </select>
        )}
      </div>
      {!all.length ? (
        <section className="panel stack">
          <h2>No scans recorded yet</h2>
          <p>Start with a public GitHub repository, a ZIP archive or a CycloneDX or SPDX inventory.</p>
          <Link className="action w-fit" to="/scan">
            Scan Your First Project
          </Link>
        </section>
      ) : (
        <>
          {scans.length > 0 ? (
            <div className="split">
              <section
                style={{
                  background: '#0b302f',
                  color: '#f0fff7',
                  borderRadius: 18,
                  padding: '24px',
                  backgroundImage: 'radial-gradient(#addbc919 1px,transparent 1px)',
                  backgroundSize: '16px 16px',
                }}
              >
                <div className="bar justify-between">
                  <h2>Exposure by severity</h2>
                  <Link className="bar text-xs" to={'/intelligence?project=' + scans[0].project_id}>
                    Intelligence <ArrowUpRight size={15} />
                  </Link>
                </div>
                <div className="flex flex-wrap items-center justify-evenly gap-4 my-3">
                  <svg
                    viewBox="0 0 260 260"
                    className="w-[55%] max-w-[300px] min-w-[180px]"
                    role="img"
                    aria-label={total + ' observed findings'}
                  >
                    {Array.from({ length: 100 }, (_, i) => (
                      <path
                        key={i}
                        d={'M130 4v' + (i % 5 ? 4 : 8)}
                        stroke="#69938e"
                        transform={'rotate(' + i * 3.6 + ' 130 130)'}
                      />
                    ))}
                    {counts.map((n, i) => (
                      <g key={i} transform="rotate(-90 130 130)">
                        <circle
                          cx="130"
                          cy="130"
                          r={110 - i * 10}
                          stroke="#204542"
                          strokeWidth="7"
                          fill="none"
                        />
                        <circle
                          cx="130"
                          cy="130"
                          r={110 - i * 10}
                          pathLength="100"
                          stroke={colors[i]}
                          strokeWidth="7"
                          fill="none"
                          strokeDasharray={(100 * n) / Math.max(1, ...counts) + ' 101'}
                        >
                          <title>
                            {bands[i]} · {n}
                          </title>
                        </circle>
                      </g>
                    ))}
                    <text x="130" y="137" textAnchor="middle" fontSize="40" fontWeight="750" fill="white">
                      {scans.some(covered) ? total : '—'}
                    </text>
                    <text x="130" y="156" textAnchor="middle" fontSize="10" letterSpacing="2" fill="#acd1c7">
                      FINDINGS
                    </text>
                  </svg>
                  <div className="grow max-w-[215px] min-w-[130px]">
                    {bands.map((b, i) => (
                      <Link
                        key={b}
                        to={
                          '/vulnerabilities?severity=' +
                          b.toUpperCase() +
                          (project ? '&scan_id=' + scans[0].id : '')
                        }
                        className="flex gap-3 items-center border-b border-white/15 py-2 capitalize hover:underline"
                      >
                        <i style={{ background: colors[i], width: 9, height: 9, borderRadius: 3 }} />
                        {b}
                        <strong className="ml-auto number">{scans.some(covered) ? counts[i] : '—'}</strong>
                      </Link>
                    ))}
                  </div>
                </div>
                <p className="text-xs text-[#b2d1c6]">
                  Latest completed scan per project · Arcs relative to peak count
                  {partial ? ' · Partial coverage' : ''}
                </p>
              </section>
              <section className="panel flex flex-col gap-4">
                <div className="bar justify-between">
                  <h2>Inventory</h2>
                  <Orbit className="text-primary" />
                </div>
                <strong className="text-5xl tracking-tight">
                  {scans.reduce((n, s) => n + s.summary.total_components, 0).toLocaleString()}
                </strong>
                <p className="note">Components across {scans.length} project(s)</p>
                {scans.slice(0, 4).map((s) => (
                  <Link
                    key={s.id}
                    to={'/dependencies?scan_id=' + s.id}
                    className="bar justify-between jump border-b pb-2"
                  >
                    {s.project_name}
                    <span className="number">{s.summary.total_components} ↗</span>
                  </Link>
                ))}
                <Link className="action mt-auto" to={'/dependencies?scan_id=' + scans[0].id}>
                  Explore Dependency Universe ↗
                </Link>
              </section>
            </div>
          ) : (
            <p>No completed active scans available.</p>
          )}
          {!!scans.length && (
            <section className="panel">
              <div className="bar justify-between">
                <h2>Project risk</h2>
                <Link className="jump" to="/intelligence">
                  Compare projects ↗
                </Link>
              </div>
              <div className="overflow-auto">
                <table className="ledger">
                  <thead>
                    <tr>
                      {[
                        'Repository',
                        'Grade',
                        'Risk / 100',
                        'Critical',
                        'Fixable',
                        'Restricted + denied',
                        'Coverage',
                      ].map((k) => (
                        <th key={k}>{k}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {scans.map((s) => (
                      <tr key={s.id}>
                        <td>
                          <Link className="jump" to={'/projects/' + s.project_id}>
                            {s.project_name}
                          </Link>
                        </td>
                        <td>{covered(s) ? s.risk_grade || '—' : '—'}</td>
                        <td>
                          <div className="bar">
                            {covered(s) && (
                              <meter
                                min={0}
                                max={100}
                                low={20}
                                high={60}
                                optimum={0}
                                value={s.risk_score || 0}
                              />
                            )}
                            {covered(s) ? (s.risk_score ?? '—') : '—'}
                          </div>
                        </td>
                        <td>{covered(s) ? s.summary.critical : '—'}</td>
                        <td>{covered(s) ? s.summary.fixable_vulnerabilities : '—'}</td>
                        <td>
                          <Link className="jump" to={'/licenses?scan_id=' + s.id}>
                            {s.options.license_analysis
                              ? s.summary.license_denied + s.summary.license_restricted
                              : '—'}
                          </Link>
                        </td>
                        <td>
                          <Link to={'/scans/' + s.id}>{scanStatusLabel(s.status)} ↗</Link>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}
          <section className="panel">
            <div className="bar justify-between">
              <h2>Recent activity</h2>
              <Link className="jump" to={'/journey?project=' + project}>
                Security Journey ↗
              </Link>
            </div>
            {all
              .filter((s) => !project || s.project_id === project)
              .slice(0, 5)
              .map((s) => (
                <Link key={s.id} className="bar border-b py-3" to={'/scans/' + s.id}>
                  <span className="jump">{s.project_name}</span>
                  <code>{s.commit_sha?.slice(0, 7)}</code>
                  <span className="note">{stamp(s)}</span>
                  <span className="ml-auto">{scanStatusLabel(s.status)} ↗</span>
                </Link>
              ))}
          </section>
        </>
      )}
    </div>
  );
}
