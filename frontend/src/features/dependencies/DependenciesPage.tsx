import { useEffect, useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { api } from '@/api/client';
import { download, done, label, useHistoryData } from '../history';
import type { ComponentNode, Scan } from '@/types';
import { kind, layout, linksFor, paint, pathFor, prune, reset, root, rotate, severity } from './space';

export function DependenciesPage() {
  const [params, setParams] = useSearchParams(),
    history = useHistoryData();
  const scans = history.data?.filter(done) || [];
  const scan =
    scans.find((s) => s.id === params.get('scan_id')) ||
    (!params.has('scan_id') ? scans.find((s) => !s.archived) : undefined);
  return (
    <div className="stack">
      <div className="bar justify-between">
        <div>
          <div className="eyebrow">Package topology</div>
          <h1>Dependency Universe</h1>
        </div>
        <select
          className="field max-w-full sm:max-w-sm"
          aria-label="Scan"
          value={scan?.id || ''}
          onChange={(e) => setParams({ scan_id: e.target.value })}
        >
          {!scan && <option value="">Choose a scan</option>}
          {scans.map((s) => (
            <option key={s.id} value={s.id}>
              {s.project_name} · {label(s)}
            </option>
          ))}
        </select>
      </div>
      {scan ? (
        <Universe key={scan.id} scan={scan} initial={params.get('package') || ''} />
      ) : (
        <p>
          {history.error?.message ||
            (history.isLoading ? 'Loading scans…' : 'Select a completed scan to explore its inventory.')}
        </p>
      )}
    </div>
  );
}
function Universe({ scan, initial }: { scan: Scan; initial: string }) {
  const graph = useQuery({ queryKey: ['dependencies', scan.id], queryFn: () => api.dependencies(scan.id) });
  if (graph.error) return <p role="alert">{graph.error.message}</p>;
  if (!graph.data) return <p>Loading inventory…</p>;
  if (!graph.data.components.length) return <p>No inventory available. Review scan coverage.</p>;
  return <MapView graph={graph.data} scan={scan} initial={initial} />;
}
function MapView({
  graph,
  scan,
  initial,
}: {
  graph: Awaited<ReturnType<typeof api.dependencies>>;
  scan: Scan;
  initial: string;
}) {
  const nodes = graph.components;
  const [mode, view] = useState<'2D' | '3D' | 'Table'>('3D'),
    flat = mode === '2D';
  const [eco, filterEco] = useState(''),
    [sev, filterSev] = useState(''),
    [scope, filterScope] = useState(''),
    [search, find] = useState(initial);
  const [selected, select] = useState(''),
    [hover, show] = useState(''),
    [closed, collapse] = useState(new Set<string>()),
    [limit, more] = useState(1000);
  const [cam, move] = useState(reset),
    [size, resize] = useState(0);
  const canvas = useRef<HTMLCanvasElement>(null),
    frame = useRef(0),
    hits = useRef<ReturnType<typeof paint>>([]);
  const drag = useRef<{ x: number; y: number; pan: boolean; moved: boolean } | null>(null);
  const links = useMemo(() => linksFor(nodes, graph.edges), [graph]);
  const hidden = useMemo(() => prune(links, closed), [links, closed]);
  const filtered = useMemo(
    () =>
      nodes.filter(
        (n) =>
          (!eco || n.ecosystem === eco) &&
          (!sev || (sev === 'Affected' ? n.vuln_count > 0 : n.max_severity === sev)) &&
          (!scope || kind(n) === scope) &&
          !hidden.has(n.bom_ref) &&
          (!search || [n.name, n.version, n.purl].join(' ').toLowerCase().includes(search.toLowerCase())),
      ),
    [nodes, eco, sev, scope, search, hidden],
  );
  const visible = useMemo(() => filtered.slice(0, limit), [filtered, limit]);
  const scene = useMemo(() => layout(visible, flat), [visible, flat]);
  const byRef = useMemo(() => new Map(nodes.map((n) => [n.bom_ref, n])), [nodes]);
  const active = byRef.get(selected),
    over = byRef.get(hover),
    project = scan.project_name || 'Project';
  const path = useMemo(() => pathFor(selected, links), [links, selected]);
  const edges = useMemo(
    () => links.filter(([a, b]) => !closed.has(a) && scene.positions.has(a) && scene.positions.has(b)),
    [links, closed, scene],
  );
  function stop() {
    cancelAnimationFrame(frame.current);
  }
  function clear() {
    stop();
    select('');
    show('');
  }
  function fit() {
    clear();
    move(reset());
  }
  function zoom(factor: number) {
    stop();
    move((c) => ({ ...c, zoom: Math.max(0.3, Math.min(18, c.zoom * factor)) }));
  }
  function focus(n: ComponentNode) {
    stop();
    select(n.bom_ref);
    const pos = scene.positions.get(n.bom_ref);
    if (!pos) return;
    const point = rotate(pos, cam, flat),
      start = performance.now();
    const step = (time: number) => {
      const t = matchMedia('(prefers-reduced-motion: reduce)').matches
        ? 1
        : 1 - Math.pow(1 - Math.min(1, (time - start) / 320), 3);
      move({
        ...cam,
        x: cam.x + (-point.x - cam.x) * t,
        y: cam.y + (-point.y - cam.y) * t,
        zoom: cam.zoom + (Math.max(2, cam.zoom) - cam.zoom) * t,
      });
      if (t < 1) frame.current = requestAnimationFrame(step);
    };
    frame.current = requestAnimationFrame(step);
  }
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (e.key === 'Escape') clear();
    };
    window.addEventListener('keydown', key);
    return () => {
      stop();
      window.removeEventListener('keydown', key);
    };
  }, []);
  useEffect(() => {
    const c = canvas.current;
    if (!c) return;
    const ro = new ResizeObserver(() => resize((x) => x + 1));
    ro.observe(c);
    function wheel(e: WheelEvent) {
      e.preventDefault();
      zoom(Math.exp(-e.deltaY * 0.001));
    }
    c.addEventListener('wheel', wheel, { passive: false });
    return () => {
      ro.disconnect();
      c.removeEventListener('wheel', wheel);
    };
  }, [mode]);
  useEffect(() => {
    if (canvas.current)
      hits.current = paint(canvas.current, scene, visible, edges, cam, flat, selected, path, hover, project);
  }, [scene, cam, selected, path, hover, size, edges, mode]);
  function hit(e: React.PointerEvent<HTMLCanvasElement>) {
    const box = e.currentTarget.getBoundingClientRect();
    return hits.current
      .slice()
      .reverse()
      .find((p) => Math.hypot(p.x - e.clientX + box.left, p.y - e.clientY + box.top) < 9)?.n;
  }
  function filter(title: string, value: string, options: string[], set: (v: string) => void) {
    return (
      <select
        aria-label={title}
        className="field"
        value={value}
        onChange={(e) => {
          fit();
          set(e.target.value);
        }}
      >
        <option value="">{title}</option>
        {options.map((o) => (
          <option key={o}>{o}</option>
        ))}
      </select>
    );
  }
  return (
    <>
      <div className="bar">
        <input
          aria-label="Find package"
          placeholder="Find package or PURL"
          className="field grow"
          value={search}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && visible[0]) focus(visible[0]);
          }}
          onChange={(e) => {
            fit();
            find(e.target.value);
          }}
        />
        {filter('Ecosystem', eco, [...new Set(nodes.map((n) => n.ecosystem))], filterEco)}
        {filter('Severity', sev, ['Affected', ...Object.keys(severity)], filterSev)}
        {filter('Scope', scope, ['Direct', 'Transitive', 'Unclassified'], filterScope)}
        {(['3D', '2D', 'Table'] as const).map((m) => (
          <button
            className="control"
            key={m}
            aria-pressed={mode === m}
            onClick={() => {
              stop();
              view(m);
              move(reset());
            }}
          >
            {m}
          </button>
        ))}
      </div>
      <div className="bar note">
        {visible.length} of {filtered.length} matches · {edges.length} visible links ·{' '}
        {nodes.filter((n) => kind(n) === 'Unclassified').length} unclassified in scan
        {filtered.length > limit && (
          <button className="control" onClick={() => more((n) => n + 1000)}>
            Load 1,000 more
          </button>
        )}
        <button
          className="jump ml-auto"
          onClick={() => {
            fit();
            filterEco('');
            filterScope('');
            filterSev('');
            find('');
            collapse(new Set());
          }}
        >
          Clear filters & expand all
        </button>
        <button className="jump" onClick={() => download('inventory-' + scan.id, graph)}>
          Export inventory
        </button>
      </div>
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_285px]">
        {mode === 'Table' ? (
          <div className="panel overflow-auto max-h-[600px]">
            <table className="ledger">
              <thead>
                <tr>
                  {['Package', 'Version', 'Ecosystem', 'Scope', 'Findings', 'License', 'Source'].map((x) => (
                    <th key={x}>{x}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {visible.map((n) => (
                  <tr key={n.bom_ref}>
                    <td>
                      <button className="jump" onClick={() => select(n.bom_ref)}>
                        {n.name}
                      </button>
                    </td>
                    <td>{n.version || '—'}</td>
                    <td>{n.ecosystem}</td>
                    <td>{kind(n)}</td>
                    <td>
                      {n.vuln_count} {n.max_severity}
                    </td>
                    <td>{n.licenses.join(', ') || '—'}</td>
                    <td>{n.source_scanner}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div
            className="min-w-0 rounded-2xl overflow-hidden text-white"
            style={{ background: 'radial-gradient(ellipse at center,#16434a,#081f26 75%)' }}
          >
            <div className="bar p-3 text-xs">
              <button className="border border-white/40 px-3 py-1 rounded-lg" onClick={fit}>
                Reset camera
              </button>
              <button
                onClick={() => {
                  stop();
                  move({ ...cam, x: 0, y: 0, zoom: 1 });
                }}
              >
                Fit graph
              </button>
              <button className="ml-auto p-2" aria-label="Zoom out" onClick={() => zoom(0.8)}>
                −
              </button>
              <code>{Math.round(cam.zoom * 100)}%</code>
              <button aria-label="Zoom in" className="p-2" onClick={() => zoom(1.25)}>
                +
              </button>
            </div>
            <div className="relative">
              <canvas
                aria-label="Dependency map"
                tabIndex={0}
                className="w-full h-[480px] touch-none cursor-grab active:cursor-grabbing"
                onKeyDown={(e) => {
                  if (e.key === '+' || e.key === '-') zoom(e.key === '+' ? 1.2 : 0.8);
                  if (e.key.startsWith('Arrow')) {
                    e.preventDefault();
                    stop();
                    move({
                      ...cam,
                      x: cam.x + (e.key === 'ArrowLeft' ? -0.1 : e.key === 'ArrowRight' ? 0.1 : 0),
                      y: cam.y + (e.key === 'ArrowUp' ? -0.1 : e.key === 'ArrowDown' ? 0.1 : 0),
                    });
                  }
                }}
                ref={canvas}
                onContextMenu={(e) => e.preventDefault()}
                onPointerDown={(e) => {
                  stop();
                  e.currentTarget.setPointerCapture(e.pointerId);
                  drag.current = {
                    x: e.clientX,
                    y: e.clientY,
                    pan: flat || e.shiftKey || e.button !== 0,
                    moved: false,
                  };
                }}
                onPointerMove={(e) => {
                  const d = drag.current;
                  if (!d) {
                    show(hit(e)?.bom_ref || '');
                    return;
                  }
                  const dx = e.clientX - d.x,
                    dy = e.clientY - d.y;
                  if (!d.moved && Math.hypot(dx, dy) < 3) return;
                  d.moved = true;
                  d.x = e.clientX;
                  d.y = e.clientY;
                  show('');
                  const scale = Math.min(e.currentTarget.clientWidth, e.currentTarget.clientHeight) * 0.43;
                  move((c) =>
                    d.pan
                      ? { ...c, x: c.x + dx / (scale * c.zoom), y: c.y + dy / (scale * c.zoom) }
                      : { ...c, yaw: c.yaw + dx * 0.009, pitch: c.pitch - dy * 0.009 },
                  );
                }}
                onPointerUp={(e) => {
                  if (drag.current && !drag.current.moved) {
                    const n = hit(e);
                    if (n) select(n.bom_ref);
                    else clear();
                  }
                  drag.current = null;
                }}
                onPointerCancel={() => (drag.current = null)}
                onPointerLeave={() => show('')}
              />
              {over && (
                <span className="absolute bottom-1 left-3 bg-black/75 p-2 rounded pointer-events-none text-xs">
                  {over.name} {over.version} · {over.vuln_count} findings
                </span>
              )}
              {!visible.length && <p className="absolute top-12 left-4">No matching packages</p>}
            </div>
            <div className="bar px-4 pb-4 text-xs">
              {Object.entries(severity).map(([s, c]) => (
                <span key={s} style={{ color: c }}>
                  ● {s}
                </span>
              ))}
              <span>○ Direct</span>
              <span>● Other</span>
            </div>
          </div>
        )}
        <aside className="panel space-y-4 break-words">
          <div className="eyebrow">Package inspector</div>
          {active ? (
            <>
              <h2>{active.name}</h2>
              <p>
                {active.version} · {active.ecosystem} · {kind(active)}
              </p>
              <p>
                {active.max_severity} · {active.vuln_count} findings
              </p>
              <div className="bar">
                {mode !== 'Table' && (
                  <button className="control" onClick={() => focus(active)}>
                    Focus
                  </button>
                )}
                <button className="control" onClick={clear}>
                  Clear selection
                </button>
                {links.some(([a]) => a === selected) && (
                  <button
                    className="control"
                    onClick={() => {
                      const set = new Set(closed);
                      if (!set.delete(selected)) set.add(selected);
                      collapse(set);
                    }}
                  >
                    {closed.has(selected) ? 'Expand' : 'Collapse'} branch
                  </button>
                )}
              </div>
              <p className="note break-all">{active.purl || active.bom_ref}</p>
              <p>
                {active.licenses.join(', ') || 'No declared license'} · {active.source_scanner}
              </p>
              <p className="note break-all">
                {Object.entries(active.hashes)
                  .map(([k, v]) => k + ' ' + v)
                  .join(' ')}
              </p>
              <div className="eyebrow">Dependency path</div>
              <p>
                {path.length
                  ? path.map((id) => (id === root ? project : byRef.get(id)?.name)).join(' → ')
                  : 'No verified project path.'}
              </p>
              <Link
                className="jump"
                to={'/vulnerabilities?scan_id=' + scan.id + '&search=' + encodeURIComponent(active.name)}
              >
                Investigate findings ↗
              </Link>
            </>
          ) : (
            <>
              <h2>{project}</h2>
              <p className="note">
                Drag to orbit in 3D. Shift-drag to pan. Scroll to zoom. Click empty space or press Esc to
                deselect.
              </p>
              <p className="note">
                Only verified relationships are connected. Isolated packages have no visible path.
              </p>
              <div className="eyebrow">Select to focus</div>
              <div className="max-h-64 overflow-auto">
                {visible.slice(0, 60).map((n) => (
                  <button
                    className="w-full flex justify-between text-left py-2 border-b jump"
                    key={n.bom_ref}
                    onClick={() => focus(n)}
                  >
                    {n.name} <span>{n.vuln_count}</span>
                  </button>
                ))}
              </div>
            </>
          )}
        </aside>
      </div>
      <div className="bar">
        <Link className="jump" to={'/journey?project=' + scan.project_id}>
          Security Journey ↗
        </Link>
        <Link className="jump" to={'/intelligence?project=' + scan.project_id}>
          Executive Intelligence ↗
        </Link>
        <Link className="jump" to={'/scans/' + scan.id}>
          Scan evidence ↗
        </Link>
      </div>
    </>
  );
}
