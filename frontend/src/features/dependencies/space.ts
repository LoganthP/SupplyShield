import { Vector3, Euler } from 'three';
import type { ComponentNode as Node, DependencyEdge } from '@/types';
export const severity: Record<string, string> = {
  CRITICAL: '#ff756c',
  HIGH: '#ffb262',
  MEDIUM: '#f8da85',
  LOW: '#88bafe',
  UNKNOWN: '#d8bcff',
};
export const kind = (c: Node) =>
  c.is_direct ? 'Direct' : (c.depth || 0) > 1 ? 'Transitive' : 'Unclassified';
export const root = '\0project';
export type Edge = [string, string];
export function linksFor(nodes: Node[], edges: DependencyEdge[]) {
  const refs = new Set(nodes.map((n) => n.bom_ref));
  const pairs: Edge[] = nodes.filter((n) => n.is_direct).map((n) => [root, n.bom_ref]);
  for (const e of edges)
    if (e.relationship_type !== 'describes' && refs.has(e.parent_bom_ref) && refs.has(e.child_bom_ref))
      pairs.push([e.parent_bom_ref, e.child_bom_ref]);
  return pairs;
}
export function pathFor(id: string, links: Edge[]) {
  const parents = new Map<string, string[]>();
  for (const [a, b] of links) {
    if (!parents.has(b)) parents.set(b, []);
    parents.get(b)!.push(a);
  }
  const next = new Map<string, string>(),
    queue = [id],
    seen = new Set(queue);
  for (let i = 0; i < queue.length; i++) {
    const child = queue[i];
    if (child === root) break;
    for (const p of parents.get(child) || [])
      if (!seen.has(p)) {
        seen.add(p);
        next.set(p, child);
        queue.push(p);
      }
  }
  if (!seen.has(root)) return [];
  const path = [root];
  while (next.has(path.at(-1)!)) path.push(next.get(path.at(-1)!)!);
  return path;
}
export function prune(links: Edge[], closed: Set<string>) {
  const kids = new Map<string, string[]>(),
    parents = new Map<string, string[]>();
  for (const [a, b] of links) {
    if (!kids.has(a)) kids.set(a, []);
    if (!parents.has(b)) parents.set(b, []);
    kids.get(a)!.push(b);
    parents.get(b)!.push(a);
  }
  const hidden = new Set<string>(),
    queue = [...closed];
  for (let i = 0; i < queue.length; i++)
    for (const child of kids.get(queue[i]) || []) {
      if (
        !hidden.has(child) &&
        !closed.has(child) &&
        parents.get(child)?.every((p) => closed.has(p) || hidden.has(p))
      ) {
        hidden.add(child);
        queue.push(child);
      }
    }
  return hidden;
}
export function layout(nodes: Node[], flat: boolean) {
  const groups = new Map<string, Node[]>();
  nodes.forEach((n) => {
    if (!groups.has(n.ecosystem)) groups.set(n.ecosystem, []);
    groups.get(n.ecosystem)!.push(n);
  });
  const positions = new Map<string, Vector3>([[root, new Vector3()]]);
  const clusters: { name: string; center: Vector3; r: number }[] = [];
  const count = groups.size;
  let index = 0;
  groups.forEach((group, name) => {
    const angle = (index++ / count) * 2 * Math.PI + 0.24;
    const r =
      count === 1
        ? 0.84
        : Math.min(0.5, 1.6 / count) * (0.35 + 0.65 * Math.sqrt(group.length / nodes.length));
    const center =
      count === 1
        ? new Vector3()
        : new Vector3(0.63 * Math.cos(angle), 0.63 * Math.sin(angle), flat ? 0 : 0.18 * Math.sin(angle * 3));
    clusters.push({ name, center, r });
    group.forEach((n, i) => {
      const t = (i + 0.5) / group.length,
        phi = 2.39996323 * i;
      const z = flat ? 0 : 1 - 2 * t;
      const radius =
        r * (flat ? Math.sqrt(t) : Math.sqrt(1 - z * z) * (0.64 + 0.36 * (((i * 37) % 101) / 100)));
      positions.set(
        n.bom_ref,
        new Vector3(Math.cos(phi) * radius, Math.sin(phi) * radius, z * r).add(center),
      );
    });
  });
  return { positions, clusters };
}
export const reset = () => ({ yaw: 0, pitch: 0, x: 0, y: 0, zoom: 1 });
export type Camera = ReturnType<typeof reset>;
export function rotate(pt: Vector3, cam: Camera, flat: boolean) {
  return flat ? pt.clone() : pt.clone().applyEuler(new Euler(cam.pitch, cam.yaw, 0));
}
export function paint(
  canvas: HTMLCanvasElement,
  scene: ReturnType<typeof layout>,
  nodes: Node[],
  edges: Edge[],
  cam: Camera,
  flat: boolean,
  selected: string,
  path: string[],
  hover: string,
  project: string,
) {
  const ctx = canvas.getContext('2d')!,
    w = canvas.clientWidth,
    h = canvas.clientHeight,
    dpr = Math.min(devicePixelRatio, 2);
  if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
  }
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);
  const scale = Math.min(w, h) * 0.43 * cam.zoom;
  function projectPoint(v: Vector3) {
    const p = rotate(v, cam, flat);

    return { x: w / 2 + (p.x + cam.x) * scale, y: h / 2 + (p.y + cam.y) * scale, z: p.z };
  }

  const points = new Map([...scene.positions].map(([k, v]) => [k, projectPoint(v)]));
  const focus = new Set([...path, selected].filter(Boolean));
  ctx.textAlign = 'center';
  ctx.font = '11px "IBM Plex Mono"';
  function circle(x: number, y: number, r: number) {
    ctx.beginPath();
    ctx.arc(x, y, r, 0, Math.PI * 2);
  }
  scene.clusters.forEach(({ name, center, r }) => {
    const { x, y } = projectPoint(center);
    circle(x, y, (r + 0.035) * scale);
    ctx.strokeStyle = '#77cbb552';
    ctx.setLineDash([3, 6]);
    ctx.stroke();
    ctx.setLineDash([]);
    ctx.fillStyle = '#97cabf';
    ctx.fillText(name, x, y - (r + 0.055) * scale);
  });
  for (const [a, b] of edges) {
    const p = points.get(a),
      q = points.get(b);
    if (!p || !q) continue;
    const hot = (focus.has(a) && focus.has(b)) || a === selected || b === selected;
    ctx.strokeStyle = hot ? '#e4ff99' : selected ? '#86beab32' : '#87d4c477';
    ctx.lineWidth = hot ? 1.8 : 0.85;
    ctx.beginPath();
    ctx.moveTo(p.x, p.y);
    ctx.lineTo(q.x, q.y);
    if (hot || edges.length < 900) {
      const t = Math.atan2(q.y - p.y, q.x - p.x),
        x = 0.34 * p.x + 0.66 * q.x,
        y = 0.34 * p.y + 0.66 * q.y;
      for (const d of [-0.55, 0.55]) {
        ctx.moveTo(x, y);
        ctx.lineTo(x - 5 * Math.cos(t + d), y - 5 * Math.sin(t + d));
      }
    }
    ctx.stroke();
  }
  ctx.lineWidth = 1;
  const hits = nodes.map((n) => ({ n, ...points.get(n.bom_ref)! })).sort((a, b) => a.z - b.z);
  const labels = [] as { name: string; x: number; y: number }[];
  for (const { n, x, y, z } of hits) {
    if (x < -15 || y < -15 || x > w + 15 || y > h + 15) continue;
    const id = n.bom_ref,
      hot = focus.has(id) || hover === id;
    const color = severity[n.max_severity || ''] || (n.is_direct ? '#86f4c6' : '#69bdc3');
    const r =
      (hot ? 8 : n.max_severity === 'CRITICAL' ? 6 : n.is_direct ? 5 : 3.6) *
      (1 + z * 0.35) *
      Math.min(1.6, Math.sqrt(cam.zoom));
    ctx.globalAlpha = selected && !hot ? 0.45 : Math.min(1, 0.88 + z * 0.4);
    if (hot || n.max_severity === 'CRITICAL' || n.is_direct) {
      circle(x, y, r + 3);
      ctx.strokeStyle = hot ? 'white' : color + '99';
      ctx.stroke();
    }
    circle(x, y, r);
    ctx.fillStyle = color;
    ctx.fill();
    if (nodes.length < 1300) {
      circle(x - r * 0.28, y - r * 0.3, r * 0.37);
      ctx.fillStyle = '#ffffff94';
      ctx.fill();
    }
    if (hot || nodes.length < 14 || (cam.zoom > 4 && labels.length < 14))
      labels.push({ name: n.name, x, y: y + r + 15 });
  }
  ctx.globalAlpha = 1;
  const p = points.get(root)!;
  circle(p.x, p.y, 12);
  ctx.fillStyle = '#e3ffa4';
  ctx.fill();
  circle(p.x, p.y, 6);
  ctx.fillStyle = '#18382f';
  ctx.fill();
  labels.unshift({ name: project, x: p.x, y: p.y - 19 });
  for (const { name, x, y } of labels) {
    ctx.lineWidth = 4;
    ctx.strokeStyle = '#092328';
    ctx.strokeText(name, x, y);
    ctx.fillStyle = '#eafff8';
    ctx.fillText(name, x, y);
  }
  ctx.lineWidth = 1;
  return hits;
}
