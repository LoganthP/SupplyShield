import { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';

export interface ConstellationNode {
  id: string;
  label: string;
  ecosystem: string;
  severity?: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'NONE';
  direct: boolean;
}

export interface ConstellationEdge {
  from: string;
  to: string;
}

interface Props {
  nodes: ConstellationNode[];
  edges: ConstellationEdge[];
  isDark: boolean;
  onSelect?: (node: ConstellationNode | null) => void;
}

function canUseWebGL(): boolean {
  try {
    const c = document.createElement('canvas');
    return Boolean(window.WebGLRenderingContext && (c.getContext('webgl2') || c.getContext('webgl')));
  } catch {
    return false;
  }
}

function nodeColor(n: ConstellationNode, isDark: boolean): string {
  switch (n.severity) {
    case 'CRITICAL':
      return '#ff6b6b';
    case 'HIGH':
      return '#ffa94d';
    case 'MEDIUM':
      return '#ffd43b';
    case 'LOW':
      return '#63e6be';
    default:
      if (n.direct) return isDark ? '#74e1c0' : '#0f766e';
      return isDark ? '#4ea8de' : '#2b6cb0';
  }
}

export function ConstellationHero({ nodes, edges, isDark, onSelect }: Props) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [fallback2D, setFallback2D] = useState(false);
  const [hovered, setHovered] = useState<ConstellationNode | null>(null);

  useEffect(() => {
    const host = containerRef.current;
    if (!host) return;

    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (!canUseWebGL()) {
      setFallback2D(true);
      return;
    }

    let width = host.clientWidth || 800;
    let height = host.clientHeight || 600;
    let visible = true;
    let raf = 0;

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: 'low-power' });
    } catch {
      setFallback2D(true);
      return;
    }

    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(width, height);
    host.innerHTML = '';
    host.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(46, width / height, 0.1, 100);
    camera.position.set(0, 1.4, 15.5);

    const group = new THREE.Group();
    scene.add(group);

    // Subtle orbital reference rings
    const ringMat = new THREE.LineBasicMaterial({
      color: isDark ? 0x2c6e63 : 0x0f766e,
      transparent: true,
      opacity: isDark ? 0.24 : 0.16,
    });
    const disposables: { dispose: () => void }[] = [ringMat];

    [4.4, 7.2, 9.8].forEach((radius, idx) => {
      const pts: THREE.Vector3[] = [];
      const segs = 96;
      for (let i = 0; i <= segs; i++) {
        const a = (i / segs) * Math.PI * 2;
        pts.push(new THREE.Vector3(Math.cos(a) * radius, 0, Math.sin(a) * radius));
      }
      const g = new THREE.BufferGeometry().setFromPoints(pts);
      const ring = new THREE.Line(g, ringMat);
      ring.rotation.x = idx === 1 ? 0.34 : -0.22;
      ring.rotation.z = idx * 0.28;
      group.add(ring);
      disposables.push(g);
    });

    // Central project core
    const coreGeo = new THREE.IcosahedronGeometry(0.95, 2);
    const coreMat = new THREE.MeshBasicMaterial({
      color: isDark ? 0x74e1c0 : 0x0d9488,
      wireframe: true,
      transparent: true,
      opacity: 0.72,
    });
    const coreInnerGeo = new THREE.SphereGeometry(0.48, 24, 24);
    const coreInnerMat = new THREE.MeshBasicMaterial({
      color: isDark ? 0xc8ffea : 0x115e59,
    });
    const core = new THREE.Mesh(coreGeo, coreMat);
    const coreInner = new THREE.Mesh(coreInnerGeo, coreInnerMat);
    group.add(core, coreInner);
    disposables.push(coreGeo, coreMat, coreInnerGeo, coreInnerMat);

    // Deterministic orbital placement for real/demo dependency nodes
    const limitedNodes = nodes.slice(0, 72);
    const posById = new Map<string, THREE.Vector3>();
    const nodeGeo = new THREE.SphereGeometry(1, 14, 14);
    disposables.push(nodeGeo);

    const pickables: THREE.Mesh[] = [];
    const nodeByMesh = new Map<THREE.Object3D, ConstellationNode>();

    limitedNodes.forEach((n, i) => {
      const golden = 2.399963229728653;
      const t = (i + 1) / Math.max(1, limitedNodes.length);
      const ringBase = n.direct ? 4.2 + (i % 4) * 0.38 : 6.4 + t * 3.8;
      const theta = i * golden;
      const phi = Math.sin(i * 1.37) * (n.direct ? 0.42 : 0.78);
      const pos = new THREE.Vector3(
        Math.cos(theta) * Math.cos(phi) * ringBase,
        Math.sin(phi) * ringBase * 0.72,
        Math.sin(theta) * Math.cos(phi) * ringBase,
      );
      posById.set(n.id, pos);

      const isVuln = n.severity && n.severity !== 'NONE';
      const size = n.severity === 'CRITICAL' ? 0.34 : isVuln ? 0.27 : n.direct ? 0.23 : 0.16;
      const mat = new THREE.MeshBasicMaterial({ color: new THREE.Color(nodeColor(n, isDark)) });
      const mesh = new THREE.Mesh(nodeGeo, mat);
      mesh.position.copy(pos);
      mesh.scale.setScalar(size);
      group.add(mesh);
      pickables.push(mesh);
      nodeByMesh.set(mesh, n);
      disposables.push(mat);
    });

    // Illuminated dependency edges
    const edgeVertices: number[] = [];
    const pulsePaths: { a: THREE.Vector3; b: THREE.Vector3; phase: number; speed: number; color: string }[] = [];
    const origin = new THREE.Vector3(0, 0, 0);

    limitedNodes.forEach((n, idx) => {
      const p = posById.get(n.id);
      if (p && (n.direct || idx % 5 === 0)) {
        edgeVertices.push(origin.x, origin.y, origin.z, p.x, p.y, p.z);
        if (n.severity === 'CRITICAL' || n.severity === 'HIGH' || idx % 4 === 0) {
          pulsePaths.push({
            a: origin,
            b: p,
            phase: (idx * 0.19) % 1,
            speed: 0.22 + (idx % 5) * 0.04,
            color: nodeColor(n, isDark),
          });
        }
      }
    });

    edges.forEach((e) => {
      const a = posById.get(e.from);
      const b = posById.get(e.to);
      if (a && b) {
        edgeVertices.push(a.x, a.y, a.z, b.x, b.y, b.z);
      }
    });

    const edgeGeo = new THREE.BufferGeometry();
    edgeGeo.setAttribute('position', new THREE.Float32BufferAttribute(edgeVertices, 3));
    const edgeMat = new THREE.LineBasicMaterial({
      color: isDark ? 0x6cd4b8 : 0x0f766e,
      transparent: true,
      opacity: isDark ? 0.28 : 0.22,
    });
    const lineSegs = new THREE.LineSegments(edgeGeo, edgeMat);
    group.add(lineSegs);
    disposables.push(edgeGeo, edgeMat);

    // Traveling security analysis signal pulses
    const pulses = pulsePaths.slice(0, 18).map((pp) => {
      const m = new THREE.MeshBasicMaterial({ color: new THREE.Color(pp.color) });
      const s = new THREE.Mesh(nodeGeo, m);
      s.scale.setScalar(0.095);
      group.add(s);
      disposables.push(m);
      return { mesh: s, ...pp };
    });

    // Subtle ambient depth dust
    const starCount = 120;
    const starPositions = new Float32Array(starCount * 3);
    for (let i = 0; i < starCount; i++) {
      const r = 12 + (i % 7) * 1.4;
      const a = i * 2.3999;
      starPositions[i * 3] = Math.cos(a) * r;
      starPositions[i * 3 + 1] = ((i % 13) - 6) * 1.25;
      starPositions[i * 3 + 2] = Math.sin(a) * r - 4;
    }
    const starGeo = new THREE.BufferGeometry();
    starGeo.setAttribute('position', new THREE.BufferAttribute(starPositions, 3));
    const starMat = new THREE.PointsMaterial({
      color: isDark ? 0x9ef0d8 : 0x0d9488,
      size: 0.09,
      transparent: true,
      opacity: isDark ? 0.35 : 0.18,
    });
    group.add(new THREE.Points(starGeo, starMat));
    disposables.push(starGeo, starMat);

    let targetRotX = 0.08;
    let targetRotY = 0;
    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2(-2, -2);

    const onMove = (e: PointerEvent) => {
      const rect = renderer.domElement.getBoundingClientRect();
      const nx = ((e.clientX - rect.left) / rect.width) * 2 - 1;
      const ny = -(((e.clientY - rect.top) / rect.height) * 2 - 1);
      pointer.set(nx, ny);
      targetRotY = nx * 0.28;
      targetRotX = -ny * 0.16 + 0.08;
      raycaster.setFromCamera(pointer, camera);
      const hit = raycaster.intersectObjects(pickables, false)[0];
      const n = hit ? nodeByMesh.get(hit.object) || null : null;
      setHovered(n);
      renderer.domElement.style.cursor = n ? 'pointer' : 'default';
    };

    const onClick = () => {
      raycaster.setFromCamera(pointer, camera);
      const hit = raycaster.intersectObjects(pickables, false)[0];
      const n = hit ? nodeByMesh.get(hit.object) || null : null;
      onSelect?.(n);
    };

    renderer.domElement.addEventListener('pointermove', onMove);
    renderer.domElement.addEventListener('click', onClick);

    const ro = new ResizeObserver(() => {
      width = host.clientWidth || 800;
      height = host.clientHeight || 600;
      camera.aspect = width / height;
      camera.updateProjectionMatrix();
      renderer.setSize(width, height);
    });
    ro.observe(host);

    const io = new IntersectionObserver(
      (entries) => {
        visible = entries.some((en) => en.isIntersecting);
      },
      { threshold: 0.05 },
    );
    io.observe(host);

    const clock = new THREE.Clock();
    const animate = () => {
      raf = requestAnimationFrame(animate);
      if (!visible) return;
      const elapsed = clock.getElapsedTime();
      if (!reducedMotion) {
        group.rotation.y += (elapsed * 0.045 + targetRotY - group.rotation.y) * 0.04;
        group.rotation.x += (targetRotX - group.rotation.x) * 0.05;
        core.rotation.y = elapsed * 0.18;
        core.rotation.x = elapsed * 0.1;
        pulses.forEach((p) => {
          const t = (p.phase + elapsed * p.speed) % 1;
          p.mesh.position.lerpVectors(p.a, p.b, t);
        });
      }
      renderer.render(scene, camera);
    };
    animate();

    return () => {
      cancelAnimationFrame(raf);
      ro.disconnect();
      io.disconnect();
      renderer.domElement.removeEventListener('pointermove', onMove);
      renderer.domElement.removeEventListener('click', onClick);
      disposables.forEach((d) => d.dispose());
      renderer.dispose();
    };
  }, [nodes, edges, isDark, onSelect]);

  if (fallback2D) {
    // Clean accessible SVG/2D fallback when WebGL is unavailable
    return (
      <div className="relative h-full w-full flex items-center justify-center">
        <svg viewBox="0 0 600 460" className="w-full h-full max-w-[680px]" role="img" aria-label="Dependency constellation illustration">
          {[100, 165, 225].map((r) => (
            <circle key={r} cx="300" cy="230" r={r} fill="none" stroke={isDark ? '#2c6e63' : '#0f766e'} strokeOpacity="0.22" strokeDasharray="4 6" />
          ))}
          {nodes.slice(0, 28).map((n, i) => {
            const a = (i / Math.min(28, nodes.length)) * Math.PI * 2;
            const r = n.direct ? 102 : 165 + (i % 2) * 52;
            const x = 300 + Math.cos(a) * r;
            const y = 230 + Math.sin(a) * r * 0.78;
            return (
              <g key={n.id}>
                <line x1="300" y1="230" x2={x} y2={y} stroke={isDark ? '#74e1c0' : '#0f766e'} strokeOpacity="0.2" />
                <circle cx={x} cy={y} r={n.severity === 'CRITICAL' ? 7 : n.direct ? 5 : 4} fill={nodeColor(n, isDark)} />
              </g>
            );
          })}
          <circle cx="300" cy="230" r="18" fill={isDark ? '#74e1c0' : '#0f766e'} fillOpacity="0.2" stroke={isDark ? '#74e1c0' : '#0f766e'} strokeWidth="2" />
          <circle cx="300" cy="230" r="6" fill={isDark ? '#d8fff0' : '#115e59'} />
        </svg>
      </div>
    );
  }

  return (
    <div className="relative h-full w-full">
      <div ref={containerRef} className="h-full w-full" aria-hidden="true" />
      {hovered && (
        <div className="pointer-events-none absolute bottom-6 left-1/2 -translate-x-1/2 rounded-full border border-emerald-400/30 bg-[#061f20]/90 px-4 py-1.5 font-mono text-xs text-emerald-100 shadow-lg backdrop-blur-md">
          <span className="font-semibold text-white">{hovered.label}</span> · {hovered.ecosystem}
          {hovered.severity && hovered.severity !== 'NONE' ? ` · ${hovered.severity}` : ''}
        </div>
      )}
    </div>
  );
}
