import { lazy, Suspense, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { motion } from 'framer-motion';
import {
  ArrowRight,
  ArrowUpRight,
  CheckCircle2,
  FileBox,
  GitBranch,
  History,
  Lock,
  Moon,
  Orbit,
  Scale,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Terminal,
} from 'lucide-react';
import { api } from '@/api/client';
import { useTheme } from '@/components/layout/ThemeProvider';
import { cn, formatDate } from '@/lib/utils';
import type { ConstellationEdge, ConstellationNode } from './ConstellationHero';

const ConstellationHero = lazy(() =>
  import('./ConstellationHero').then((m) => ({ default: m.ConstellationHero })),
);

// Clearly labeled demonstration dataset used ONLY when no real scans exist yet.
const DEMO_NODES: ConstellationNode[] = [
  { id: 'd-react', label: 'react@18.3', ecosystem: 'npm', direct: true, severity: 'NONE' },
  { id: 'd-axios', label: 'axios@0.21', ecosystem: 'npm', direct: true, severity: 'HIGH' },
  { id: 'd-minimist', label: 'minimist@1.2.5', ecosystem: 'npm', direct: false, severity: 'CRITICAL' },
  { id: 'd-lodash', label: 'lodash@4.17.15', ecosystem: 'npm', direct: true, severity: 'HIGH' },
  { id: 'd-flask', label: 'flask@2.0.1', ecosystem: 'PyPI', direct: true, severity: 'MEDIUM' },
  { id: 'd-urllib3', label: 'urllib3@1.26', ecosystem: 'PyPI', direct: false, severity: 'HIGH' },
  { id: 'd-jinja2', label: 'jinja2@2.11', ecosystem: 'PyPI', direct: false, severity: 'MEDIUM' },
  { id: 'd-requests', label: 'requests@2.25', ecosystem: 'PyPI', direct: true, severity: 'LOW' },
  { id: 'd-pgx', label: 'pgx@5.7', ecosystem: 'Go', direct: true, severity: 'NONE' },
  { id: 'd-chi', label: 'chi@5.2', ecosystem: 'Go', direct: true, severity: 'NONE' },
  { id: 'd-uuid', label: 'uuid@1.6', ecosystem: 'Go', direct: true, severity: 'NONE' },
  { id: 'd-follow', label: 'follow-redirects', ecosystem: 'npm', direct: false, severity: 'MEDIUM' },
  ...Array.from({ length: 24 }, (_, i) => ({
    id: `d-t-${i}`,
    label: `dep-${i + 1}`,
    ecosystem: ['npm', 'PyPI', 'Go', 'Cargo'][i % 4],
    direct: i % 5 === 0,
    severity: (i === 7 ? 'HIGH' : i === 13 ? 'MEDIUM' : 'NONE') as ConstellationNode['severity'],
  })),
];
const DEMO_EDGES: ConstellationEdge[] = [
  { from: 'd-axios', to: 'd-follow' },
  { from: 'd-requests', to: 'd-urllib3' },
  { from: 'd-flask', to: 'd-jinja2' },
  { from: 'd-react', to: 'd-minimist' },
  { from: 'd-lodash', to: 'd-t-0' },
  { from: 'd-pgx', to: 'd-t-2' },
  { from: 'd-chi', to: 'd-t-6' },
  { from: 'd-urllib3', to: 'd-t-13' },
];

const PIPELINE_STEPS = [
  {
    id: 'source',
    num: '01',
    title: 'Source Ingestion',
    subtitle: 'Public GitHub HTTPS tarballs, ZIP archives, or imported SBOMs',
    detail:
      'Every submission is strictly validated and unpacked inside an isolated non-root UUID workspace. SSRF IP guards block private networks, and ZIP extractors defend against path traversal, symlinks, and ZIP bombs. Zero repository code is executed.',
    sample: 'POST /api/scans  →  source_type: "zip" | "github" | "sbom"\nExample run: 4,050 files classified (3,652 skipped safely)',
  },
  {
    id: 'sbom',
    num: '02',
    title: 'SBOM & Topology',
    subtitle: 'Anchore Syft v1.58.0 generates CycloneDX & SPDX inventories',
    detail:
      'Syft inventories packages across npm, yarn, pnpm, PyPI, Poetry, uv, Go Modules, Maven, Gradle, and Cargo, emitting real Package URLs, hashes, suppliers, and parent-child dependency relationships.',
    sample: 'CycloneDX 1.7 · SPDX 2.3 · SHA-256 verified binary\nOutput: components, hashes, PURLs & directed dependency edges',
  },
  {
    id: 'intel',
    num: '03',
    title: 'Vulnerability & License Intel',
    subtitle: 'OSV-Scanner v2.8.0 + OSV.dev + ScanCode Toolkit 33.0.0',
    detail:
      'OSV-Scanner cross-references exact lockfile versions against the OSV database with cached OSV.dev advisory enrichment. ScanCode runs filtered, batched, content-hash-cached license and copyright detection preserving every LICENSE/COPYING/NOTICE file.',
    sample: 'osv-scanner 2.8.0  →  CVE / GHSA / PYSEC + fixed versions\nscancode 33.0.0    →  SPDX expressions + file evidence cache',
  },
  {
    id: 'remediate',
    num: '04',
    title: 'Prioritize & Remediate',
    subtitle: 'Explainable risk scoring, triage audit, and immutable history',
    detail:
      'Scores combine severity, directness, fix availability, license policy classifications, and metadata coverage using versioned rules. Every completed scan is sealed as an immutable historical record for release comparisons.',
    sample: 'Score: deterministic 0–100 (versioned rules, zero guesswork)\nExports: JSON · CSV · HTML · CycloneDX · SPDX',
  },
];

const CDX_SNIPPET = `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.7",
  "metadata": {
    "tools": [{ "name": "syft", "version": "1.58.0" }]
  },
  "components": [
    {
      "type": "library",
      "name": "minimist",
      "version": "1.2.5",
      "purl": "pkg:npm/minimist@1.2.5",
      "licenses": [{ "license": { "id": "MIT" } }]
    }
  ],
  "dependencies": [
    { "ref": "root-app", "dependsOn": ["pkg:npm/minimist@1.2.5"] }
  ]
}`;

const SPDX_SNIPPET = `{
  "spdxVersion": "SPDX-2.3",
  "dataLicense": "CC0-1.0",
  "creationInfo": {
    "creators": ["Tool: syft-1.58.0"]
  },
  "packages": [
    {
      "name": "minimist",
      "SPDXID": "SPDXRef-Package-npm-minimist-1.2.5",
      "versionInfo": "1.2.5",
      "licenseConcluded": "MIT",
      "externalRefs": [
        { "referenceType": "purl", "referenceLocator": "pkg:npm/minimist@1.2.5" }
      ]
    }
  ]
}`;

export function LandingPage() {
  const { theme, toggleTheme } = useTheme();
  const isDark = theme === 'dark';
  const [activeStep, setActiveStep] = useState(0);
  const [sbomTab, setSbomTab] = useState<'cdx' | 'spdx'>('cdx');
  const [pickedNode, setPickedNode] = useState<ConstellationNode | null>(null);

  const dashboard = useQuery({ queryKey: ['dashboard'], queryFn: api.dashboard, staleTime: 30_000 });
  const topVulns = useQuery({
    queryKey: ['landing-top-vuln'],
    queryFn: () => api.listVulnerabilities({ page_size: 3, sort: 'cvss' }),
    staleTime: 60_000,
  });

  const latestScanId = dashboard.data?.recent_scans?.find((s) =>
    s.status.startsWith('completed'),
  )?.id;

  const liveDeps = useQuery({
    queryKey: ['landing-constellation', latestScanId],
    queryFn: () => api.dependencies(latestScanId),
    enabled: Boolean(latestScanId),
    staleTime: 60_000,
  });

  const hasLiveData = (dashboard.data?.total_completed_scans ?? 0) > 0;
  const totalDeps = dashboard.data?.total_dependencies ?? 0;

  const { cNodes, cEdges, isDemo } = useMemo(() => {
    if (liveDeps.data && liveDeps.data.components.length >= 6) {
      const comps = liveDeps.data.components.slice(0, 72);
      const refSet = new Set(comps.map((c) => c.bom_ref));
      return {
        isDemo: false,
        cNodes: comps.map((c) => ({
          id: c.bom_ref,
          label: `${c.name}${c.version ? '@' + c.version : ''}`,
          ecosystem: c.ecosystem,
          direct: c.is_direct,
          severity: (c.max_severity || (c.vuln_count > 0 ? 'MEDIUM' : 'NONE')) as ConstellationNode['severity'],
        })),
        cEdges: liveDeps.data.edges
          .filter((e) => refSet.has(e.parent_bom_ref) && refSet.has(e.child_bom_ref))
          .slice(0, 96)
          .map((e) => ({ from: e.parent_bom_ref, to: e.child_bom_ref })),
      };
    }
    return { isDemo: true, cNodes: DEMO_NODES, cEdges: DEMO_EDGES };
  }, [liveDeps.data]);

  const specimen = topVulns.data?.findings?.[0];
  const step = PIPELINE_STEPS[activeStep];

  return (
    <div className="min-h-screen bg-background text-foreground selection:bg-emerald-400/25">
      {/* Floating Observatory Top Bar (no left rail crowding the hero) */}
      <header className="sticky top-0 z-40 border-b border-border/60 bg-background/80 backdrop-blur-xl">
        <div className="mx-auto flex h-16 max-w-[1380px] items-center justify-between gap-4 px-5 sm:px-8">
          <Link to="/" className="flex items-center gap-2.5 font-extrabold tracking-tight text-lg">
            <svg width="28" height="32" viewBox="0 0 36 40" fill="none" className="text-primary" aria-hidden="true">
              <path d="M18 2 33 8V19Q33 30 18 38Q3 30 3 19V8Z" fill="currentColor" />
              <path d="M9 16 18 11 27 16 18 21 9 16 M9 22 18 27 27 22" stroke="var(--mark)" strokeWidth="2.4" />
            </svg>
            <span>SupplyShield</span>
          </Link>

          <nav className="hidden lg:flex items-center gap-5 xl:gap-6 whitespace-nowrap text-[13px] font-semibold text-muted-foreground" aria-label="Primary navigation">
            <Link to="/overview" className="hover:text-foreground transition-colors">Overview</Link>
            <Link to="/dependencies" className="hover:text-foreground transition-colors">Dependency Universe</Link>
            <Link to="/journey" className="hover:text-foreground transition-colors">Security Journey</Link>
            <Link to="/intelligence" className="hover:text-foreground transition-colors">Executive Brief</Link>
            <Link to="/vulnerabilities" className="hover:text-foreground transition-colors">Vulnerabilities</Link>
          </nav>

          <div className="flex items-center gap-2.5">
            <button
              onClick={toggleTheme}
              aria-label="Switch theme"
              className="flex h-9 w-9 items-center justify-center rounded-lg border border-border bg-card text-muted-foreground hover:text-foreground transition-colors"
            >
              {isDark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
            <Link to="/overview" className="hidden sm:inline-flex items-center gap-1 rounded-lg border border-border bg-card px-3.5 py-2 text-xs font-semibold hover:border-primary transition-colors">
              Workspace
            </Link>
            <Link to="/scan" className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg bg-primary px-3.5 sm:px-4 py-2 text-xs font-bold text-primary-foreground hover:brightness-110 transition-all">
              <span className="sm:hidden">Scan</span>
              <span className="hidden sm:inline">Start Scanning</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>
        </div>
      </header>

      <main>
        {/* 1. FULL-SCREEN HERO — THE SOFTWARE SUPPLY CHAIN OBSERVATORY */}
        <section
          className={cn(
            'relative overflow-hidden border-b border-border/60',
            isDark
              ? 'bg-[radial-gradient(ellipse_at_top_right,#0f3f3a_0%,#071b1c_55%,#041112_100%)] text-emerald-50'
              : 'bg-[radial-gradient(ellipse_at_top_right,#d8f3ea_0%,#eef8f4_55%,#f7fbf9_100%)] text-foreground',
          )}
        >
          <div className="mx-auto grid min-h-[calc(100vh-4rem)] max-w-[1380px] items-center gap-8 px-5 py-12 sm:px-8 lg:grid-cols-[minmax(0,1.02fr)_minmax(0,1.15fr)] lg:py-8">
            <motion.div
              initial={{ opacity: 0, y: 18 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.45, ease: 'easeOut' }}
              className="relative z-10 space-y-6"
            >
              <div className="inline-flex items-center gap-2 rounded-full border border-primary/30 bg-card/70 px-3.5 py-1 font-mono text-[11px] uppercase tracking-wider text-primary backdrop-blur-md">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                {isDemo ? 'Observatory Demonstration Dataset' : 'Connected to Live Workspace Telemetry'}
              </div>

              <h1 className="!text-[clamp(2.4rem,5vw,4.3rem)] !leading-[1.06] font-extrabold tracking-[-0.045em]">
                Understand Everything Your Software Depends On.
              </h1>

              <p className="max-w-xl text-base sm:text-lg leading-relaxed text-muted-foreground">
                Discover vulnerabilities, map dependencies, investigate licenses and continuously understand the
                security of your software supply chain.
              </p>

              <div className="flex flex-wrap items-center gap-3 pt-1">
                <Link
                  to="/scan"
                  className="inline-flex items-center gap-2 rounded-xl bg-primary px-6 py-3.5 text-sm font-bold text-primary-foreground shadow-sm hover:brightness-110 transition-all"
                >
                  Start Scanning <ArrowRight className="h-4 w-4" />
                </Link>
                <Link
                  to="/dependencies"
                  className="inline-flex items-center gap-2 rounded-xl border border-border bg-card/85 px-5 py-3.5 text-sm font-semibold text-foreground backdrop-blur-md hover:border-primary transition-colors"
                >
                  <Orbit className="h-4 w-4 text-primary" />
                  Explore the Dependency Universe
                </Link>
              </div>

              {/* Honest Live Telemetry Ribbon */}
              <div className="grid grid-cols-3 gap-4 border-t border-border/70 pt-6 max-w-lg">
                <div>
                  <div className="font-mono text-[10px] uppercase tracking-widest text-muted-foreground">
                    Dependencies
                  </div>
                  <div className="mt-1 text-2xl sm:text-3xl font-extrabold tabular-nums">
                    {hasLiveData ? totalDeps.toLocaleString() : '0'}
                  </div>
                </div>
                <div>
                  <div className="font-mono text-[10px] uppercase tracking-widest text-muted-foreground">
                    Completed Scans
                  </div>
                  <div className="mt-1 text-2xl sm:text-3xl font-extrabold tabular-nums">
                    {dashboard.data?.total_completed_scans ?? 0}
                  </div>
                </div>
                <div>
                  <div className="font-mono text-[10px] uppercase tracking-widest text-muted-foreground">
                    Critical Flags
                  </div>
                  <div className={cn('mt-1 text-2xl sm:text-3xl font-extrabold tabular-nums', (dashboard.data?.critical_vulnerabilities ?? 0) > 0 && 'text-[#e05252]')}>
                    {dashboard.data?.critical_vulnerabilities ?? 0}
                  </div>
                </div>
              </div>

              {pickedNode && (
                <div className="inline-flex items-center gap-2 rounded-lg border border-border bg-card/85 px-3.5 py-2 font-mono text-xs backdrop-blur-md">
                  <span className="font-semibold text-primary">{pickedNode.label}</span>
                  <span className="text-muted-foreground">{pickedNode.ecosystem}</span>
                  {pickedNode.severity && pickedNode.severity !== 'NONE' && (
                    <span className="text-[#e05252]">{pickedNode.severity}</span>
                  )}
                  <Link to="/dependencies" className="ml-2 underline text-primary">
                    Open graph ↗
                  </Link>
                </div>
              )}
            </motion.div>

            {/* Interactive 3D Dependency Constellation */}
            <motion.div
              initial={{ opacity: 0, scale: 0.96 }}
              animate={{ opacity: 1, scale: 1 }}
              transition={{ duration: 0.6, delay: 0.1 }}
              className="relative h-[420px] sm:h-[520px] lg:h-[640px] w-full rounded-3xl border border-border/60 bg-[#051a1b]/90 overflow-hidden shadow-2xl"
              style={{
                background: isDark
                  ? 'radial-gradient(ellipse at center, #0e3836 0%, #061b1d 72%)'
                  : 'radial-gradient(ellipse at center, #e6f6f0 0%, #cfeae0 100%)',
              }}
            >
              <Suspense
                fallback={
                  <div className="flex h-full items-center justify-center font-mono text-xs text-muted-foreground">
                    Initializing observatory constellation…
                  </div>
                }
              >
                <ConstellationHero
                  nodes={cNodes}
                  edges={cEdges}
                  isDark={isDark}
                  onSelect={setPickedNode}
                />
              </Suspense>
              <div className="pointer-events-none absolute top-4 left-4 right-4 flex items-center justify-between gap-2 font-mono text-[10px] uppercase tracking-wider">
                <span className={cn('whitespace-nowrap rounded-full border px-3 py-1 backdrop-blur-md', isDark ? 'border-emerald-400/25 bg-black/30 text-emerald-200' : 'border-emerald-900/15 bg-white/75 text-emerald-900')}>
                  <span className="sm:hidden">Move to orbit · Tap node</span>
                  <span className="hidden sm:inline">Move pointer to orbit · Click node to inspect</span>
                </span>
                <span className={cn('whitespace-nowrap shrink-0 rounded-full border px-3 py-1 backdrop-blur-md', isDark ? 'border-emerald-400/25 bg-black/30 text-emerald-200' : 'border-emerald-900/15 bg-white/75 text-emerald-900')}>
                  {isDemo ? 'Demo' : `${cNodes.length} Live`}
                  <span className="hidden sm:inline">{isDemo ? ' Topology' : ' Nodes'}</span>
                </span>
              </div>
            </motion.div>
          </div>
        </section>

        {/* 2. CAPABILITIES — ASYMMETRIC EDITORIAL BAND */}
        <section className="mx-auto max-w-[1380px] px-5 py-20 sm:px-8">
          <div className="grid gap-12 lg:grid-cols-[0.85fr_1.15fr] items-start">
            <div className="space-y-4 lg:sticky lg:top-24">
              <div className="eyebrow">Real composition analysis</div>
              <h2 className="text-3xl sm:text-4xl font-extrabold tracking-tight leading-tight">
                Built on verified scanner evidence — never fabricated numbers.
              </h2>
              <p className="text-sm sm:text-base text-muted-foreground leading-relaxed">
                Every vulnerability identifier, Package URL, license expression, and dependency edge originates
                directly from pinned open-source security engines executing in isolated non-root containers.
              </p>
              <Link to="/overview" className="inline-flex items-center gap-1.5 font-semibold text-sm text-primary hover:underline pt-1">
                Open Security Overview <ArrowUpRight className="h-4 w-4" />
              </Link>
            </div>

            <div className="divide-y divide-border border-y border-border">
              {[
                { icon: ShieldAlert, title: 'OSV-Scanner v2.8.0 + OSV.dev', desc: 'Identifies direct and transitive CVE, GHSA, and PYSEC advisories with affected ranges, fixed versions, and PostgreSQL-cached advisory enrichment.' },
                { icon: FileBox, title: 'Anchore Syft v1.58.0 SBOM Studio', desc: 'Generates CycloneDX 1.7 and SPDX 2.3 JSON documents with component hashes, suppliers, PURLs, and directed dependency graphs.' },
                { icon: Scale, title: 'ScanCode Toolkit 33.0.0 Licensing', desc: 'Intelligent file filtering skips binaries and generated noise while preserving every LICENSE, COPYING, NOTICE, and manifest — backed by content-hash incremental caching.' },
                { icon: History, title: 'Immutable Security Journey', desc: 'PostgreSQL triggers seal completed scans permanently so release comparisons, baseline progression, and audit reports remain trustworthy.' },
              ].map(({ icon: Icon, title, desc }) => (
                <motion.div
                  key={title}
                  initial={{ opacity: 0, y: 12 }}
                  whileInView={{ opacity: 1, y: 0 }}
                  viewport={{ once: true, amount: 0.3 }}
                  transition={{ duration: 0.3 }}
                  className="flex items-start gap-5 py-7"
                >
                  <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-border bg-accent text-primary">
                    <Icon className="h-5 w-5" />
                  </div>
                  <div>
                    <h3 className="text-lg font-bold tracking-tight">{title}</h3>
                    <p className="mt-1.5 text-sm text-muted-foreground leading-relaxed">{desc}</p>
                  </div>
                </motion.div>
              ))}
            </div>
          </div>
        </section>

        {/* 3. HOW SUPPLYSHIELD WORKS — INTERACTIVE PIPELINE */}
        <section className="border-y border-border/70 bg-secondary/35 py-20">
          <div className="mx-auto max-w-[1380px] px-5 sm:px-8 space-y-10">
            <div className="max-w-2xl">
              <div className="eyebrow">Analysis pipeline</div>
              <h2 className="mt-2 text-3xl sm:text-4xl font-extrabold tracking-tight">
                From raw source to verified security intelligence.
              </h2>
            </div>

            <div className="grid gap-6 lg:grid-cols-[0.9fr_1.1fr] items-stretch">
              <div className="flex flex-col gap-2">
                {PIPELINE_STEPS.map((st, idx) => (
                  <button
                    key={st.id}
                    type="button"
                    onClick={() => setActiveStep(idx)}
                    className={cn(
                      'flex items-start gap-4 rounded-xl border p-4 text-left transition-all',
                      activeStep === idx
                        ? 'border-primary bg-card shadow-soft'
                        : 'border-transparent hover:border-border hover:bg-card/60',
                    )}
                  >
                    <span className="font-mono text-xs font-bold text-primary mt-0.5">{st.num}</span>
                    <div>
                      <div className="text-sm font-bold text-foreground">{st.title}</div>
                      <div className="mt-0.5 text-xs text-muted-foreground">{st.subtitle}</div>
                    </div>
                  </button>
                ))}
              </div>

              <div className="flex flex-col justify-between rounded-2xl border border-border bg-[#072222] p-6 sm:p-8 text-emerald-50">
                <div className="space-y-4">
                  <div className="font-mono text-xs uppercase tracking-widest text-emerald-300">
                    Stage {step.num} · {step.title}
                  </div>
                  <p className="text-base leading-relaxed text-emerald-50/90">{step.detail}</p>
                </div>
                <pre className="mt-8 overflow-x-auto rounded-xl border border-emerald-400/20 bg-black/35 p-4 font-mono text-xs text-emerald-200 leading-relaxed">
                  {step.sample}
                </pre>
              </div>
            </div>
          </div>
        </section>

        {/* 4 & 5. VULNERABILITY SPECIMEN + DEPENDENCY SPOTLIGHT */}
        <section className="mx-auto max-w-[1380px] px-5 py-20 sm:px-8 grid gap-8 lg:grid-cols-2">
          <div className="rounded-2xl border border-border bg-card p-6 sm:p-8 flex flex-col justify-between space-y-6">
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="eyebrow">Vulnerability intelligence</span>
                <span className="rounded-full border border-border bg-secondary px-2.5 py-0.5 font-mono text-[10px]">
                  {specimen ? 'Live finding' : 'Sample specimen'}
                </span>
              </div>
              <h2 className="text-2xl font-extrabold tracking-tight">
                {specimen ? specimen.primary_id : 'GHSA-xvch-5gv4-984h'}
              </h2>
              <p className="text-sm text-muted-foreground">
                {specimen ? specimen.title : 'Prototype Pollution in minimist — confirmed fix available.'}
              </p>
            </div>
            <div className="grid grid-cols-2 gap-3 rounded-xl border border-border bg-secondary/40 p-4 font-mono text-xs">
              <div>
                <div className="text-muted-foreground text-[10px] uppercase">Package</div>
                <div className="mt-0.5 font-semibold">{specimen ? `${specimen.package_name}@${specimen.installed_version}` : 'minimist@1.2.5'}</div>
              </div>
              <div>
                <div className="text-muted-foreground text-[10px] uppercase">Severity</div>
                <div className="mt-0.5 font-semibold text-[#d94848]">{specimen ? `${specimen.severity}${specimen.cvss_score ? ` · ${specimen.cvss_score.toFixed(1)}` : ''}` : 'CRITICAL · 9.8'}</div>
              </div>
              <div>
                <div className="text-muted-foreground text-[10px] uppercase">Ecosystem</div>
                <div className="mt-0.5">{specimen ? specimen.ecosystem : 'npm'}</div>
              </div>
              <div>
                <div className="text-muted-foreground text-[10px] uppercase">Fixed Version</div>
                <div className="mt-0.5 font-semibold text-primary">{specimen?.fixed_version || '1.2.6'}</div>
              </div>
            </div>
            <Link to="/vulnerabilities" className="inline-flex items-center gap-1.5 text-sm font-bold text-primary hover:underline">
              Investigate all findings <ArrowRight className="h-4 w-4" />
            </Link>
          </div>

          <div className="rounded-2xl border border-border bg-card p-6 sm:p-8 flex flex-col justify-between space-y-6">
            <div className="space-y-3">
              <div className="eyebrow">Dependency Universe &amp; History</div>
              <h2 className="text-2xl font-extrabold tracking-tight">
                See transitive risk and release drift at a glance.
              </h2>
              <p className="text-sm text-muted-foreground leading-relaxed">
                Switch seamlessly between interactive 3D orbit, 2D planar topology, and accessible tables — then
                compare every release against its immutable first-scan baseline in Security Journey.
              </p>
            </div>
            <div className="grid grid-cols-3 gap-3 text-center font-mono text-xs">
              <div className="rounded-xl border border-border bg-secondary/40 p-4">
                <Orbit className="mx-auto h-5 w-5 text-primary mb-2" />
                <div className="font-bold">3D / 2D</div>
                <div className="text-muted-foreground text-[10px]">Topology</div>
              </div>
              <div className="rounded-xl border border-border bg-secondary/40 p-4">
                <GitBranch className="mx-auto h-5 w-5 text-primary mb-2" />
                <div className="font-bold">Paths</div>
                <div className="text-muted-foreground text-[10px]">Root → Leaf</div>
              </div>
              <div className="rounded-xl border border-border bg-secondary/40 p-4">
                <History className="mx-auto h-5 w-5 text-primary mb-2" />
                <div className="font-bold">Immutable</div>
                <div className="text-muted-foreground text-[10px]">Baselines</div>
              </div>
            </div>
            <div className="flex flex-wrap gap-4 text-sm font-bold">
              <Link to="/journey" className="inline-flex items-center gap-1.5 text-primary hover:underline">
                Open Security Journey <ArrowRight className="h-4 w-4" />
              </Link>
              <Link to="/intelligence" className="inline-flex items-center gap-1.5 text-primary hover:underline">
                Executive Intelligence <ArrowUpRight className="h-4 w-4" />
              </Link>
            </div>
          </div>
        </section>

        {/* 6. SBOM STUDIO PREVIEW */}
        <section className="border-y border-border/70 bg-secondary/30 py-20">
          <div className="mx-auto max-w-[1380px] px-5 sm:px-8 grid gap-10 lg:grid-cols-[0.85fr_1.15fr] items-center">
            <div className="space-y-4">
              <div className="eyebrow">SBOM Studio</div>
              <h2 className="text-3xl font-extrabold tracking-tight">
                Standards-compliant CycloneDX &amp; SPDX exports.
              </h2>
              <p className="text-sm text-muted-foreground leading-relaxed">
                Generate, preview, structurally validate, import, and download machine-readable Bills of
                Materials with SHA-256 integrity hashes. Missing metadata is surfaced explicitly instead of
                being invented.
              </p>
              <div className="flex gap-2 pt-2">
                <button
                  onClick={() => setSbomTab('cdx')}
                  className={cn('control', sbomTab === 'cdx' && 'bg-primary text-primary-foreground border-transparent')}
                >
                  CycloneDX 1.7
                </button>
                <button
                  onClick={() => setSbomTab('spdx')}
                  className={cn('control', sbomTab === 'spdx' && 'bg-primary text-primary-foreground border-transparent')}
                >
                  SPDX 2.3
                </button>
                <Link to="/sbom" className="control inline-flex items-center gap-1">
                  Open Studio <ArrowUpRight className="h-3.5 w-3.5" />
                </Link>
              </div>
              <p className="text-[11px] font-mono text-muted-foreground">
                Illustrative schema excerpt generated from real Syft output structure.
              </p>
            </div>

            <div className="rounded-2xl border border-border bg-[#061e1f] overflow-hidden shadow-lg">
              <div className="flex items-center gap-2 border-b border-white/10 px-4 py-2.5 font-mono text-[11px] text-emerald-200">
                <Terminal className="h-3.5 w-3.5" />
                {sbomTab === 'cdx' ? 'sbom.cdx.json' : 'sbom.spdx.json'}
              </div>
              <pre className="overflow-x-auto p-5 font-mono text-xs text-emerald-100 leading-relaxed">
                {sbomTab === 'cdx' ? CDX_SNIPPET : SPDX_SNIPPET}
              </pre>
            </div>
          </div>
        </section>

        {/* 7. TRUST & SECURITY ARCHITECTURE */}
        <section className="mx-auto max-w-[1380px] px-5 py-20 sm:px-8 space-y-10">
          <div className="max-w-2xl">
            <div className="eyebrow">Security by architecture</div>
            <h2 className="mt-2 text-3xl font-extrabold tracking-tight">
              Untrusted repositories stay isolated from start to cleanup.
            </h2>
          </div>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {[
              { icon: Lock, title: 'Non-Root Containers', body: 'API, worker, and Nginx run unprivileged with cap_drop: ALL and no Docker socket.' },
              { icon: ShieldCheck, title: 'Zero Code Execution', body: 'No build scripts, git hooks, or dependency installs are ever executed on submitted source.' },
              { icon: CheckCircle2, title: 'SSRF & ZIP Guards', body: 'Blocks private IPs, path traversal, symlinks, and ZIP bombs before unpacking.' },
              { icon: History, title: 'Immutable Evidence', body: 'PostgreSQL triggers seal completed scans and keep full audit trails for triage decisions.' },
            ].map(({ icon: Icon, title, body }) => (
              <div key={title} className="rounded-xl border border-border bg-card p-5 space-y-2.5">
                <Icon className="h-5 w-5 text-primary" />
                <div className="font-bold text-sm">{title}</div>
                <p className="text-xs text-muted-foreground leading-relaxed">{body}</p>
              </div>
            ))}
          </div>
        </section>

        {/* 8. FINAL CTA */}
        <section className="mx-auto max-w-[1380px] px-5 pb-20 sm:px-8">
          <div className="rounded-3xl bg-[#092b2a] p-10 sm:p-14 text-emerald-50 flex flex-col items-start justify-between gap-8 lg:flex-row lg:items-center">
            <div className="space-y-3 max-w-2xl">
              <div className="font-mono text-xs uppercase tracking-widest text-emerald-300">
                Ready for real evidence
              </div>
              <h2 className="text-3xl sm:text-4xl font-extrabold tracking-tight">
                Know every dependency before your next release ships.
              </h2>
              {hasLiveData && dashboard.data?.recent_scans?.[0] && (
                <p className="text-xs font-mono text-emerald-200/80">
                  Latest workspace scan: {dashboard.data.recent_scans[0].project_name} ·{' '}
                  {formatDate(dashboard.data.recent_scans[0].created_at)}
                </p>
              )}
            </div>
            <div className="flex flex-wrap gap-3">
              <Link to="/scan" className="inline-flex items-center gap-2 rounded-xl bg-emerald-300 px-6 py-3.5 text-sm font-extrabold text-[#05201f] hover:brightness-105 transition-all">
                Start Security Scan <ArrowRight className="h-4 w-4" />
              </Link>
              <Link to="/overview" className="inline-flex items-center gap-2 rounded-xl border border-emerald-200/30 px-5 py-3.5 text-sm font-semibold text-emerald-50 hover:bg-white/10 transition-colors">
                Open Overview
              </Link>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-border py-6 text-center text-xs text-muted-foreground px-4">
        SupplyShield · Know Every Dependency. Secure Every Release. · OSV-Scanner v2.8.0 · Anchore Syft v1.58.0 · ScanCode Toolkit 33.0.0.
      </footer>
    </div>
  );
}
