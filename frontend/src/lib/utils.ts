import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatDate(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatShortDate(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

export function formatDuration(ms?: number | null): string {
  if (ms == null || ms < 0) return '—';
  if (ms < 1000) return `${ms}ms`;
  const sec = ms / 1000;
  if (sec < 60) return `${sec.toFixed(1)}s`;
  const mins = Math.floor(sec / 60);
  const rem = Math.round(sec % 60);
  return `${mins}m ${rem}s`;
}

export function formatBytes(bytes?: number | null): string {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val >= 10 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

export function severityClass(sev?: string): string {
  switch ((sev || '').toUpperCase()) {
    case 'CRITICAL':
      return 'bg-red-500/12 text-red-700 border-red-500/25 dark:text-red-300 dark:bg-red-500/15 dark:border-red-500/30';
    case 'HIGH':
      return 'bg-orange-500/12 text-orange-700 border-orange-500/25 dark:text-orange-300 dark:bg-orange-500/15 dark:border-orange-500/30';
    case 'MEDIUM':
      return 'bg-amber-500/12 text-amber-800 border-amber-500/30 dark:text-amber-300 dark:bg-amber-500/15 dark:border-amber-500/30';
    case 'LOW':
      return 'bg-sky-500/12 text-sky-700 border-sky-500/25 dark:text-sky-300 dark:bg-sky-500/15 dark:border-sky-500/30';
    default:
      return 'bg-slate-500/10 text-slate-700 border-slate-500/20 dark:text-slate-300 dark:bg-slate-500/15 dark:border-slate-500/25';
  }
}

export function policyStatusClass(status?: string): string {
  switch (status) {
    case 'allowed':
      return 'bg-emerald-500/12 text-emerald-700 border-emerald-500/25 dark:text-emerald-300 dark:bg-emerald-500/15';
    case 'review_required':
      return 'bg-amber-500/12 text-amber-800 border-amber-500/30 dark:text-amber-300 dark:bg-amber-500/15';
    case 'restricted':
      return 'bg-orange-500/12 text-orange-700 border-orange-500/25 dark:text-orange-300 dark:bg-orange-500/15';
    case 'denied':
      return 'bg-red-500/12 text-red-700 border-red-500/25 dark:text-red-300 dark:bg-red-500/15';
    default:
      return 'bg-slate-500/10 text-slate-700 border-slate-500/20 dark:text-slate-300 dark:bg-slate-500/15';
  }
}

export function scanStatusLabel(status: string): string {
  const map: Record<string, string> = {
    queued: 'Queued',
    preparing_workspace: 'Preparing workspace',
    detecting_ecosystems: 'Detecting ecosystems',
    extracting_dependencies: 'Extracting dependencies',
    generating_sbom: 'Generating SBOM',
    analyzing_vulnerabilities: 'Analyzing vulnerabilities',
    inspecting_licenses: 'Inspecting licenses',
    normalizing_results: 'Normalizing results',
    finalizing_report: 'Finalizing report',
    completed: 'Completed',
    completed_with_warnings: 'Completed with warnings',
    failed: 'Failed',
    cancelled: 'Cancelled',
  };
  return map[status] || status;
}

export function scanStatusClass(status: string): string {
  switch (status) {
    case 'completed':
      return 'bg-emerald-500/12 text-emerald-700 border-emerald-500/25 dark:text-emerald-300';
    case 'completed_with_warnings':
      return 'bg-amber-500/12 text-amber-800 border-amber-500/30 dark:text-amber-300';
    case 'failed':
      return 'bg-red-500/12 text-red-700 border-red-500/25 dark:text-red-300';
    case 'cancelled':
      return 'bg-slate-500/12 text-slate-700 border-slate-500/25 dark:text-slate-300';
    default:
      return 'bg-indigo-500/12 text-indigo-700 border-indigo-500/25 dark:text-indigo-300';
  }
}

export function isTerminalStatus(status: string): boolean {
  return ['completed', 'completed_with_warnings', 'failed', 'cancelled'].includes(status);
}

export function riskGradeClass(grade?: string): string {
  switch (grade) {
    case 'A':
      return 'text-emerald-600 dark:text-emerald-400 bg-emerald-500/10 border-emerald-500/25';
    case 'B':
      return 'text-sky-600 dark:text-sky-400 bg-sky-500/10 border-sky-500/25';
    case 'C':
      return 'text-amber-600 dark:text-amber-400 bg-amber-500/10 border-amber-500/25';
    case 'D':
      return 'text-orange-600 dark:text-orange-400 bg-orange-500/10 border-orange-500/25';
    case 'F':
      return 'text-red-600 dark:text-red-400 bg-red-500/10 border-red-500/25';
    default:
      return 'text-muted-foreground bg-muted border-border';
  }
}

export function truncateHash(hash?: string, n = 12): string {
  if (!hash) return '—';
  return hash.length > n ? `${hash.slice(0, n)}…` : hash;
}
