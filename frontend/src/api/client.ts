import type {
  ComponentNode,
  DashboardStats,
  DependencyEdge,
  EcosystemInfo,
  LicenseFinding,
  Project,
  ReportMeta,
  SBOMMeta,
  Scan,
  ScanEvent,
  ScanOptions,
  SecurityPolicy,
  VulnerabilityFinding,
} from '@/types';

// Supports same-origin "/api" (Docker/Nginx proxy) and full cross-origin backend URLs
// (e.g. VITE_API_BASE_URL=https://supplyshield-api.onrender.com/api on Render Static Site).
const RAW_API_BASE = (import.meta.env.VITE_API_BASE_URL || '/api').trim().replace(/\/+$/, '');
export const API_BASE = RAW_API_BASE.endsWith('/api') ? RAW_API_BASE : `${RAW_API_BASE}/api`;
export function apiUrl(path: string): string {
  const clean = path.startsWith('/api/') ? path.slice(4) : path.startsWith('/') ? path : `/${path}`;
  return `${API_BASE}${clean}`;
}
const DEFAULT_TIMEOUT_MS = 30_000;
const RETRYABLE_STATUSES = new Set([502, 503, 504]);

function friendlyStatusError(status: number): string {
  switch (status) {
    case 400:
      return 'Invalid request. Please check your inputs and try again.';
    case 401:
      return 'Authentication required. Please configure your operator credentials.';
    case 403:
      return 'Access denied for this operation.';
    case 404:
      return 'The requested resource or artifact could not be found.';
    case 409:
      return 'This action conflicts with the current state (for example, a scan is already running).';
    case 413:
      return 'The upload was rejected by the server or proxy because it was too large. Check the upload limits.';
    case 422:
      return 'The submitted data could not be validated.';
    case 429:
      return 'Too many requests. Please wait briefly and try again.';
    case 502:
    case 503:
      return 'The SupplyShield API is temporarily unavailable. Please retry in a moment.';
    default:
      return `Request failed (${status})`;
  }
}

async function request<T>(path: string, init?: RequestInit, timeoutMs = DEFAULT_TIMEOUT_MS): Promise<T> {
  const method = (init?.method || 'GET').toUpperCase();
  const canRetry = method === 'GET' && !init?.signal;
  const maxAttempts = canRetry ? 2 : 1;

  let lastErr: Error | null = null;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(`${API_BASE}${path}`, {
        ...init,
        signal: init?.signal || controller.signal,
        headers: {
          ...(init?.body instanceof FormData || init?.body instanceof Blob
            ? {}
            : { 'Content-Type': 'application/json' }),
          ...init?.headers,
        },
      });
      if (!res.ok) {
        let msg = friendlyStatusError(res.status);
        try {
          const data = await res.json();
          if (data?.error) msg = String(data.error);
        } catch {
          // ignore non-json error body
        }
        if (canRetry && attempt < maxAttempts && RETRYABLE_STATUSES.has(res.status)) {
          await new Promise((r) => window.setTimeout(r, 400 * attempt));
          continue;
        }
        throw new Error(msg);
      }
      if (res.status === 204) return undefined as T;
      return (await res.json()) as Promise<T>;
    } catch (err) {
      if ((err as DOMException)?.name === 'AbortError') {
        lastErr = new Error('Request timed out. Check backend connectivity and try again.');
      } else {
        lastErr = err instanceof Error ? err : new Error('Network request failed.');
      }
      if (canRetry && attempt < maxAttempts && !(err instanceof Error && /HTTP|Request failed|Invalid|Access|Not found|conflicts|too large/i.test(err.message))) {
        await new Promise((r) => window.setTimeout(r, 400 * attempt));
        continue;
      }
      throw lastErr;
    } finally {
      window.clearTimeout(timer);
    }
  }
  throw lastErr || new Error('Request failed.');
}

export async function downloadArtifact(url: string, fallbackName: string): Promise<void> {
  const resolved = /^https?:\/\//i.test(url) ? url : apiUrl(url);
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), 60_000);
  try {
    const res = await fetch(resolved, { signal: controller.signal });
    if (!res.ok) {
      let msg = friendlyStatusError(res.status);
      try {
        const data = await res.json();
        if (data?.error) msg = String(data.error);
      } catch {
        // ignore non-json error body
      }
      throw new Error(msg);
    }
    const cd = res.headers.get('Content-Disposition') || '';
    const match = cd.match(/filename="?([^";]+)"?/i);
    const filename = match?.[1] || fallbackName;
    const blob = await res.blob();
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = objUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(objUrl), 5_000);
  } catch (err) {
    if ((err as DOMException)?.name === 'AbortError') {
      throw new Error('Download timed out. Please retry.');
    }
    throw err;
  } finally {
    window.clearTimeout(timer);
  }
}

export interface UploadLimits {
  zip: number;
  sbom: number;
  part: number;
  extracted: number;
}
export const api = {
  uploadLimits: () => request<UploadLimits>('/uploads/limits'),
  audit: () =>
    request<{
      logs: {
        id: number;
        entity_id?: string;
        action: string;
        actor: string;
        created_at: string;
        metadata: { status?: string; reason?: string };
      }[];
    }>('/audit-logs'),
  health: () =>
    request<{
      status: string;
      database: boolean;
      queued_jobs: number;
      last_worker_heartbeat?: string;
    }>('/health'),

  dashboard: () => request<DashboardStats>('/dashboard'),

  listProjects: () => request<{ projects: Project[] }>('/projects'),
  getProject: (id: string) => request<Project>(`/projects/${id}`),
  deleteProject: (id: string) => request<{ deleted: boolean }>(`/projects/${id}`, { method: 'DELETE' }),
  projectHistory: (id: string) => request<{ scans: Scan[] }>(`/projects/${id}/history`),
  compareScans: (projectId: string, base: string, target: string) =>
    request<{
      introduced_vulnerabilities: VulnerabilityFinding[];
      resolved_vulnerabilities: VulnerabilityFinding[];
      added_dependencies: { package: string; version: string }[];
      removed_dependencies: { package: string; version: string }[];
      changed_dependencies: {
        package: string;
        from_version: string;
        to_version: string;
      }[];
    }>(
      `/projects/${projectId}/compare?base=${encodeURIComponent(base)}&target=${encodeURIComponent(target)}`,
    ),

  listScans: () => request<{ scans: Scan[] }>('/scans'),
  getScan: (id: string) => request<Scan>(`/scans/${id}`),
  createGitHubScan: (payload: {
    project_name?: string;
    description?: string;
    repository_url: string;
    options: ScanOptions;
  }) =>
    request<{ id: string; project_id: string; status: string }>('/scans', {
      method: 'POST',
      body: JSON.stringify({ ...payload, source_type: 'github' }),
    }),
  createFileScan: async (payload: {
    source_type: 'zip' | 'sbom';
    project_id?: string;
    project_name?: string;
    description?: string;
    file: File;
    limits: UploadLimits;
    onProgress?: (sent: number) => void;
    options: ScanOptions;
  }) => {
    const fd = new FormData();
    fd.append('source_type', payload.source_type);
    if (payload.project_id) fd.append('project_id', payload.project_id);
    if (payload.project_name) fd.append('project_name', payload.project_name);
    if (payload.description) fd.append('description', payload.description);
    fd.append('options', JSON.stringify(payload.options));
    const { file, limits, source_type } = payload;
    if (file.size > limits[source_type]) throw Error('This file exceeds the configured upload limit.');
    if (source_type === 'zip' && file.size > limits.part) {
      if (!Number.isSafeInteger(limits.part) || limits.part < 1) throw Error('Invalid ZIP upload settings.');
      let id = '';
      for (let offset = 0; offset < file.size; offset += limits.part) {
        const end = Math.min(offset + limits.part, file.size);
        const part = await request<{ id: string; received: number }>(
          `/uploads/zip?size=${file.size}&offset=${offset}`,
          {
            method: 'POST',
            headers: {
              'Content-Type': 'application/octet-stream',
              ...(id ? { 'X-Upload-ID': id } : {}),
            },
            body: file.slice(offset, end),
          },
        );
        if (!part.id || part.received !== end || (id && id !== part.id))
          throw Error('Upload interrupted. Please retry.');
        id = part.id;
        payload.onProgress?.(end);
      }
      fd.append('upload_id', id);
      fd.append('filename', file.name);
    } else fd.append('file', file);
    return request<{ id: string; project_id: string; status: string }>('/scans', {
      method: 'POST',
      body: fd,
    });
  },
  cancelScan: (id: string) =>
    request<{ cancel_requested: boolean }>(`/scans/${id}/cancel`, {
      method: 'POST',
    }),
  retryScan: (id: string) =>
    request<{ id: string; status: string }>(`/scans/${id}/retry`, {
      method: 'POST',
    }),
  retryLicenses: (id: string) =>
    request<{ id: string; parent_scan_id: string; retry_scope: string; status: string }>(
      `/scans/${id}/retry-licenses`,
      { method: 'POST' },
    ),
  scanEvents: (id: string) => request<{ events: ScanEvent[] }>(`/scans/${id}/events?stream=false`),
  scanEcosystems: (id: string) => request<{ ecosystems: EcosystemInfo[] }>(`/scans/${id}/ecosystems`),

  listVulnerabilities: (params: Record<string, string | number | undefined>) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== '' && v !== 'all' && v !== 'ALL') {
        qs.set(k, String(v));
      }
    });
    return request<{
      findings: VulnerabilityFinding[];
      total: number;
      page: number;
      page_size: number;
    }>(`/vulnerabilities?${qs.toString()}`);
  },
  getVulnerability: (id: string) => request<VulnerabilityFinding>(`/vulnerabilities/${id}`),
  triageFinding: (id: string, status: string, reason: string) =>
    request<{ occurrence_id: string; status: string; reason: string }>(`/findings/${id}/triage`, {
      method: 'PATCH',
      body: JSON.stringify({ status, reason }),
    }),

  dependencies: (scanId?: string) =>
    request<{
      scan_id: string;
      components: ComponentNode[];
      edges: DependencyEdge[];
    }>(scanId ? `/scans/${scanId}/dependencies` : '/dependencies'),

  licenses: (scanId?: string) =>
    request<{ scan_id: string; licenses: LicenseFinding[] }>(
      scanId ? `/scans/${scanId}/licenses` : '/licenses',
    ),

  listSBOMs: () => request<{ sboms: SBOMMeta[] }>('/sboms'),
  previewSBOM: async (scanId: string, format: 'cyclonedx-json' | 'spdx-json') => {
    const res = await fetch(`${API_BASE}/scans/${scanId}/sbom/download?format=${format}&preview=true`);
    if (!res.ok) throw new Error('Unable to load SBOM preview');
    return res.text();
  },

  listReports: () => request<{ reports: ReportMeta[] }>('/reports'),

  getPolicy: () => request<SecurityPolicy>('/policies'),
  updatePolicy: (policy: Omit<SecurityPolicy, 'id' | 'name' | 'updated_at'>) =>
    request<SecurityPolicy>('/policies', {
      method: 'PUT',
      body: JSON.stringify(policy),
    }),
};
