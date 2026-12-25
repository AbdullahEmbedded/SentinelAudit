// worker-api.ts — Typed frontend client for SentinelAudit durable Docker worker routes.
// Strictly uses same-origin cookies (`credentials: 'same-origin'`, `cache: 'no-store'`).
import { OperationalApiError, type UnifiedReport } from './operational-api';

export type WorkerStatus = {
  online: boolean;
  dockerReady: boolean;
  scanners: string[];
  lastSeenAt: string | null;
  queuedJobs: number;
  runningJobs: number;
};

export type WorkerJobRecord = {
  jobId: string;
  ownerId: string;
  scannerId: 'gitleaks' | 'trivy' | 'semgrep' | 'osv-scanner' | 'npm-audit' | 'local-http';
  fixtureId: string | null;
  status: 'queued' | 'running' | 'completed' | 'failed' | 'expired';
  attempts: number;
  maxAttempts: number;
  expiresAt: string | null;
  createdAt: string | null;
  updatedAt: string | null;
  result: {
    jobId: string;
    scannerId: string;
    status: string;
    summary: string;
    report: UnifiedReport | null;
  } | null;
};

const REQUEST_TIMEOUT_MS = 15_000;

export function formatWorkerError(err: unknown): string {
  if (err instanceof OperationalApiError) {
    if (err.status === 429) return '429: Rate limit reached. Wait briefly and retry.';
    if (err.status === 401) return '401: Session expired. Sign in again to continue.';
    if (err.status === 403) return `403: ${err.message}`;
    if (err.status === 503) return `503: ${err.message || 'Service temporarily unavailable.'}`;
    return `${err.status}: ${err.message}`;
  }
  if (err instanceof DOMException && err.name === 'AbortError') {
    return 'Request timed out after 15s. Check Persistent Scan History before retrying.';
  }
  if (err instanceof TypeError) {
    return 'Network error contacting server (request may not have reached backend). Check Persistent Scan History before retrying.';
  }
  return 'Unexpected error submitting scan request. Check Persistent Scan History before retrying.';
}

async function reqJson<T>(path: string, init?: RequestInit): Promise<T> {
  const controller = new AbortController();
  const timer = globalThis.setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const res = await fetch(path, {
      credentials: 'same-origin',
      cache: 'no-store',
      signal: controller.signal,
      ...init,
      headers: {
        ...(init?.method && init.method !== 'GET' ? { 'Content-Type': 'application/json' } : {}),
        ...(init?.headers ?? {}),
      },
    });
    let body: Record<string, unknown> | null = null;
    try { body = (await res.json()) as Record<string, unknown>; } catch { body = null; }
    if (!res.ok) {
      throw new OperationalApiError(res.status, typeof body?.error === 'string' ? body.error : `Request failed (${res.status})`);
    }
    return body as T;
  } finally {
    globalThis.clearTimeout(timer);
  }
}

export const fetchWorkerStatus = () => reqJson<WorkerStatus>('/api/worker/status', { method: 'GET' });
export const fetchWorkerJobs = () => reqJson<{ jobs: WorkerJobRecord[] }>('/api/worker/jobs', { method: 'GET' });
export const enqueueWorkerJob = (scannerId: 'gitleaks' | 'trivy' | 'local-http', fixtureId: string) =>
  reqJson<{ job: WorkerJobRecord }>('/api/worker/jobs', {
    method: 'POST',
    body: JSON.stringify({ scannerId, fixtureId }),
  });
export const fetchWorkerJob = (jobId: string) =>
  reqJson<{ job: WorkerJobRecord }>(`/api/worker/jobs/${encodeURIComponent(jobId)}`, { method: 'GET' });
