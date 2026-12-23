// worker-api.ts â€” Typed frontend client for SentinelAudit durable Docker worker routes.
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
  scannerId: 'gitleaks' | 'trivy' | 'semgrep' | 'osv-scanner' | 'npm-audit';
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

async function reqJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    credentials: 'same-origin',
    cache: 'no-store',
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
}

export const fetchWorkerStatus = () => reqJson<WorkerStatus>('/api/worker/status', { method: 'GET' });
export const fetchWorkerJobs = () => reqJson<{ jobs: WorkerJobRecord[] }>('/api/worker/jobs', { method: 'GET' });
export const enqueueWorkerJob = (scannerId: 'gitleaks' | 'trivy', fixtureId: 'synth-pos' | 'synth-neg') =>
  reqJson<{ job: WorkerJobRecord }>('/api/worker/jobs', {
    method: 'POST',
    body: JSON.stringify({ scannerId, fixtureId }),
  });
export const fetchWorkerJob = (jobId: string) =>
  reqJson<{ job: WorkerJobRecord }>(`/api/worker/jobs/${encodeURIComponent(jobId)}`, { method: 'GET' });
