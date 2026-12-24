// report-store.ts — Persistent client-side history for completed scans & immutable report snapshots.
// Complements Neon DB audit records & worker jobs with native/import/HTTP-TLS scans.
// No secrets stored (all reports are already secret-redacted by backend runners).
import type { UnifiedReport } from './operational-api';
import { computeCanonicalReportIntegrity } from './pdf-report';

const SCANS_KEY_PREFIX = 'sentinelaudit:saved-scans:v2:';
const REPORTS_KEY_PREFIX = 'sentinelaudit:saved-reports:v2:';
const MAX_SCANS = 200;
const MAX_REPORTS = 100;

let activeScope: string | null = null;

/**
 * Binds browser-local saved scans and report snapshots to the authenticated user ID.
 * Fail-closed: when signed out (null), reads return [] and writes are ignored so
 * switching accounts on the same browser never exposes another user's cached records.
 */
export function setReportStoreScope(userId: string | null): void {
  activeScope = userId && typeof userId === 'string' ? userId.slice(0, 128) : null;
}

export function getReportStoreScope(): string | null {
  return activeScope;
}

function scopedKey(prefix: string): string | null {
  return activeScope ? `${prefix}${activeScope}` : null;
}

export type SavedScanRecord = {
  id: string;
  label: string;
  profileOrFormat?: string;
  target?: string;
  savedAt: string;
  report: UnifiedReport;
};

export type SavedReportSnapshot = {
  reportId: string;
  kind: 'individual' | 'combined';
  title: string;
  targetName: string;
  integritySha256: string;
  createdAt: string;
  includedScanIds: string[];
  summary: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  reports: UnifiedReport[];
};

function safeRead<T>(prefix: string): T[] {
  const key = scopedKey(prefix);
  if (!key) return [];
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as T[]) : [];
  } catch {
    return [];
  }
}

function safeWrite<T>(prefix: string, items: T[]): void {
  const key = scopedKey(prefix);
  if (!key) return;
  try {
    window.localStorage.setItem(key, JSON.stringify(items));
  } catch {
    // Storage quota full or disabled — fail silently without crashing UI
  }
}

const VALID_SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info'] as const);

function isValidReport(r: unknown): r is UnifiedReport {
  if (!r || typeof r !== 'object') return false;
  const o = r as Record<string, unknown>;
  return (
    typeof o.capability === 'string' &&
    typeof o.originLabel === 'string' &&
    typeof o.integritySha256 === 'string' &&
    Boolean(o.summary && typeof o.summary === 'object' && typeof (o.summary as Record<string, unknown>).total === 'number') &&
    Array.isArray(o.findings)
  );
}

export function loadSavedScans(): SavedScanRecord[] {
  return safeRead<SavedScanRecord>(SCANS_KEY_PREFIX).filter(
    (s) => s && typeof s.id === 'string' && typeof s.label === 'string' && typeof s.savedAt === 'string' && isValidReport(s.report)
  );
}

export function saveScanRecord(record: {
  id?: string;
  label: string;
  profileOrFormat?: string;
  target?: string;
  report: UnifiedReport;
}): SavedScanRecord {
  const existing = loadSavedScans();
  const id = record.id || `${record.report.capability}-${record.report.integritySha256.slice(0, 10)}`;
  const entry: SavedScanRecord = {
    id,
    label: record.label,
    profileOrFormat: record.profileOrFormat,
    target: record.target,
    savedAt: record.report.generatedAt || new Date().toISOString(),
    report: record.report,
  };
  const next = [entry, ...existing.filter((x) => x.id !== id)].slice(0, MAX_SCANS);
  safeWrite(SCANS_KEY_PREFIX, next);
  return entry;
}

export function removeSavedScan(id: string): SavedScanRecord[] {
  const next = loadSavedScans().filter((s) => s.id !== id);
  safeWrite(SCANS_KEY_PREFIX, next);
  return next;
}

export function loadSavedReports(): SavedReportSnapshot[] {
  return safeRead<SavedReportSnapshot>(REPORTS_KEY_PREFIX).filter(
    (r) =>
      r &&
      typeof r.reportId === 'string' &&
      typeof r.title === 'string' &&
      typeof r.targetName === 'string' &&
      typeof r.integritySha256 === 'string' &&
      typeof r.createdAt === 'string' &&
      Array.isArray(r.includedScanIds) &&
      Boolean(r.summary && typeof r.summary === 'object' && typeof r.summary.total === 'number') &&
      Array.isArray(r.reports) &&
      r.reports.length > 0 &&
      r.reports.every(isValidReport)
  );
}

export function createReportSnapshot(opts: {
  title: string;
  targetName: string;
  includedScanIds: string[];
  reports: UnifiedReport[];
}): SavedReportSnapshot {
  const { reportId, integritySha256 } = computeCanonicalReportIntegrity(opts.reports);
  const summary = { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const r of opts.reports) {
    for (const f of r.findings || []) {
      const sev = VALID_SEVERITIES.has(f.severity) ? f.severity : 'info';
      summary[sev] += 1;
      summary.total += 1;
    }
  }
  const snapshot: SavedReportSnapshot = {
    reportId,
    kind: opts.reports.length > 1 ? 'combined' : 'individual',
    title: opts.title,
    targetName: opts.targetName,
    integritySha256,
    createdAt: new Date().toISOString(),
    includedScanIds: opts.includedScanIds,
    summary,
    reports: opts.reports,
  };
  const existing = loadSavedReports();
  const next = [snapshot, ...existing.filter((x) => x.reportId !== reportId)].slice(0, MAX_REPORTS);
  safeWrite(REPORTS_KEY_PREFIX, next);
  return snapshot;
}

export function removeSavedReport(reportId: string): SavedReportSnapshot[] {
  const next = loadSavedReports().filter((r) => r.reportId !== reportId);
  safeWrite(REPORTS_KEY_PREFIX, next);
  return next;
}

export function friendlyToolLabel(cap: string): string {
  switch (cap) {
    case 'static_dockerfile': return 'Dockerfile Security';
    case 'static_deps': return 'Dependency Manifests';
    case 'static_openapi': return 'OpenAPI JSON';
    case 'static_config': return 'Application Config';
    case 'live_http_tls': return 'Passive HTTP/TLS';
    case 'import_reports': return 'External Report Import';
    case 'docker_gitleaks':
    case 'gitleaks': return 'Gitleaks (Docker)';
    case 'docker_trivy_config':
    case 'trivy': return 'Trivy Config (Docker)';
    default: return cap;
  }
}
