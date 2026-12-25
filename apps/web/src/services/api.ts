import { checkSession, sessionTicket } from './session';
import type { AuditScan } from '@sentinelaudit/contracts';
import { identifier, timestamp, validateScan, validateStart, type ScanResponse } from './scanPresentation';
// ============================================================
// SentinelAudit — API Service
// ============================================================

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string) || '/api';

export interface Audit {
  id: string;
  project_name: string;
  input_mode: 'source_code' | 'url_only' | 'source_and_url';
  target_url: string | null;
  original_filename: string | null;
  stored_filename: string | null;
  uploaded_file_size: number | null;
  authorization_confirmed: boolean;
  scope_description: string;
  status: string;
  created_at: string;
  updated_at: string;
}

export type InspectionStatus = 'pending' | 'inspecting' | 'completed' | 'failed';
export type DetectionConfidence = 'high' | 'medium' | 'low';
export type TechnologyCategory =
  | 'language'
  | 'frontend_framework'
  | 'backend_framework'
  | 'cms'
  | 'database'
  | 'build_tool'
  | 'deployment'
  | 'api_spec';

export interface DetectedTechnology {
  name: string;
  category: TechnologyCategory;
  version?: string | null;
  confidence: DetectionConfidence;
  evidence: string;
}

export interface DetectedComponent {
  name: string;
  path: string;
  architecture: string;
  technologies: string[];
  confidence: DetectionConfidence;
  evidence: string;
}

export interface ProjectInspection {
  authoritative_attempt_id?:string|null;
  id: string;
  audit_id: string;
  inspection_status: InspectionStatus;
  project_root_count: number;
  total_files: number;
  total_directories: number;
  total_uncompressed_bytes: number;
  total_extracted_bytes: number;
  detected_languages: string[];
  detected_frameworks: string[];
  detected_components: DetectedComponent[];
  detected_technologies: DetectedTechnology[];
  dependency_manifests: string[];
  lockfiles: string[];
  configuration_files: string[];
  api_specifications: string[];
  skipped_entries: string[];
  error_code?: string | null;
  error_message?: string | null;
  started_at?: string | null;
  completed_at?: string | null;
  created_at: string;
}

export interface NormalizedFinding {
  id: string;
  scan_id: string;
  audit_id: string;
  scanner_id: string;
  rule_id: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  description: string;
  file_path?: string | null;
  line_number?: number | null;
  evidence?: string | null;
  recommendation: string;
  cve_id?: string | null;
  cwe_ids?: string[];
  created_at: string;
}

export type UploadMode = 'local_multipart' | 'direct_blob';

export interface AuditListQuery {
  status?: string;
  search?: string;
  limit?: number;
  offset?: number;
}

export interface AuditListMeta {
  total: number;
  limit: number;
  offset: number;
  hasMore: boolean;
}

export interface SavedReportMetadata {
  id: string;
  audit_id: string;
  format: 'json' | 'markdown' | 'pdf';
  size_bytes: number;
  created_at: string;
}

export interface TenantQuota {
  dailyScansLimit: number;
  maxStorageBytes: number;
  concurrentScansLimit: number;
  activeScansCount: number;
  dailyScansUsed: number;
  storageBytesUsed: number;
}

function validateSavedReport(raw: unknown, auditId: string): SavedReportMetadata {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Invalid saved report metadata.');
  }
  const row = raw as Record<string, unknown>;
  if (
    'stored_key' in row ||
    !identifier(row.id) ||
    row.audit_id !== auditId ||
    (row.format !== 'json' && row.format !== 'markdown' && row.format !== 'pdf') ||
    typeof row.size_bytes !== 'number' ||
    !Number.isSafeInteger(row.size_bytes) ||
    row.size_bytes < 0 ||
    !timestamp(row.created_at)
  ) {
    throw new Error('Invalid saved report metadata.');
  }
  return {
    id: row.id,
    audit_id: auditId,
    format: row.format,
    size_bytes: row.size_bytes,
    created_at: row.created_at,
  };
}

function isNonNegativeFinite(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
}

export interface CreateUploadIntentRequest {
  project_name: string;
  input_mode: 'source_code' | 'source_and_url';
  target_url?: string | null;
  original_filename: string;
  declared_size_bytes: number;
  authorization_confirmed: boolean;
  scope_description: string;
}

export interface UploadIntentAuthorization {
  intentId: string;
  auditId: string;
  uploadUrl: string;
  method: 'PUT';
  headers: Record<string, string>;
  expiresAt: string;
  maxBytes: number;
  allowedContentTypes: string[];
}

export interface FinalizeUploadIntentResult {
  audit: Audit;
  inspection: ProjectInspection | null;
  job: { id: string; status: string } | null;
  alreadyFinalized: boolean;
}

export interface AuthUser {
  id: string;
  email: string;
  role: 'admin' | 'user' | string;
}

export class StorageTransferError extends Error {
  constructor(status: number) {
    super(status === 401 || status === 403
      ? 'The storage service rejected the file upload. Please retry the upload.'
      : status === 0
      ? 'The file transfer was interrupted. Check your connection and retry the upload.'
      : 'The storage service could not accept the file. Please retry the upload later.');
  }
}

export class ApiClientError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
  }
}

interface ApiResponse<T> {
  data: T;
}

interface ApiError {
  error: string;
}

export interface DockerAssessment {
  expansion?: {
    audit:string; attempt:string; policyRun:string; review:string;
    result:{status:'unavailable'} | {
      profile:string; scope:string; userPolicy:'excluded';
      status:'partial'|'supported-subset-only'|'unassessed';
      records:Array<{
        artifact:string; userFingerprint:string; status:string; omittedFindings:number; omittedDiagnostics:number;
        coverage:Array<{ruleId:string;status:string}>;
        diagnostics:Array<{code:string;line?:number}>;
        findings:Array<{ruleId:string;title:string;line:number;stage:number;fingerprint:string;
          remediation:string;severity:string;confidence:string;provenance:string}>;
      }>;
    };
  };
  ready:boolean;
  currentAttempt?:string;
  availability?:'unavailable'|'current'|'unassessed';
  historical?:DockerAssessment['latest'];
  latest?: {
    attempt:string; audit:string;
    state:string; started:string; run:string; version:string;
    policy?: {
      rule:string; requirement:string; limitation:string; remediation:string; reference:string; coverage:string;
      counts:{eligible:number;evaluated:number;noncompliant:number;compliant:number;indeterminate:number;unsupported:number;otherNames:number};
      files:Array<{path:string;line:number|null;stage:number;outcome:string;summary:string;fingerprint:string}>;
      findings:Array<{fingerprint:string;priority:string}>;
    };
  };
}

export interface FixturePolicy {
  version: string;
  counts: { compliant: number; noncompliant: number; unavailable: number; not_applicable: number };
  rules: Array<{
    id: string; title: string; category: string; requirement: string; outcome: string;
    evidence: string; limitation: string; reference: string;
  }>;
  findings: Array<{ rule: string; fingerprint: string; severity: string; remediation: string }>;
}

export interface AuthorityHistory {
  destination: string | null;
  actorId: string;
  now: number;
  canRequest: boolean;
  records: {
    id: string; requester_id: string; destination: string; days: number;
    custodian: string; evidence: string; requested_at: number;
    decision: 'pending' | 'approved' | 'denied';
    status: 'pending' | 'approved' | 'denied' | 'revoked' | 'expired' | 'invalid';
    decided_by: string | null; decided_at: number | null; expires_at: number | null;
    revoked_by: string | null; revoked_at: number | null;
  }[];
}

class ApiService {
  private async request<T>(url: string, options?: RequestInit): Promise<T> {
    const protectedRequest = !url.startsWith('/auth/') && url !== '/config' && url !== '/health';
    const ticket = sessionTicket();
    if (protectedRequest) checkSession(ticket);
    const res = await fetch(`${API_BASE}${url}`, {
      ...options,
      credentials: 'include',
      headers: {
        ...(options?.headers || {}),
      },
    });

    if (protectedRequest) checkSession(ticket, res.status);
    const body = await res.json().catch(() => ({}));
    if (protectedRequest) checkSession(ticket);

    if (!res.ok) {
      throw new ApiClientError(
        (body as ApiError).error || 'An unknown error occurred.',
        res.status
      );
    }

    return body as T;
  }

  async getHealth(): Promise<{ status: string; version: string; timestamp: string }> {
    const body = await this.request<unknown>('/health');
    if (
      !body ||
      typeof body !== 'object' ||
      typeof (body as { status?: unknown }).status !== 'string' ||
      !(body as { status: string }).status.trim() ||
      typeof (body as { version?: unknown }).version !== 'string' ||
      !(body as { version: string }).version.trim() ||
      typeof (body as { timestamp?: unknown }).timestamp !== 'string' ||
      Number.isNaN(Date.parse((body as { timestamp: string }).timestamp))
    ) {
      throw new Error('Invalid health response.');
    }
    const { status, version, timestamp } = body as {
      status: string;
      version: string;
      timestamp: string;
    };
    return { status, version, timestamp };
  }

  async getAudits(query?: AuditListQuery): Promise<Audit[]> {
    const params = new URLSearchParams();
    if (query?.status) params.set('status', query.status);
    if (query?.search && query.search.trim()) params.set('search', query.search.trim());
    if (query?.limit !== undefined) params.set('limit', String(query.limit));
    if (query?.offset !== undefined) params.set('offset', String(query.offset));
    const qs = params.toString();
    const result = await this.request<ApiResponse<Audit[]>>(qs ? `/audits?${qs}` : '/audits');
    return result.data;
  }

  async getAuditsPage(query?: AuditListQuery): Promise<{ data: Audit[]; meta: AuditListMeta }> {
    const params = new URLSearchParams();
    if (query?.status) params.set('status', query.status);
    if (query?.search && query.search.trim()) params.set('search', query.search.trim());
    if (query?.limit !== undefined) params.set('limit', String(query.limit));
    if (query?.offset !== undefined) params.set('offset', String(query.offset));
    const qs = params.toString();
    const result = await this.request<{ data: Audit[]; meta?: unknown }>(
      qs ? `/audits?${qs}` : '/audits'
    );
    if (!Array.isArray(result.data)) {
      throw new Error('Invalid audit list payload.');
    }
    const rawMeta = result.meta as Partial<AuditListMeta> | undefined;
    if (
      !rawMeta ||
      !Number.isSafeInteger(rawMeta.total) ||
      (rawMeta.total as number) < 0 ||
      !Number.isSafeInteger(rawMeta.limit) ||
      (rawMeta.limit as number) < 1 ||
      !Number.isSafeInteger(rawMeta.offset) ||
      (rawMeta.offset as number) < 0 ||
      typeof rawMeta.hasMore !== 'boolean'
    ) {
      throw new Error('Invalid audit pagination metadata.');
    }
    return {
      data: result.data,
      meta: {
        total: rawMeta.total as number,
        limit: rawMeta.limit as number,
        offset: rawMeta.offset as number,
        hasMore: rawMeta.hasMore,
      },
    };
  }

  async deleteAudit(id: string): Promise<{ id: string; deleted: boolean }> {
    const result = await this.request<ApiResponse<{ id: string; deleted: boolean }>>(
      `/audits/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    );
    return result.data;
  }

  async getAudit(id: string): Promise<Audit> {
    const result = await this.request<ApiResponse<Audit>>(`/audits/${id}`);
    return result.data;
  }

  async offlineReview(audit:string,inspection:string,attempt:string,selection:string[],signal:AbortSignal){
    type ResponseData={status:'unavailable'}|{status:'reviewed';audit:string;attempt:string;inspection:string;revision:string;review:string;report:unknown};
    if(API_BASE!=='/api')throw Error('Local profile required');
    return (await this.request<ApiResponse<ResponseData>>('/audits/'+encodeURIComponent(audit)+'/offline-review',{
      method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({inspection,attempt,selection}),
      signal,redirect:'error',cache:'no-store'
    })).data;
  }

  async dockerUser(id:string, command?:{action:'start'}|{action:'cancel';run:string}|{action:'expand';run:string;attempt:string}, signal?:AbortSignal) {
    return (await this.request<ApiResponse<DockerAssessment>>('/audits/'+encodeURIComponent(id)+'/docker-user',command ? {
      ...(signal ? {signal} : {}),
      method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(command),
    }:undefined)).data;
  }

  async fixture(id: string, command?: { action: 'start' } | { action: 'cancel', run: string }) {
    return (await this.request<ApiResponse<{
        ready: boolean, latest?: { run: string, state: string, at: string, result?: Record<string, string | number>, policy?: FixturePolicy }
    }>>('/audits/' + encodeURIComponent(id) + '/observation', command ? {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(command),
    } : undefined)).data;
  }

  async authority(id: string, change?: Record<string, unknown>) {
    const path = `/audits/${encodeURIComponent(id)}/authority`;
    if (change) await this.request(path, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(change),
    });
    return (await this.request<ApiResponse<AuthorityHistory>>(path)).data;
  }

  async getInspection(id: string): Promise<ProjectInspection | null> {
    try {
      const result = await this.request<ApiResponse<ProjectInspection>>(`/audits/${id}/inspection`);
      return result.data;
    } catch (err) {
      if (err instanceof ApiClientError && err.status === 404) return null;
      throw err;
    }
  }

  async triggerInspection(id: string): Promise<ProjectInspection> {
    const result = await this.request<ApiResponse<ProjectInspection>>(`/audits/${id}/inspect`, {
      method: 'POST',
    });
    return result.data;
  }

  async createAuditUrlOnly(data: {
    project_name: string;
    input_mode: string;
    target_url: string;
    authorization_confirmed: boolean;
    scope_description: string;
  }): Promise<Audit> {
    const result = await this.request<ApiResponse<Audit>>('/audits', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    return result.data;
  }

  async createAuditWithUpload(formData: FormData): Promise<Audit> {
    const result = await this.request<ApiResponse<Audit>>('/audits/upload', {
      method: 'POST',
      body: formData,
    });
    return result.data;
  }

  async createUploadIntent(data: CreateUploadIntentRequest): Promise<UploadIntentAuthorization> {
    const result = await this.request<ApiResponse<UploadIntentAuthorization>>('/uploads/intents', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    return result.data;
  }

  uploadFileToPresignedUrl(
    uploadUrl: string,
    file: File,
    options?: {
      headers?: Record<string, string>;
      onProgress?: (percentage: number) => void;
      signal?: AbortSignal;
    }
  ): Promise<void> {
    return new Promise((resolve, reject) => {
      checkSession(sessionTicket());
      const xhr = new XMLHttpRequest();
      let settled = false;

      const finish = (err?: Error) => {
        if (settled) return;
        settled = true;
        if (options?.signal) {
          options.signal.removeEventListener('abort', handleAbort);
        }
        if (err) {
          reject(err);
        } else {
          resolve();
        }
      };

      const handleAbort = () => {
        try {
          xhr.abort();
        } catch {
          // ignore
        }
        finish(new DOMException('Upload cancelled by user.', 'AbortError'));
      };

      if (options?.signal) {
        if (options.signal.aborted) {
          handleAbort();
          return;
        }
        options.signal.addEventListener('abort', handleAbort, { once: true });
      }

      xhr.open('PUT', uploadUrl, true);
      xhr.withCredentials = false;
      const providedHeaders = options?.headers || {};
      const forbiddenHeaders = new Set(['authorization', 'cookie', 'host', 'content-length']);
      let hasContentType = false;
      for (const [headerName, headerValue] of Object.entries(providedHeaders)) {
        const normalized = headerName.toLowerCase();
        if (forbiddenHeaders.has(normalized) || !headerValue) continue;
        if (normalized === 'content-type') hasContentType = true;
        xhr.setRequestHeader(headerName, headerValue);
      }
      if (!hasContentType) {
        xhr.setRequestHeader('Content-Type', 'application/zip');
      }

      if (xhr.upload && options?.onProgress) {
        xhr.upload.onprogress = (ev: ProgressEvent) => {
          if (ev.lengthComputable && ev.total > 0) {
            const pct = Math.max(0, Math.min(100, Math.round((ev.loaded / ev.total) * 100)));
            options.onProgress?.(pct);
          }
        };
      }

      xhr.onload = () => {
        if (xhr.status >= 200 && xhr.status < 300) {
          options?.onProgress?.(100);
          finish();
        } else {
          finish(new StorageTransferError(xhr.status));
        }
      };

      xhr.onerror = () => {
        finish(new StorageTransferError(0));
      };

      xhr.onabort = () => {
        finish(new DOMException('Upload cancelled by user.', 'AbortError'));
      };

      xhr.send(file);
    });
  }

  async finalizeUploadIntent(intentId: string): Promise<FinalizeUploadIntentResult> {
    const result = await this.request<ApiResponse<FinalizeUploadIntentResult>>(
      `/uploads/intents/${encodeURIComponent(intentId)}/finalize`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      }
    );
    return result.data;
  }

  async cancelUploadIntent(intentId: string): Promise<{ intentId: string; status: string; cleanupStatus: string }> {
    const result = await this.request<ApiResponse<{ intentId: string; status: string; cleanupStatus: string }>>(
      `/uploads/intents/${encodeURIComponent(intentId)}/cancel`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      }
    );
    return result.data;
  }

  async getConfig(): Promise<{ maxUploadBytes: number; uploadMode: UploadMode }> {
    // The /config endpoint returns a raw object without a data envelope
    const result = await this.request<{ maxUploadBytes: number; uploadMode?: string }>('/config');
    const { maxUploadBytes, uploadMode } = result;
    if (typeof maxUploadBytes !== 'number' || !Number.isFinite(maxUploadBytes) || maxUploadBytes <= 0) {
      throw new Error('Invalid configuration received from server');
    }
    return {
      maxUploadBytes,
      uploadMode: uploadMode === 'direct_blob' ? 'direct_blob' : 'local_multipart',
    };
  }

  async getQuota(): Promise<TenantQuota> {
    const result = await this.request<ApiResponse<unknown>>('/user/quota');
    const data = result.data as Record<string, unknown> | null;
    if (
      !data ||
      typeof data !== 'object' ||
      Array.isArray(data) ||
      !isNonNegativeFinite(data.dailyScansLimit) ||
      !isNonNegativeFinite(data.maxStorageBytes) ||
      !isNonNegativeFinite(data.concurrentScansLimit) ||
      !isNonNegativeFinite(data.activeScansCount) ||
      !isNonNegativeFinite(data.dailyScansUsed) ||
      !isNonNegativeFinite(data.storageBytesUsed)
    ) {
      throw new Error('Invalid quota received from server');
    }
    return {
      dailyScansLimit: data.dailyScansLimit,
      maxStorageBytes: data.maxStorageBytes,
      concurrentScansLimit: data.concurrentScansLimit,
      activeScansCount: data.activeScansCount,
      dailyScansUsed: data.dailyScansUsed,
      storageBytesUsed: data.storageBytesUsed,
    };
  }

  async getScan(id: string): Promise<AuditScan | null> {
    try {
      const result = await this.request<ApiResponse<unknown>>(`/audits/${id}/scan`);
      return validateScan(result.data, id);
    } catch (err) {
      if (err instanceof ApiClientError && err.status === 404) {
        return null;
      }
      throw err;
    }
  }

  async triggerScan(id: string): Promise<ScanResponse> {
    const result = await this.request<ApiResponse<unknown>>(`/audits/${id}/scan`, {
      method: 'POST',
    });
    return validateStart(result.data, id);
  }

  async getAssessment(id: string): Promise<unknown> {
    const result = await this.request<ApiResponse<unknown>>(
      `/audits/${encodeURIComponent(id)}/findings?assessment=1`);
    return result.data;
  }

  async getFindings(id: string): Promise<unknown> {
    const result = await this.request<ApiResponse<unknown>>(`/audits/${id}/findings`);
    return result.data;
  }

  async downloadReport(id: string, format: 'json' | 'markdown' = 'markdown'): Promise<{ blob: Blob; filename: string }> {
    const ticket = sessionTicket();
    checkSession(ticket);
    const res = await fetch(`${API_BASE}/audits/${id}/report?format=${format}`, {
      credentials: 'include',
    });
    checkSession(ticket, res.status);
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new ApiClientError(
        (body as ApiError).error || 'Failed to download report.',
        res.status
      );
    }
    const blob = await res.blob();
    checkSession(ticket);
    const ext = format === 'markdown' ? 'md' : 'json';
    return {
      blob,
      filename: `sentinelaudit-report-${id}.${ext}`,
    };
  }

  async listSavedReports(auditId: string): Promise<SavedReportMetadata[]> {
    const result = await this.request<ApiResponse<unknown>>(
      `/audits/${encodeURIComponent(auditId)}/reports`
    );
    if (!Array.isArray(result.data)) {
      throw new Error('Invalid saved report metadata.');
    }
    return result.data.map((item) => validateSavedReport(item, auditId));
  }

  async saveReport(auditId: string, format: 'json' | 'markdown'): Promise<SavedReportMetadata> {
    const result = await this.request<ApiResponse<unknown>>(
      `/audits/${encodeURIComponent(auditId)}/reports`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ format }),
      }
    );
    return validateSavedReport(result.data, auditId);
  }

  async downloadSavedReport(
    auditId: string,
    reportId: string,
    format: 'json' | 'markdown' | 'pdf'
  ): Promise<{ blob: Blob; filename: string }> {
    const ticket = sessionTicket();
    checkSession(ticket);
    const res = await fetch(
      `${API_BASE}/audits/${encodeURIComponent(auditId)}/reports/${encodeURIComponent(reportId)}/download`,
      { credentials: 'include' }
    );
    checkSession(ticket, res.status);
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new ApiClientError(
        (body as ApiError).error || 'Failed to download saved report.',
        res.status
      );
    }
    const blob = await res.blob();
    checkSession(ticket);
    const ext = format === 'markdown' ? 'md' : format === 'pdf' ? 'pdf' : 'json';
    const safeAudit = auditId.replace(/[^a-zA-Z0-9_-]/g, '');
    const safeReport = reportId.replace(/[^a-zA-Z0-9_-]/g, '');
    return {
      blob,
      filename: `sentinelaudit-report-${safeAudit}-${safeReport}.${ext}`,
    };
  }

  async getCurrentUser(): Promise<AuthUser | null> {
    try {
      const result = await this.request<ApiResponse<AuthUser>>('/auth/me');
      if (!result?.data || typeof result.data.id !== 'string' || !result.data.id.trim() ||
          typeof result.data.email !== 'string' || !result.data.email.trim() ||
          typeof result.data.role !== 'string' || !result.data.role.trim()) {
        throw new Error('Invalid session response.');
      }
      return result.data;
    } catch (error) {
      if (error instanceof ApiClientError && error.status === 401) return null;
      throw error;
    }
  }

  async login(email: string, password: string): Promise<{ user: AuthUser; expiresAt: string }> {
    const result = await this.request<ApiResponse<{ user: AuthUser; expiresAt: string }>>('/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    return result.data;
  }

  async logout() {
    return this.request<ApiResponse<any>>('/auth/logout', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    });
  }
}

export const api = new ApiService();
