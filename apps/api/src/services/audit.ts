// ============================================================
// SentinelAudit — Audit Service
// ============================================================

import { v4 as uuidv4 } from 'uuid';
import { getDatabaseAdapter, type IDatabaseClient } from '../db/index.js';
import type { TenantScope } from '../auth/middleware.js';
import type { Audit, AuditInputMode, AuditStatus } from '@sentinelaudit/contracts';

export interface CreateAuditParams {
  project_name: string;
  input_mode: AuditInputMode;
  target_url?: string | null;
  original_filename?: string | null;
  stored_filename?: string | null;
  uploaded_file_size?: number | null;
  authorization_confirmed: boolean;
  scope_description: string;
  user_id?: string | null;
}

export async function createAudit(params: CreateAuditParams, client?: IDatabaseClient): Promise<Audit> {
  const adapter = getDatabaseAdapter();
  const db = client ?? adapter;
  const id = uuidv4();
  const now = new Date().toISOString();
  const authValue =
    adapter.type === 'postgres' ? Boolean(params.authorization_confirmed) : params.authorization_confirmed ? 1 : 0;

  let effectiveUserId: string | null = params.user_id ?? null;

  try {
    await db.run(
      `INSERT INTO audits (
        id, project_name, input_mode, target_url,
        original_filename, stored_filename, uploaded_file_size,
        authorization_confirmed, scope_description, status,
        user_id, created_at, updated_at
      ) VALUES (
        ?, ?, ?, ?,
        ?, ?, ?,
        ?, ?, 'created',
        ?, ?, ?
      )`,
      [
        id,
        params.project_name,
        params.input_mode,
        params.target_url ?? null,
        params.original_filename ?? null,
        params.stored_filename ?? null,
        params.uploaded_file_size ?? null,
        authValue,
        params.scope_description,
        effectiveUserId,
        now,
        now,
      ]
    );
  } catch (err) {
    // Legacy pre-v4 SQLite fallback only when no user_id column exists and no owner was specified
    const msg = err instanceof Error ? err.message : String(err);
    if (adapter.type === 'sqlite' && effectiveUserId === null && /no column named user_id/i.test(msg)) {
      await db.run(
        `INSERT INTO audits (
          id, project_name, input_mode, target_url,
          original_filename, stored_filename, uploaded_file_size,
          authorization_confirmed, scope_description, status,
          created_at, updated_at
        ) VALUES (
          ?, ?, ?, ?,
          ?, ?, ?,
          ?, ?, 'created',
          ?, ?
        )`,
        [
          id,
          params.project_name,
          params.input_mode,
          params.target_url ?? null,
          params.original_filename ?? null,
          params.stored_filename ?? null,
          params.uploaded_file_size ?? null,
          authValue,
          params.scope_description,
          now,
          now,
        ]
      );
      effectiveUserId = null;
    } else {
      throw err;
    }
  }

  return {
    id,
    user_id: effectiveUserId,
    project_name: params.project_name,
    input_mode: params.input_mode,
    target_url: params.target_url ?? null,
    original_filename: params.original_filename ?? null,
    stored_filename: params.stored_filename ?? null,
    uploaded_file_size: params.uploaded_file_size != null ? Number(params.uploaded_file_size) : null,
    authorization_confirmed: Boolean(params.authorization_confirmed),
    scope_description: params.scope_description || '',
    status: 'created',
    created_at: now,
    updated_at: now,
  };
}

export async function getAuditById(id: string, db: IDatabaseClient = getDatabaseAdapter()): Promise<Audit | null> {
  const row = await db.get<Record<string, unknown>>('SELECT * FROM audits WHERE id = ?', [id]);

  if (!row) return null;

  return mapRowToAudit(row);
}

export async function getAllAudits(userId?: string): Promise<Audit[]> {
  const db = getDatabaseAdapter();
  const rows = userId
    ? await db.all<Record<string, unknown>>(
        'SELECT * FROM audits WHERE user_id = ? ORDER BY created_at DESC',
        [userId]
      )
    : await db.all<Record<string, unknown>>('SELECT * FROM audits ORDER BY created_at DESC');

  return rows.map(mapRowToAudit);
}

export async function updateAuditStatus(
  id: string,
  status: AuditStatus,
  client?: IDatabaseClient
): Promise<void> {
  const db = client ?? getDatabaseAdapter();
  const now = new Date().toISOString();
  const result = await db.run('UPDATE audits SET status = ?, updated_at = ? WHERE id = ?', [
    status,
    now,
    id,
  ]);
  if (result.changes === 0) {
    throw new Error(`Audit not found: ${id}`);
  }
}

export interface AuditListFilters {
  status?: string;
  search?: string;
  limit?: number;
  offset?: number;
}

/**
 * Parameterized, adapter-backed audit listing enforcing tenant ownership across
 * search, status filters, and pagination (compatible with SQLite and PostgreSQL).
 */
export async function listAuditsForTenant(
  scope: TenantScope,
  filters?: AuditListFilters
): Promise<Audit[]> {
  if (!scope.isAdmin && !scope.userId) {
    return [];
  }

  const db = getDatabaseAdapter();
  const conditions: string[] = [];
  const params: unknown[] = [];

  if (!scope.isAdmin) {
    conditions.push('user_id = ?');
    params.push(scope.userId);
  }

  if (filters?.status) {
    conditions.push('status = ?');
    params.push(filters.status);
  }

  if (filters?.search && filters.search.trim()) {
    const escaped = filters.search.trim().toLowerCase().replace(/[\\%_]/g, '\\$&');
    const pattern = `%${escaped}%`;
    conditions.push("(LOWER(project_name) LIKE ? ESCAPE '\\' OR LOWER(scope_description) LIKE ? ESCAPE '\\')");
    params.push(pattern, pattern);
  }

  const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
  const limit = Math.min(200, Math.max(1, Math.trunc(filters?.limit ?? 100)));
  const offset = Math.max(0, Math.trunc(filters?.offset ?? 0));

  const rows = await db.all<Record<string, unknown>>(
    `SELECT * FROM audits ${whereClause} ORDER BY created_at DESC LIMIT ? OFFSET ?`,
    [...params, limit, offset]
  );

  return rows.map(mapRowToAudit);
}

export async function countAuditsForTenant(
  scope: TenantScope,
  filters?: Pick<AuditListFilters, 'status' | 'search'>
): Promise<number> {
  if (!scope.isAdmin && !scope.userId) {
    return 0;
  }

  const db = getDatabaseAdapter();
  const conditions: string[] = [];
  const params: unknown[] = [];

  if (!scope.isAdmin) {
    conditions.push('user_id = ?');
    params.push(scope.userId);
  }

  if (filters?.status) {
    conditions.push('status = ?');
    params.push(filters.status);
  }

  if (filters?.search && filters.search.trim()) {
    const escaped = filters.search.trim().toLowerCase().replace(/[\\%_]/g, '\\$&');
    const pattern = `%${escaped}%`;
    conditions.push("(LOWER(project_name) LIKE ? ESCAPE '\\' OR LOWER(scope_description) LIKE ? ESCAPE '\\')");
    params.push(pattern, pattern);
  }

  const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
  const row = await db.get<{ count: number | string }>(
    `SELECT COUNT(*) as count FROM audits ${whereClause}`,
    params
  );

  return Number(row?.count || 0);
}

/**
 * Fetches a single audit only if the tenant owns it (or is an admin).
 */
export async function getAuditByIdForTenant(auditId: string, scope: TenantScope, client?: IDatabaseClient): Promise<Audit | null> {
  if (!scope.isAdmin && !scope.userId) {
    return null;
  }

  const db = client ?? getDatabaseAdapter();
  const row = scope.isAdmin
    ? await db.get<Record<string, unknown>>('SELECT * FROM audits WHERE id = ?', [auditId])
    : await db.get<Record<string, unknown>>('SELECT * FROM audits WHERE id = ? AND user_id = ?', [
        auditId,
        scope.userId,
      ]);

  return row ? mapRowToAudit(row) : null;
}

/**
 * Deletes an audit only if the tenant owns it (or is an admin).
 */
export async function deleteAuditForTenant(
  auditId: string,
  scope: TenantScope,
  client?: IDatabaseClient
): Promise<boolean> {
  if (!scope.isAdmin && !scope.userId) {
    return false;
  }

  const db = client ?? getDatabaseAdapter();
  const res = scope.isAdmin
    ? await db.run('DELETE FROM audits WHERE id = ?', [auditId])
    : await db.run('DELETE FROM audits WHERE id = ? AND user_id = ?', [auditId, scope.userId]);

  return res.changes > 0;
}

function mapRowToAudit(row: Record<string, unknown>): Audit {
  return {
    id: row.id as string,
    user_id: (row.user_id as string) || null,
    project_name: row.project_name as string,
    input_mode: row.input_mode as AuditInputMode,
    target_url: (row.target_url as string) || null,
    original_filename: (row.original_filename as string) || null,
    stored_filename: (row.stored_filename as string) || null,
    uploaded_file_size: row.uploaded_file_size != null ? Number(row.uploaded_file_size) : null,
    authorization_confirmed: Boolean(row.authorization_confirmed),
    scope_description: (row.scope_description as string) || '',
    status: row.status as Audit['status'],
    created_at: row.created_at as string,
    updated_at: row.updated_at as string,
  };
}
