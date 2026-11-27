// ============================================================
// SentinelAudit — Audit Service
// ============================================================

import { v4 as uuidv4 } from 'uuid';
import { getDb } from '../db/index.js';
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
}

export function createAudit(params: CreateAuditParams): Audit {
  const db = getDb();
  const id = uuidv4();
  const now = new Date().toISOString();

  const stmt = db.prepare(`
    INSERT INTO audits (
      id, project_name, input_mode, target_url,
      original_filename, stored_filename, uploaded_file_size,
      authorization_confirmed, scope_description, status,
      created_at, updated_at
    ) VALUES (
      ?, ?, ?, ?,
      ?, ?, ?,
      ?, ?, 'created',
      ?, ?
    )
  `);

  stmt.run(
    id,
    params.project_name,
    params.input_mode,
    params.target_url ?? null,
    params.original_filename ?? null,
    params.stored_filename ?? null,
    params.uploaded_file_size ?? null,
    params.authorization_confirmed ? 1 : 0,
    params.scope_description,
    now,
    now
  );

  return getAuditById(id)!;
}

export function getAuditById(id: string): Audit | null {
  const db = getDb();
  const row = db.prepare('SELECT * FROM audits WHERE id = ?').get(id) as Record<string, unknown> | undefined;

  if (!row) return null;

  return mapRowToAudit(row);
}

export function getAllAudits(): Audit[] {
  const db = getDb();
  const rows = db.prepare('SELECT * FROM audits ORDER BY created_at DESC').all() as Record<string, unknown>[];
  return rows.map(mapRowToAudit);
}

export function updateAuditStatus(id: string, status: AuditStatus): void {
  const db = getDb();
  const now = new Date().toISOString();
  const result = db.prepare('UPDATE audits SET status = ?, updated_at = ? WHERE id = ?').run(status, now, id);
  if (result.changes === 0) {
    throw new Error(`Audit not found: ${id}`);
  }
}

function mapRowToAudit(row: Record<string, unknown>): Audit {
  return {
    id: row.id as string,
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
