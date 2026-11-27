// ============================================================
// SentinelAudit — Project Inspection Service
// ============================================================

import { v4 as uuidv4 } from 'uuid';
import path from 'node:path';
import fs from 'node:fs';
import { getDb } from '../db/index.js';
import { config } from '../config/index.js';
import { getAuditById } from './audit.js';
import { SecureArchiveExtractor } from '../modules/archive-inspection/extractor.js';
import { ProjectInventoryBuilder } from '../modules/project-inventory/inventory-builder.js';
import type { ProjectInspection } from '@sentinelaudit/contracts';

/** Map of in-flight inspection promises */
const activePromises = new Map<string, Promise<ProjectInspection>>();

/**
 * Checks if an inspection is currently actively running for the given audit.
 */
export function isInspectionActive(auditId: string): boolean {
  return activePromises.has(auditId);
}

/**
 * Retrieves the inspection record for a given audit ID.
 */
export function getInspectionByAuditId(auditId: string): ProjectInspection | null {
  const db = getDb();
  const row = db
    .prepare('SELECT * FROM audit_inspections WHERE audit_id = ? ORDER BY created_at DESC LIMIT 1')
    .get(auditId) as Record<string, unknown> | undefined;

  if (!row) return null;
  return mapRowToInspection(row);
}

/**
 * Creates or resets a pending inspection record in the database.
 */
export function createPendingInspection(auditId: string): ProjectInspection {
  const db = getDb();
  const id = uuidv4();
  const now = new Date().toISOString();

  // Remove existing inspection for this audit if any
  db.prepare('DELETE FROM audit_inspections WHERE audit_id = ?').run(auditId);

  const stmt = db.prepare(`
    INSERT INTO audit_inspections (
      id, audit_id, inspection_status, project_root_count,
      total_files, total_directories, total_uncompressed_bytes,
      total_extracted_bytes, detected_languages, detected_frameworks,
      detected_components, detected_technologies, dependency_manifests,
      lockfiles, configuration_files, api_specifications,
      skipped_entries, error_code, error_message,
      started_at, completed_at, created_at
    ) VALUES (
      ?, ?, 'pending', 0,
      0, 0, 0,
      0, '[]', '[]',
      '[]', '[]', '[]',
      '[]', '[]', '[]',
      '[]', null, null,
      null, null, ?
    )
  `);

  stmt.run(id, auditId, now);
  return getInspectionByAuditId(auditId)!;
}

/**
 * Executes secure archive extraction and technology detection for an audit.
 * Re-uses in-flight promise if an inspection is already actively executing for this audit.
 */
export function runInspection(auditId: string): Promise<ProjectInspection> {
  const existing = activePromises.get(auditId);
  if (existing) {
    return existing;
  }

  const p = executeInspection(auditId).finally(() => {
    activePromises.delete(auditId);
  });

  activePromises.set(auditId, p);
  return p;
}

async function executeInspection(auditId: string): Promise<ProjectInspection> {
  const audit = getAuditById(auditId);
  if (!audit) {
    throw new Error('Audit not found.');
  }

  // URL-only audits do not have an archive to inspect
  if (audit.input_mode === 'url_only' || !audit.stored_filename) {
    throw new Error('Cannot inspect audit: No source code archive was uploaded for this audit.');
  }

  const db = getDb();
  let inspection = getInspectionByAuditId(auditId);
  if (!inspection) {
    inspection = createPendingInspection(auditId);
  }

  const startTime = new Date().toISOString();
  db.prepare(`
    UPDATE audit_inspections
    SET inspection_status = 'inspecting',
        started_at = ?,
        error_code = null,
        error_message = null
    WHERE id = ?
  `).run(startTime, inspection.id);

  const archivePath = path.resolve(config.uploads.dir, audit.stored_filename);

  try {
    // 1. Safe extraction
    const extractor = new SecureArchiveExtractor(auditId, archivePath);
    const extractionResult = await extractor.extract();

    if (!extractionResult.success) {
      const failTime = new Date().toISOString();
      db.prepare(`
        UPDATE audit_inspections
        SET inspection_status = 'failed',
            error_code = ?,
            error_message = ?,
            completed_at = ?
        WHERE id = ?
      `).run(
        extractionResult.errorCode || 'EXTRACTION_FAILED',
        extractionResult.errorMessage || 'Archive extraction failed.',
        failTime,
        inspection.id
      );

      return getInspectionByAuditId(auditId)!;
    }

    // 2. Build Technology & Structure Inventory
    const builder = new ProjectInventoryBuilder();
    const inventory = builder.build({
      auditId,
      inspectionId: inspection.id,
      workspaceDir: extractionResult.workspacePath,
      totalFiles: extractionResult.totalFiles,
      totalDirectories: extractionResult.totalDirectories,
      totalUncompressedBytes: extractionResult.totalUncompressedBytes,
      totalExtractedBytes: extractionResult.totalExtractedBytes,
      skippedEntries: extractionResult.skippedEntries,
    });

    const completionTime = new Date().toISOString();

    // 3. Save completed results to SQLite
    db.prepare(`
      UPDATE audit_inspections
      SET inspection_status = 'completed',
          project_root_count = ?,
          total_files = ?,
          total_directories = ?,
          total_uncompressed_bytes = ?,
          total_extracted_bytes = ?,
          detected_languages = ?,
          detected_frameworks = ?,
          detected_components = ?,
          detected_technologies = ?,
          dependency_manifests = ?,
          lockfiles = ?,
          configuration_files = ?,
          api_specifications = ?,
          skipped_entries = ?,
          completed_at = ?
      WHERE id = ?
    `).run(
      inventory.project_root_count,
      inventory.total_files,
      inventory.total_directories,
      inventory.total_uncompressed_bytes,
      inventory.total_extracted_bytes,
      JSON.stringify(inventory.detected_languages),
      JSON.stringify(inventory.detected_frameworks),
      JSON.stringify(inventory.detected_components),
      JSON.stringify(inventory.detected_technologies),
      JSON.stringify(inventory.dependency_manifests),
      JSON.stringify(inventory.lockfiles),
      JSON.stringify(inventory.configuration_files),
      JSON.stringify(inventory.api_specifications),
      JSON.stringify(inventory.skipped_entries),
      completionTime,
      inspection.id
    );

    return getInspectionByAuditId(auditId)!;
  } catch (err) {
    const failTime = new Date().toISOString();
    const errMsg = err instanceof Error ? err.message : 'Unknown inspection error';

    db.prepare(`
      UPDATE audit_inspections
      SET inspection_status = 'failed',
          error_code = 'UNHANDLED_ERROR',
          error_message = ?,
          completed_at = ?
      WHERE id = ?
    `).run(errMsg, failTime, inspection.id);

    return getInspectionByAuditId(auditId)!;
  }
}

/**
 * Triggers asynchronous background inspection for an audit without blocking HTTP response.
 */
export function queueInspection(auditId: string): void {
  setImmediate(() => {
    runInspection(auditId).catch((err) => {
      console.error(`[SentinelAudit] Background inspection error for ${auditId}:`, err);
    });
  });
}

function mapRowToInspection(row: Record<string, unknown>): ProjectInspection {
  return {
    id: row.id as string,
    audit_id: row.audit_id as string,
    inspection_status: row.inspection_status as ProjectInspection['inspection_status'],
    project_root_count: Number(row.project_root_count || 0),
    total_files: Number(row.total_files || 0),
    total_directories: Number(row.total_directories || 0),
    total_uncompressed_bytes: Number(row.total_uncompressed_bytes || 0),
    total_extracted_bytes: Number(row.total_extracted_bytes || 0),
    detected_languages: parseJsonArray<string>(row.detected_languages),
    detected_frameworks: parseJsonArray<string>(row.detected_frameworks),
    detected_components: parseJsonArray(row.detected_components),
    detected_technologies: parseJsonArray(row.detected_technologies),
    dependency_manifests: parseJsonArray<string>(row.dependency_manifests),
    lockfiles: parseJsonArray<string>(row.lockfiles),
    configuration_files: parseJsonArray<string>(row.configuration_files),
    api_specifications: parseJsonArray<string>(row.api_specifications),
    skipped_entries: parseJsonArray<string>(row.skipped_entries),
    error_code: (row.error_code as string) || null,
    error_message: (row.error_message as string) || null,
    started_at: (row.started_at as string) || null,
    completed_at: (row.completed_at as string) || null,
    created_at: row.created_at as string,
  };
}

function parseJsonArray<T>(val: unknown): T[] {
  if (typeof val === 'string') {
    try {
      return JSON.parse(val) as T[];
    } catch {
      return [];
    }
  }
  return Array.isArray(val) ? val : [];
}
