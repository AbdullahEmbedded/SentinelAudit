// ============================================================
// SentinelAudit — Static Security Scan Orchestrator
// ============================================================

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  AuditScan,
  ScanExecution,
  NormalizedFinding,
  VulnerabilitySeverity,
  ScannerExecutionResult,
} from '@sentinelaudit/contracts';
import { getDb } from '../../db/index.js';
import { config } from '../../config/index.js';
import { getAuditById, updateAuditStatus } from '../../services/audit.js';
import { getInspectionByAuditId } from '../../services/inspection.js';
import { scannerRegistry } from './registry.js';
import { FindingDeduplicator } from './deduplicator.js';
import { FindingNormalizer } from './normalizer.js';

export interface ScanOptions {
  timeoutMs?: number;
  networkAllowed?: boolean;
}

export class ScanOrchestrator {
  private activeScans = new Map<string, Promise<AuditScan>>();

  /**
   * Triggers a static security scan for an audit.
   * Prevents concurrent duplicate scan runs for the same audit.
   */
  public async runScan(auditId: string, options?: ScanOptions): Promise<AuditScan> {
    const existing = this.activeScans.get(auditId);
    if (existing) {
      return existing;
    }

    const p = this.executeScan(auditId, options).finally(() => {
      this.activeScans.delete(auditId);
    });

    this.activeScans.set(auditId, p);
    return p;
  }

  private async executeScan(auditId: string, options?: ScanOptions): Promise<AuditScan> {
    const audit = getAuditById(auditId);
    if (!audit) {
      throw new Error(`Audit not found: ${auditId}`);
    }

    if (audit.input_mode === 'url_only') {
      throw new Error('Static security scanning is unavailable for URL-only audits. Source code archive required.');
    }

    const inspection = getInspectionByAuditId(auditId);
    if (!inspection || inspection.inspection_status !== 'completed') {
      throw new Error('Cannot run security scan: Project structure inspection must be completed first.');
    }

    const db = getDb();
    const scanId = crypto.randomUUID();
    const now = new Date().toISOString();

    // 1. Initialize audit_scans record
    db.prepare(`
      INSERT INTO audit_scans (
        id, audit_id, scan_status, total_findings,
        critical_count, high_count, medium_count, low_count, info_count,
        scanners_run, scanners_failed, scanners_skipped,
        isolation_type, error_message, started_at, completed_at, created_at
      ) VALUES (
        ?, ?, 'scanning', 0,
        0, 0, 0, 0, 0,
        '[]', '[]', '[]',
        'windows_job_object', null, ?, null, ?
      )
    `).run(scanId, auditId, now, now);

    updateAuditStatus(auditId, 'scanning');

    const workspacePath = path.resolve(config.uploads.workspacesDir, auditId, 'source');
    const scratchPath = path.resolve(config.uploads.workspacesDir, auditId, 'scratch');

    const timeoutMs = options?.timeoutMs || 60000;
    const networkAllowed = options?.networkAllowed ?? false;

    const scannersRun: string[] = [];
    const scannersFailed: string[] = [];
    const scannersSkipped: string[] = [];
    const allFindings: NormalizedFinding[] = [];

    try {
      const applicableAdapters = scannerRegistry.getApplicable(inspection);

      for (const adapter of applicableAdapters) {
        const execId = crypto.randomUUID();
        const execStart = new Date().toISOString();

        db.prepare(`
          INSERT INTO scan_executions (
            id, scan_id, scanner_id, category,
            execution_status, duration_ms, findings_count,
            network_used, error_message, created_at
          ) VALUES (?, ?, ?, ?, 'running', 0, 0, 0, null, ?)
        `).run(execId, scanId, adapter.id, adapter.category, execStart);

        let result: ScannerExecutionResult;
        try {
          result = await adapter.scan({
            auditId,
            scanId,
            workspacePath,
            scratchPath,
            inspection,
            timeoutMs,
            networkAllowed,
          });
        } catch (err: unknown) {
          const rawMsg = err instanceof Error ? err.message : String(err);
          const sanitizedMsg = FindingNormalizer.sanitizeErrorMessage(rawMsg) || 'Scanner execution failed';
          result = {
            scannerId: adapter.id,
            status: 'failed',
            executionTimeMs: 0,
            rawFindingsCount: 0,
            findings: [],
            networkUsed: false,
            errorMessage: sanitizedMsg,
          };
        }

        const sanitizedExecError = FindingNormalizer.sanitizeErrorMessage(result.errorMessage);

        // Update scan_executions record
        db.prepare(`
          UPDATE scan_executions
          SET execution_status = ?,
              duration_ms = ?,
              findings_count = ?,
              network_used = ?,
              error_message = ?
          WHERE id = ?
        `).run(
          result.status,
          result.executionTimeMs,
          result.findings.length,
          result.networkUsed ? 1 : 0,
          sanitizedExecError,
          execId
        );

        if (result.status === 'completed') {
          scannersRun.push(adapter.id);
          allFindings.push(...result.findings);
        } else if (result.status === 'skipped') {
          scannersSkipped.push(adapter.id);
        } else {
          scannersFailed.push(adapter.id);
        }
      }

      // 2. Deduplicate findings deterministically
      const canonicalFindings = FindingDeduplicator.deduplicate(allFindings);

      // 3. Persist normalized findings in SQLite
      const insertFindingStmt = db.prepare(`
        INSERT INTO vulnerability_findings (
          id, audit_id, scan_id, scanner_id, rule_id,
          category, severity, title, description,
          file_path, line_number, end_line_number,
          cve_id, cwe_ids, evidence, recommendation,
          confidence, fingerprint, correlated_findings, created_at
        ) VALUES (
          ?, ?, ?, ?, ?,
          ?, ?, ?, ?,
          ?, ?, ?,
          ?, ?, ?, ?,
          ?, ?, ?, ?
        )
      `);

      const counts: Record<VulnerabilitySeverity, number> = {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0,
      };

      for (const finding of canonicalFindings) {
        counts[finding.severity] = (counts[finding.severity] || 0) + 1;

        insertFindingStmt.run(
          finding.id,
          finding.audit_id,
          finding.scan_id,
          finding.scanner_id,
          finding.rule_id,
          finding.category,
          finding.severity,
          finding.title,
          finding.description,
          finding.file_path,
          finding.line_number,
          finding.end_line_number,
          finding.cve_id,
          JSON.stringify(finding.cwe_ids),
          finding.evidence,
          finding.recommendation,
          finding.confidence,
          finding.fingerprint,
          JSON.stringify(finding.correlated_findings),
          finding.created_at
        );
      }

      const completedAt = new Date().toISOString();

      // 4. Update audit_scans completion record
      db.prepare(`
        UPDATE audit_scans
        SET scan_status = 'completed',
            total_findings = ?,
            critical_count = ?,
            high_count = ?,
            medium_count = ?,
            low_count = ?,
            info_count = ?,
            scanners_run = ?,
            scanners_failed = ?,
            scanners_skipped = ?,
            completed_at = ?
        WHERE id = ?
      `).run(
        canonicalFindings.length,
        counts.critical,
        counts.high,
        counts.medium,
        counts.low,
        counts.info,
        JSON.stringify(scannersRun),
        JSON.stringify(scannersFailed),
        JSON.stringify(scannersSkipped),
        completedAt,
        scanId
      );

      updateAuditStatus(auditId, 'scan_complete');

      return this.getScanById(scanId)!;
    } catch (err: unknown) {
      const rawErrMsg = err instanceof Error ? err.message : String(err);
      const sanitizedErrMsg = FindingNormalizer.sanitizeErrorMessage(rawErrMsg) || 'Scan execution failed';
      const failTime = new Date().toISOString();

      db.prepare(`
        UPDATE audit_scans
        SET scan_status = 'failed',
            error_message = ?,
            completed_at = ?
        WHERE id = ?
      `).run(sanitizedErrMsg, failTime, scanId);

      updateAuditStatus(auditId, 'failed');
      throw new Error(sanitizedErrMsg);
    }
  }

  public getScanById(scanId: string): AuditScan | null {
    const db = getDb();
    const row = db.prepare('SELECT * FROM audit_scans WHERE id = ?').get(scanId) as Record<string, unknown> | undefined;
    if (!row) return null;
    return this.mapRowToAuditScan(row);
  }

  public getLatestScanByAuditId(auditId: string): AuditScan | null {
    const db = getDb();
    const row = db
      .prepare('SELECT * FROM audit_scans WHERE audit_id = ? ORDER BY created_at DESC LIMIT 1')
      .get(auditId) as Record<string, unknown> | undefined;
    if (!row) return null;
    return this.mapRowToAuditScan(row);
  }

  public getFindingsByScanId(scanId: string): NormalizedFinding[] {
    const db = getDb();
    const rows = db.prepare('SELECT * FROM vulnerability_findings WHERE scan_id = ? ORDER BY line_number ASC').all(scanId) as Record<string, unknown>[];
    return rows.map((r) => this.mapRowToFinding(r));
  }

  public getFindingsByAuditId(auditId: string): NormalizedFinding[] {
    const db = getDb();
    const rows = db.prepare('SELECT * FROM vulnerability_findings WHERE audit_id = ? ORDER BY line_number ASC').all(auditId) as Record<string, unknown>[];
    return rows.map((r) => this.mapRowToFinding(r));
  }

  public getScanExecutions(scanId: string): ScanExecution[] {
    const db = getDb();
    const rows = db.prepare('SELECT * FROM scan_executions WHERE scan_id = ? ORDER BY created_at ASC').all(scanId) as Record<string, unknown>[];
    return rows.map((r) => ({
      id: r.id as string,
      scan_id: r.scan_id as string,
      scanner_id: r.scanner_id as string,
      category: r.category as ScanExecution['category'],
      execution_status: r.execution_status as ScanExecution['execution_status'],
      duration_ms: Number(r.duration_ms || 0),
      findings_count: Number(r.findings_count || 0),
      network_used: Boolean(r.network_used),
      error_message: (r.error_message as string) || null,
      created_at: r.created_at as string,
    }));
  }

  private mapRowToAuditScan(row: Record<string, unknown>): AuditScan {
    return {
      id: row.id as string,
      audit_id: row.audit_id as string,
      scan_status: row.scan_status as AuditScan['scan_status'],
      total_findings: Number(row.total_findings || 0),
      critical_count: Number(row.critical_count || 0),
      high_count: Number(row.high_count || 0),
      medium_count: Number(row.medium_count || 0),
      low_count: Number(row.low_count || 0),
      info_count: Number(row.info_count || 0),
      scanners_run: this.parseJsonArray<string>(row.scanners_run),
      scanners_failed: this.parseJsonArray<string>(row.scanners_failed),
      scanners_skipped: this.parseJsonArray<string>(row.scanners_skipped),
      isolation_type: (row.isolation_type as string) || 'windows_job_object',
      error_message: (row.error_message as string) || null,
      started_at: (row.started_at as string) || null,
      completed_at: (row.completed_at as string) || null,
      created_at: row.created_at as string,
    };
  }

  private mapRowToFinding(r: Record<string, unknown>): NormalizedFinding {
    return {
      id: r.id as string,
      audit_id: r.audit_id as string,
      scan_id: r.scan_id as string,
      scanner_id: r.scanner_id as string,
      rule_id: r.rule_id as string,
      category: r.category as NormalizedFinding['category'],
      severity: r.severity as NormalizedFinding['severity'],
      title: r.title as string,
      description: r.description as string,
      file_path: (r.file_path as string) || null,
      line_number: r.line_number != null ? Number(r.line_number) : null,
      end_line_number: r.end_line_number != null ? Number(r.end_line_number) : null,
      cve_id: (r.cve_id as string) || null,
      cwe_ids: this.parseJsonArray<string>(r.cwe_ids),
      evidence: (r.evidence as string) || null,
      recommendation: r.recommendation as string,
      confidence: (r.confidence as NormalizedFinding['confidence']) || 'medium',
      fingerprint: r.fingerprint as string,
      correlated_findings: this.parseJsonArray(r.correlated_findings),
      created_at: r.created_at as string,
    };
  }

  private parseJsonArray<T>(val: unknown): T[] {
    if (typeof val === 'string') {
      try {
        return JSON.parse(val);
      } catch {
        return [];
      }
    }
    if (Array.isArray(val)) return val as T[];
    return [];
  }
}

// Global orchestrator singleton
export const scanOrchestrator = new ScanOrchestrator();
