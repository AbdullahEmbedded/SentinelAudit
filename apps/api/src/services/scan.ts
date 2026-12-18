import type { IDatabaseClient } from '../db/index.js';
// ============================================================
// SentinelAudit — Scan Service Facade
// ============================================================

import type { AuditScan, NormalizedFinding, ScanExecution } from '@sentinelaudit/contracts';
import { scanOrchestrator, type ScanOptions } from '../modules/scanners/orchestrator.js';

export async function runSecurityScan(auditId: string, options?: ScanOptions): Promise<AuditScan> {
  return scanOrchestrator.runScan(auditId, options);
}

export async function queueSecurityScan(auditId: string, userId?: string | null): Promise<{ scanId: string; jobId: string }> {
  return scanOrchestrator.queueScan(auditId, userId);
}

export async function getLatestScan(auditId: string, client?: IDatabaseClient): Promise<AuditScan | null> {
  return scanOrchestrator.getLatestScanByAuditId(auditId, client);
}

export async function getScanById(scanId: string): Promise<AuditScan | null> {
  return scanOrchestrator.getScanById(scanId);
}

export async function getAuditFindings(auditId: string, client?: IDatabaseClient): Promise<NormalizedFinding[]> {
  return scanOrchestrator.getFindingsByAuditId(auditId, client);
}

export async function getScanFindings(scanId: string): Promise<NormalizedFinding[]> {
  return scanOrchestrator.getFindingsByScanId(scanId);
}

export async function getExecutionsForScan(scanId: string): Promise<ScanExecution[]> {
  return scanOrchestrator.getScanExecutions(scanId);
}
