// ============================================================
// SentinelAudit — Scan Service Facade
// ============================================================

import type { AuditScan, NormalizedFinding, ScanExecution } from '@sentinelaudit/contracts';
import { scanOrchestrator, type ScanOptions } from '../modules/scanners/orchestrator.js';

export async function runSecurityScan(auditId: string, options?: ScanOptions): Promise<AuditScan> {
  return scanOrchestrator.runScan(auditId, options);
}

export function getLatestScan(auditId: string): AuditScan | null {
  return scanOrchestrator.getLatestScanByAuditId(auditId);
}

export function getScanById(scanId: string): AuditScan | null {
  return scanOrchestrator.getScanById(scanId);
}

export function getAuditFindings(auditId: string): NormalizedFinding[] {
  return scanOrchestrator.getFindingsByAuditId(auditId);
}

export function getScanFindings(scanId: string): NormalizedFinding[] {
  return scanOrchestrator.getFindingsByScanId(scanId);
}

export function getExecutionsForScan(scanId: string): ScanExecution[] {
  return scanOrchestrator.getScanExecutions(scanId);
}
