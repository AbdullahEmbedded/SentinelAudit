// report-import-runner.mjs â€” Phase C6 owner-only wrapper around reviewed offline/imports.mjs.
// Supports SARIF, Trivy, Opengrep, OWASP ZAP, Gitleaks, and CycloneDX JSON reports.
// Strictly labels every output as origin: 'imported_external_report', unverified: true, syntheticDemo: false.
import { assertCapability } from './capabilities.mjs';
import { importReport } from '../release/apps/api/dist/services/offline/imports.mjs';

export const ALLOWED_REPORT_FORMATS = Object.freeze([
  'sarif', 'trivy', 'opengrep', 'zap', 'gitleaks', 'cyclonedx',
]);

export const MAX_REPORT_BYTES = 128 * 1024; // 128 KiB (matches Neon sa_files cap)

export function runReportImport({ format, text, env = process.env, isOwner = false }) {
  assertCapability('import_reports', env, { isOwner });
  if (!ALLOWED_REPORT_FORMATS.includes(format)) {
    const err = new Error(`Unsupported report format: ${String(format)}`);
    err.statusCode = 400;
    throw err;
  }
  if (typeof text !== 'string' || text.length === 0 || text.includes('\0')) {
    const err = new Error('Report text must be a non-empty string without null bytes');
    err.statusCode = 400;
    throw err;
  }
  const bytes = Buffer.byteLength(text, 'utf8');
  if (bytes > MAX_REPORT_BYTES) {
    const err = new Error(`Report exceeds limit (${bytes} > ${MAX_REPORT_BYTES} bytes)`);
    err.statusCode = 413;
    throw err;
  }
  try {
    JSON.parse(text);
  } catch {
    const err = new Error('Invalid JSON report payload');
    err.statusCode = 400;
    throw err;
  }
  const raw = importReport(format, text);
  if (raw?.rejected === true) {
    const err = new Error(`External ${format} report structure was rejected`);
    err.statusCode = 400;
    throw err;
  }
  const rule = Array.isArray(raw?.rules) ? raw.rules[0] : null;
  const records = Array.isArray(raw?.records) ? raw.records : [];
  const findings = records.map((rec) => ({
    ruleId: rule?.id ?? `SA-IMPORT-${format.toUpperCase()}`,
    title: `${format.toUpperCase()} ${rec.kind ?? 'record'} #${rec.ordinal}`,
    severity: rec.severity && rec.severity !== 'unknown' ? rec.severity : 'info',
    state: 'flagged',
    evidence: `Record #${rec.ordinal} (${rec.kind ?? 'record'}) from unverified external ${format} report`,
    remediation: rule?.remedy ?? 'Verify the finding independently against the originating tool.',
    origin: 'imported_external_report',
    unverified: true,
  }));
  return {
    capability: 'import_reports',
    format,
    origin: 'imported_external_report',
    unverified: true,
    syntheticDemo: false,
    inputBytes: bytes,
    importedAt: new Date().toISOString(),
    flaggedCount: findings.length,
    gapCount: rule?.gaps ?? 0,
    findings,
    raw,
  };
}
