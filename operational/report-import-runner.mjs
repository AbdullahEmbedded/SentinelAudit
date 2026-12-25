// report-import-runner.mjs — Phase C6 owner-only wrapper around reviewed offline/imports.mjs.
// Validates strictly with imports.mjs (rejected -> 400), then enriches normalized findings[]
// with real source-derived rule IDs, titles, file:line locations, package/version metadata,
// CWE/CVE references, redacted evidence, and remediation across all 6 formats.
// Never exposes raw Gitleaks Secret or Match values. Always labels unverified: true.
import path from 'node:path';
import { assertCapability } from './capabilities.mjs';
import { importReport } from '../release/apps/api/dist/services/offline/imports.mjs';
import { redactSecrets } from './input-validation.mjs';

export const ALLOWED_REPORT_FORMATS = Object.freeze([
  'sarif', 'trivy', 'opengrep', 'zap', 'gitleaks', 'cyclonedx',
]);

export const MAX_REPORT_BYTES = 128 * 1024; // 128 KiB (matches Neon sa_files cap)

function safeBase(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  return s.replace(/\\/g, '/').replace(/^\/+/, '').slice(0, 140);
}

function normSev(raw, fallback = 'info') {
  const s = String(raw || '').trim().toLowerCase();
  if (s === 'critical') return 'critical';
  if (s === 'high' || s === 'error' || s === '3') return 'high';
  if (s === 'medium' || s === 'moderate' || s === 'warning' || s === 'warn' || s === '2') return 'medium';
  if (s === 'low' || s === '1') return 'low';
  if (s === 'info' || s === 'informational' || s === 'note' || s === 'none' || s === 'negligible' || s === '0') return 'info';
  return fallback;
}

function extractDetailedFindings(format, doc, ruleRemedy) {
  const out = [];
  const push = (item) => {
    if (out.length >= 128) return;
    out.push({
      ruleId: String(item.ruleId || `SA-IMPORT-${format.toUpperCase()}`).slice(0, 80),
      title: redactSecrets(String(item.title || `${format.toUpperCase()} imported finding`)).text.slice(0, 240),
      severity: normSev(item.severity, 'info'),
      state: 'flagged',
      evidence: redactSecrets(String(item.evidence || '')).text.slice(0, 360),
      remediation: redactSecrets(String(item.remediation || ruleRemedy || 'Verify independently against the originating tool.')).text.slice(0, 500),
      origin: 'imported_external_report',
      unverified: true,
    });
  };

  if (format === 'sarif' && Array.isArray(doc?.runs)) {
    for (const run of doc.runs) {
      const toolName = String(run?.tool?.driver?.name || 'SARIF Tool').slice(0, 60);
      const results = Array.isArray(run?.results) ? run.results : [];
      for (const r of results) {
        if (!r || typeof r !== 'object') continue;
        if (r.kind && r.kind !== 'fail') continue;
        if ((Array.isArray(r.suppressions) && r.suppressions.length > 0) || r.baselineState === 'absent') continue;
        const loc = r?.locations?.[0]?.physicalLocation;
        const uri = safeBase(loc?.artifactLocation?.uri);
        const line = Number.isInteger(loc?.region?.startLine) ? `:${loc.region.startLine}` : '';
        const msg = String(r?.message?.text || r?.message?.id || '').trim();
        push({
          ruleId: r.ruleId || 'SARIF-RULE',
          title: msg ? `${toolName}: ${msg}` : `${toolName}: ${r.ruleId || 'rule finding'}`,
          severity: r.level,
          evidence: uri ? `${uri}${line} (source: ${toolName}, unverified)` : `Source: ${toolName} (unverified)`,
          remediation: ruleRemedy,
        });
      }
    }
  } else if (format === 'trivy' && Array.isArray(doc?.Results)) {
    for (const target of doc.Results) {
      const tgt = safeBase(target?.Target);
      for (const v of (Array.isArray(target?.Vulnerabilities) ? target.Vulnerabilities : [])) {
        const pkg = v?.PkgName ? `${v.PkgName}@${v.InstalledVersion || '?'}` : '';
        const fix = v?.FixedVersion ? `Fixed in ${v.FixedVersion}. ` : '';
        push({
          ruleId: v?.VulnerabilityID || 'TRIVY-VULN',
          title: v?.Title || `${v?.VulnerabilityID || 'Advisory'} in ${pkg || tgt}`,
          severity: v?.Severity,
          evidence: [tgt, pkg].filter(Boolean).join(' — '),
          remediation: `${fix}${v?.Description ? String(v.Description).slice(0, 220) : ruleRemedy}`,
        });
      }
      for (const m of (Array.isArray(target?.Misconfigurations) ? target.Misconfigurations : [])) {
        if (m?.Status && String(m.Status).toUpperCase() !== 'FAIL') continue;
        const line = Number.isInteger(m?.CauseMetadata?.StartLine) ? `:${m.CauseMetadata.StartLine}` : '';
        push({
          ruleId: m?.ID || 'TRIVY-MISCONFIG',
          title: m?.Title || m?.ID || 'Misconfiguration',
          severity: m?.Severity,
          evidence: `${tgt}${line}${m?.Message ? ` — ${m.Message}` : ''}`,
          remediation: m?.Resolution || ruleRemedy,
        });
      }
      for (const s of (Array.isArray(target?.Secrets) ? target.Secrets : [])) {
        push({
          ruleId: s?.RuleID || 'TRIVY-SECRET',
          title: s?.Title || `Potential secret (${s?.RuleID || 'rule'})`,
          severity: s?.Severity || 'info',
          evidence: `${tgt}${s?.StartLine ? `:${s.StartLine}` : ''} (secret value redacted)`,
          remediation: 'Rotate or revoke the exposed credential immediately.',
        });
      }
    }
  } else if (format === 'opengrep' && Array.isArray(doc?.results)) {
    for (const r of doc.results) {
      if (r?.extra?.is_ignored) continue;
      const fp = safeBase(r?.path);
      const line = Number.isInteger(r?.start?.line) ? `:${r.start.line}` : '';
      const cwe = Array.isArray(r?.extra?.metadata?.cwe) ? r.extra.metadata.cwe.join(', ') : '';
      push({
        ruleId: r?.check_id || 'OPENGREP-RULE',
        title: r?.extra?.message || r?.check_id || 'Static pattern finding',
        severity: r?.extra?.severity,
        evidence: `${fp}${line}${cwe ? ` [${cwe}]` : ''} (code redacted)`,
        remediation: r?.extra?.fix || ruleRemedy,
      });
    }
  } else if (format === 'zap' && Array.isArray(doc?.site)) {
    for (const site of doc.site) {
      const host = String(site?.['@name'] || '').slice(0, 100);
      for (const a of (Array.isArray(site?.alerts) ? site.alerts : [])) {
        const inst = Array.isArray(a?.instances) ? a.instances[0] : null;
        const uri = inst?.uri ? String(inst.uri).slice(0, 120) : host;
        const method = inst?.method ? `${inst.method} ` : '';
        const refs = [a?.cweid ? `CWE-${a.cweid}` : '', a?.wascid ? `WASC-${a.wascid}` : ''].filter(Boolean).join(', ');
        push({
          ruleId: a?.pluginid ? `ZAP-${a.pluginid}` : 'ZAP-ALERT',
          title: a?.alert || 'OWASP ZAP Alert',
          severity: a?.riskcode,
          evidence: `${method}${uri}${refs ? ` [${refs}]` : ''} (unverified)`,
          remediation: a?.solution || ruleRemedy,
        });
      }
    }
  } else if (format === 'gitleaks' && Array.isArray(doc)) {
    for (const f of doc) {
      if (!f || typeof f !== 'object') continue;
      const file = safeBase(f?.File);
      const line = Number.isInteger(f?.StartLine) && f.StartLine > 0 ? `:${f.StartLine}` : '';
      const desc = String(f?.Description || '').trim();
      push({
        ruleId: f?.RuleID || 'gitleaks-secret',
        title: desc ? `${desc} (${f?.RuleID || 'rule'})` : `Imported secret finding (${f?.RuleID || 'rule'})`,
        severity: 'info', // Source provides no severity; documented unknown->info estimate (unverified import)
        evidence: `${file}${line} (secret value redacted; source severity not provided)`,
        remediation: 'Verify privately, rotate/revoke any real credential immediately, and store in managed secret storage.',
      });
    }
  } else if (format === 'cyclonedx' && Array.isArray(doc?.vulnerabilities)) {
    const compMap = new Map();
    for (const c of (Array.isArray(doc?.components) ? doc.components : [])) {
      if (c?.['bom-ref']) compMap.set(c['bom-ref'], `${c.name || 'component'}${c.version ? `@${c.version}` : ''}`);
    }
    for (const v of doc.vulnerabilities) {
      const rating = Array.isArray(v?.ratings) && v.ratings.length === 1 ? v.ratings[0] : null;
      const affects = Array.isArray(v?.affects)
        ? v.affects.map((a) => compMap.get(a?.ref) || String(a?.ref || '')).filter(Boolean).join(', ')
        : '';
      const cwes = Array.isArray(v?.cwes) ? v.cwes.map((c) => `CWE-${c}`).join(', ') : '';
      push({
        ruleId: v?.id || 'CYCLONEDX-VULN',
        title: v?.description ? `${v.id}: ${String(v.description).slice(0, 120)}` : `Advisory ${v?.id || 'record'}`,
        severity: rating?.severity,
        evidence: [affects, rating?.score ? `CVSS ${rating.score}` : '', cwes].filter(Boolean).join(' — ') || 'Source SBOM advisory',
        remediation: v?.recommendation || ruleRemedy,
      });
    }
  }

  return out;
}

export function runReportImport({ format, text, env = process.env, isOwner = false, isAuthenticated = isOwner === true }) {
  assertCapability('import_reports', env, { isOwner, isAuthenticated });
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
  let parsed;
  try {
    parsed = JSON.parse(text);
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
  const detailed = extractDetailedFindings(format, parsed, rule?.remedy);
  const findings = detailed.length > 0
    ? detailed
    : (Array.isArray(raw?.records) ? raw.records : []).map((rec) => ({
        ruleId: rule?.id ?? `SA-IMPORT-${format.toUpperCase()}`,
        title: `${format.toUpperCase()} ${rec.kind ?? 'record'} #${rec.ordinal}`,
        severity: normSev(rec.severity, 'info'),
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
