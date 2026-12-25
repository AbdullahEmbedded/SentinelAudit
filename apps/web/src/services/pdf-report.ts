// pdf-report.ts — Zero-dependency, genuine selectable-text PDF 1.4 report generator.
// Fixes critical report integrity bug: combined reports now compute an INDEPENDENT deterministic
// SHA-256 over the full canonical combined payload (never truncating or reusing valid[0]'s hash!).
// SentinelAudit brand palette ONLY: Black (#090D16), Deep Navy (#0C2037), Brand Blue (#2563EB/#0EA5E9), White (#FFFFFF).
import type { UnifiedReport, UnifiedFinding } from './operational-api';

const PAGE_W = 612;
const PAGE_H = 792;
const MARGIN = 44;
const CONTENT_W = PAGE_W - MARGIN * 2;
const BOTTOM_Y = 58;

// Brand palette (RGB 0..1)
const C_BLACK = '0.035 0.051 0.086'; // #090D16
const C_NAVY  = '0.047 0.125 0.216'; // #0C2037
const C_BLUE  = '0.145 0.388 0.922'; // #2563EB
const C_ICE   = '0.910 0.949 0.980'; // #E8F2FA
const C_WHITE = '1 1 1';             // #FFFFFF
const C_SLATE = '0.32 0.38 0.48';
const C_LINE  = '0.80 0.86 0.93';

const SCANNER_DISPLAY: Record<string, string> = {
  static_dockerfile: 'Dockerfile Security',
  static_deps: 'Dependency Manifest Analysis',
  static_openapi: 'OpenAPI Security',
  static_config: 'Application Configuration',
  native_secrets: 'Native Secret Pattern Scanner',
  native_secret_scanner: 'Native Secret Pattern Scanner',
  native_static_analysis: 'Native Static Analysis',
  local_privacy_inspection: 'Local Privacy Inspection (Pre-Upload)',
  import_reports: 'External Report Import (Unverified)',
  live_http_tls: 'Passive HTTP/TLS Analysis',
  passive_http_tls: 'Passive HTTP/TLS Analysis',
  docker_gitleaks: 'Gitleaks Secret Detection (Docker)',
  worker_gitleaks: 'Gitleaks Secret Detection (Docker)',
  local_worker_gitleaks: 'Gitleaks Secret Detection (Docker)',
  docker_trivy: 'Trivy Configuration — IaC (Docker)',
  docker_trivy_config: 'Trivy Configuration — IaC (Docker)',
  trivy_config: 'Trivy Configuration — IaC (Docker)',
  local_worker_trivy_config: 'Trivy Configuration — IaC (Docker)',
  docker_semgrep: 'Semgrep SAST (Docker)',
  'docker_osv-scanner': 'OSV-Scanner (Docker)',
  gitleaks: 'Gitleaks Secret Detection (Docker)',
  trivy: 'Trivy Configuration — IaC (Docker)',
};

export function friendlyScannerName(id: string): string {
  return SCANNER_DISPLAY[id] || String(id || 'Security Analyzer');
}

/**
 * Conservative cross-scanner overlap estimator.
 * Never drops findings or loses scanner provenance; only counts two findings from
 * DIFFERENT origins as the same unique issue when both share the exact same normalized
 * file:line location AND broad risk category. Unrelated findings are never merged.
 */
export function countUniqueIssues(findings: UnifiedFinding[]): { rawCount: number; uniqueCount: number; overlapCount: number } {
  const originsByKey = new Map<string, Set<string>>();
  const categorize = (f: UnifiedFinding): string => {
    const t = `${f.ruleId || ''} ${f.title || ''}`.toLowerCase();
    if (/\b(?:secret|token|pat|api[-_\s]?key|private[-_\s]?key|credential|password)\b|\bsa-sec-|\bgithub-pat\b/.test(t)) return 'secret';
    if (/\b(?:latest|unpinned|mutable tag|ds001|sa-df-01)\b/.test(t)) return 'unpinned_image';
    if (/\b(?:root user|non-root|ds002|sa-df-02)\b/.test(t)) return 'root_user';
    if (/\b(?:healthcheck|ds026)\b/.test(t)) return 'healthcheck';
    return `rule:${String(f.ruleId || f.title || '').toLowerCase()}`;
  };
  let overlapCount = 0;
  for (let i = 0; i < findings.length; i++) {
    const f = findings[i];
    const loc = String(f.location || '').replace(/\\/g, '/').trim().toLowerCase();
    const origin = String(f.origin || '').trim().toLowerCase();
    // Strictly require exact file:line location AND a DIFFERENT origin before counting overlap
    if (loc && /:\d+$/.test(loc) && origin) {
      const key = `${loc}|${categorize(f)}`;
      const seenOrigins = originsByKey.get(key);
      if (!seenOrigins) {
        originsByKey.set(key, new Set([origin]));
      } else if (!seenOrigins.has(origin)) {
        seenOrigins.add(origin);
        overlapCount += 1;
      }
    }
  }
  const rawCount = findings.length;
  return { rawCount, uniqueCount: rawCount - overlapCount, overlapCount };
}

// Pure-JS synchronous SHA-256 (FIPS 180-4) — zero deps, identical in browser & Node.js.
const K256 = new Uint32Array([
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
]);

export function sha256Hex(input: string): string {
  const utf8 = new TextEncoder().encode(input);
  const bitLen = utf8.length * 8;
  const padLen = ((utf8.length + 9 + 63) & ~63);
  const buf = new Uint8Array(padLen);
  buf.set(utf8);
  buf[utf8.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(padLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  const ror = (x: number, n: number) => (x >>> n) | (x << (32 - n));

  for (let i = 0; i < padLen; i += 64) {
    for (let j = 0; j < 16; j++) w[j] = view.getUint32(i + j * 4, false);
    for (let j = 16; j < 64; j++) {
      const s0 = ror(w[j - 15], 7) ^ ror(w[j - 15], 18) ^ (w[j - 15] >>> 3);
      const s1 = ror(w[j - 2], 17) ^ ror(w[j - 2], 19) ^ (w[j - 2] >>> 10);
      w[j] = (w[j - 16] + s0 + w[j - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let j = 0; j < 64; j++) {
      const S1 = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + K256[j] + w[j]) >>> 0;
      const S0 = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0; d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7].map((x) => x.toString(16).padStart(8, '0')).join('');
}

function sanitizePdfText(raw: string): string {
  return String(raw ?? '')
    .replace(/[\u2013\u2014]/g, '-')
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/\u2026/g, '...')
    .replace(/\u00B7/g, '|')
    .replace(/[^\x20-\x7E]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function escPdf(raw: string): string {
  return sanitizePdfText(raw).replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');
}

function wrapText(raw: string, maxChars: number): string[] {
  const clean = sanitizePdfText(raw);
  if (!clean) return [];
  const words = clean.split(' ');
  const lines: string[] = [];
  let line = '';
  for (const w of words) {
    if (w.length > maxChars) {
      if (line) { lines.push(line); line = ''; }
      for (let i = 0; i < w.length; i += maxChars) lines.push(w.slice(i, i + maxChars));
      continue;
    }
    const next = line ? `${line} ${w}` : w;
    if (next.length > maxChars) {
      if (line) lines.push(line);
      line = w;
    } else line = next;
  }
  if (line) lines.push(line);
  return lines;
}

export type PdfCoverageRow = {
  scanner: string;
  status: string;
  detail: string;
};

export type PdfExportOptions = {
  title?: string;
  targetName?: string;
  scannerVersion?: string;
  reportId?: string;
  scopeLabel?: string;
  extraLimitations?: string[];
  coverageRows?: PdfCoverageRow[];
};

export type ReportIntegrityInfo = {
  reportId: string;
  isCombined: boolean;
  integritySha256: string;
  includedScanCount: number;
};

type CombinedSummary = {
  reportId: string;
  isCombined: boolean;
  title: string;
  generatedAt: string;
  provenanceList: string[];
  integritySha256: string;
  targetName: string;
  scannerName: string;
  includedScans: Array<{ scanner: string; generatedAt: string; hashPrefix: string; findingCount: number }>;
  summary: { total: number; critical: number; high: number; medium: number; low: number; info: number };
  findings: UnifiedFinding[];
  limitations: string[];
  coverageRows: PdfCoverageRow[];
  hasUnverified: boolean;
  hasSynthetic: boolean;
};

export function computeCanonicalReportIntegrity(reports: UnifiedReport | UnifiedReport[]): ReportIntegrityInfo {
  const valid = (Array.isArray(reports) ? reports : [reports]).filter(Boolean).slice(0, 50);
  const isCombined = valid.length > 1;
  const canonical = isCombined
    ? {
        schema: 'sentinelaudit.combined-report.v2',
        type: 'combined',
        includedScans: valid.map((r) => ({
          capability: r.capability,
          origin: r.origin,
          generatedAt: r.generatedAt,
          integritySha256: r.integritySha256 || '',
          findingCount: Array.isArray(r.findings) ? r.findings.length : 0,
        })),
        findings: valid.flatMap((r) =>
          (r.findings || []).slice(0, 500).map((f) => ({
            ruleId: f.ruleId,
            severity: f.severity,
            title: f.title,
            evidence: f.evidence,
            origin: f.origin,
          }))
        ).slice(0, 500),
      }
    : {
        schema: 'sentinelaudit.individual-report.v2',
        type: 'individual',
        capability: valid[0]?.capability || 'unknown',
        origin: valid[0]?.origin || 'unknown',
        generatedAt: valid[0]?.generatedAt || '',
        sourceHash: valid[0]?.integritySha256 || '',
        findings: (valid[0]?.findings || []).slice(0, 500).map((f) => ({
          ruleId: f.ruleId,
          severity: f.severity,
          title: f.title,
          evidence: f.evidence,
          origin: f.origin,
        })),
      };
  const integritySha256 = sha256Hex(JSON.stringify(canonical));
  const prefix = isCombined ? 'SA-CMB-' : 'SA-RPT-';
  return {
    reportId: `${prefix}${integritySha256.slice(0, 12).toUpperCase()}`,
    isCombined,
    integritySha256,
    includedScanCount: valid.length,
  };
}

function buildCombinedModel(reports: UnifiedReport[], opts: PdfExportOptions = {}): CombinedSummary {
  const valid = reports.filter(Boolean).slice(0, 50);
  const integrity = computeCanonicalReportIntegrity(valid);
  const findings: UnifiedFinding[] = [];
  const origins = new Set<string>();
  const scanners = new Set<string>();
  const includedScans: CombinedSummary['includedScans'] = [];
  let hasUnverified = false;
  let hasSynthetic = false;

  for (const r of valid) {
    origins.add(r.originLabel || r.origin);
    scanners.add(friendlyScannerName(r.capability));
    includedScans.push({
      scanner: friendlyScannerName(r.capability),
      generatedAt: r.generatedAt || 'Not available',
      hashPrefix: (r.integritySha256 || 'unavailable').slice(0, 12),
      findingCount: Array.isArray(r.findings) ? r.findings.length : 0,
    });
    if (r.unverified) hasUnverified = true;
    if (r.syntheticDemo) hasSynthetic = true;
    for (const f of (r.findings || []).slice(0, 500)) {
      if (findings.length >= 500) break;
      findings.push({ ...f, index: findings.length + 1 });
    }
  }

  // Strictly compute summary counts from the actual normalized findings[] included in this report
  const summary = { total: findings.length, critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    const s = f.severity;
    if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low' || s === 'info') summary[s] += 1;
    else summary.info += 1;
  }

  const limitations = [
    'Results reflect strictly the coverage of the executed analyzer(s) or imported source report(s).',
    'Zero detected findings does NOT establish that the target is free of vulnerabilities.',
    'All potentially sensitive values (tokens, passwords, keys) are redacted prior to export.',
    'Payload SHA-256 covers the canonical JSON assessment data (not a cryptographic signature or hash of the rendered PDF binary).',
  ];
  if (hasUnverified) limitations.push('Includes UNVERIFIED external report import(s) not executed by SentinelAudit.');
  if (hasSynthetic) limitations.push('Includes SYNTHETIC verification fixture data for testing only.');
  if (Array.isArray(opts.extraLimitations)) {
    for (const line of opts.extraLimitations) {
      const clean = String(line || '').replace(/\s+/g, ' ').trim();
      if (clean && !limitations.includes(clean)) limitations.push(clean.slice(0, 260));
    }
  }
  const dedup = countUniqueIssues(findings);
  if (dedup.overlapCount > 0) {
    limitations.push(
      `Cross-scanner summary: ${dedup.rawCount} raw detection(s) map to approximately ${dedup.uniqueCount} unique issue(s) (${dedup.overlapCount} overlapping detection(s) retained with full provenance).`
    );
  }
  const coverageRows = Array.isArray(opts.coverageRows)
    ? opts.coverageRows.slice(0, 30).map((r) => ({
        scanner: friendlyScannerName(String(r.scanner || '')).slice(0, 60),
        status: String(r.status || '').slice(0, 24),
        detail: String(r.detail || '').replace(/\s+/g, ' ').trim().slice(0, 140),
      }))
    : [];

  return {
    reportId: opts.reportId || integrity.reportId,
    isCombined: integrity.isCombined,
    title: opts.title || (integrity.isCombined ? 'Combined Security Assessment Report' : 'Security Assessment Report'),
    generatedAt: new Date().toISOString(),
    provenanceList: [...origins],
    integritySha256: integrity.integritySha256,
    targetName: opts.targetName || (integrity.isCombined ? `${valid.length} selected assessments` : friendlyScannerName(valid[0]?.capability || '')),
    scannerName: opts.scannerVersion ? `${[...scanners].join(', ')} (${opts.scannerVersion})` : [...scanners].join(', '),
    includedScans,
    summary,
    findings,
    limitations,
    coverageRows,
    hasUnverified,
    hasSynthetic,
  };
}

function renderPdfPages(model: CombinedSummary): string[] {
  const pages: string[][] = [];
  let ops: string[] = [];
  let y = PAGE_H - MARGIN;

  const startPage = (isFirst: boolean) => {
    ops = [];
    if (isFirst) {
      ops.push(`${C_NAVY} rg ${MARGIN} ${PAGE_H - 118} ${CONTENT_W} 82 re f`);
      ops.push(`${C_BLUE} rg ${MARGIN} ${PAGE_H - 122} ${CONTENT_W} 4 re f`);
      ops.push(`${C_WHITE} rg BT /F2 20 Tf ${MARGIN + 18} ${PAGE_H - 72} Td (SentinelAudit) Tj ET`);
      ops.push(`${C_ICE} rg BT /F2 11 Tf ${MARGIN + 18} ${PAGE_H - 92} Td (${escPdf(model.title)}) Tj ET`);
      ops.push(`${C_WHITE} rg BT /F1 8.5 Tf ${MARGIN + 18} ${PAGE_H - 108} Td (Report ID: ${escPdf(model.reportId)}   |   Generated: ${escPdf(model.generatedAt)}) Tj ET`);
      y = PAGE_H - 140;
    } else {
      ops.push(`${C_NAVY} rg ${MARGIN} ${PAGE_H - 54} ${CONTENT_W} 24 re f`);
      ops.push(`${C_BLUE} rg ${MARGIN} ${PAGE_H - 56} ${CONTENT_W} 2 re f`);
      ops.push(`${C_WHITE} rg BT /F2 9 Tf ${MARGIN + 10} ${PAGE_H - 46} Td (SentinelAudit  |  ${escPdf(model.title)}  |  ${escPdf(model.reportId)}) Tj ET`);
      y = PAGE_H - 76;
    }
  };

  const finishPage = () => { pages.push(ops); };
  const ensureSpace = (needed: number) => {
    if (y - needed < BOTTOM_Y) {
      finishPage();
      startPage(false);
    }
  };
  const drawText = (font: 'F1' | 'F2' | 'F3', size: number, color: string, x: number, baselineY: number, text: string) => {
    ops.push(`${color} rg BT /${font} ${size} Tf ${x.toFixed(1)} ${baselineY.toFixed(1)} Td (${escPdf(text)}) Tj ET`);
  };
  const drawSectionHeading = (label: string) => {
    ensureSpace(34);
    drawText('F2', 11.5, C_NAVY, MARGIN, y, label);
    ops.push(`${C_BLUE} RG 1 w ${MARGIN} ${(y - 4).toFixed(1)} m ${PAGE_W - MARGIN} ${(y - 4).toFixed(1)} l S`);
    y -= 20;
  };

  startPage(true);

  // Metadata card
  const metaH = 58;
  ops.push(`${C_ICE} rg ${MARGIN} ${(y - metaH).toFixed(1)} ${CONTENT_W} ${metaH} re f`);
  ops.push(`${C_LINE} RG 0.6 w ${MARGIN} ${(y - metaH).toFixed(1)} ${CONTENT_W} ${metaH} re S`);
  drawText('F2', 8.5, C_NAVY, MARGIN + 10, y - 14, 'Scanner / Scope:');
  drawText('F1', 8.5, C_BLACK, MARGIN + 112, y - 14, model.scannerName.slice(0, 72));
  drawText('F2', 8.5, C_NAVY, MARGIN + 10, y - 28, 'Target / Fixture:');
  drawText('F1', 8.5, C_BLACK, MARGIN + 112, y - 28, model.targetName.slice(0, 72));
  drawText('F2', 8.5, C_NAVY, MARGIN + 10, y - 42, 'Provenance:');
  drawText('F1', 8.5, C_BLACK, MARGIN + 112, y - 42, model.provenanceList.join('; ').slice(0, 72));
  y -= metaH + 18;

  // Executive Summary
  drawSectionHeading('Executive Summary');
  const execText = model.summary.total === 0
    ? 'No security findings were detected within the scope and coverage of this assessment. Zero findings does not establish that the target is free of vulnerabilities.'
    : `This assessment identified ${model.summary.total} finding(s): ${model.summary.critical} critical, ${model.summary.high} high, ${model.summary.medium} medium, ${model.summary.low} low, and ${model.summary.info} informational. Prioritize remediation of critical and high-severity findings first.`;
  for (const line of wrapText(execText, 92)) {
    ensureSpace(14);
    drawText('F1', 9.5, C_BLACK, MARGIN, y, line);
    y -= 13;
  }
  y -= 10;

  // KPI Tiles
  ensureSpace(54);
  const tiles: Array<[string, number]> = [
    ['TOTAL', model.summary.total],
    ['CRITICAL', model.summary.critical],
    ['HIGH', model.summary.high],
    ['MEDIUM', model.summary.medium],
    ['LOW', model.summary.low],
    ['INFO', model.summary.info],
  ];
  const gap = 8;
  const tileW = (CONTENT_W - gap * (tiles.length - 1)) / tiles.length;
  tiles.forEach(([lbl, val], idx) => {
    const x = MARGIN + idx * (tileW + gap);
    const fill = idx === 0 ? C_NAVY : C_ICE;
    const valCol = idx === 0 ? C_WHITE : C_NAVY;
    const lblCol = idx === 0 ? C_WHITE : C_SLATE;
    ops.push(`${fill} rg ${x.toFixed(1)} ${(y - 40).toFixed(1)} ${tileW.toFixed(1)} 42 re f`);
    ops.push(`${C_LINE} RG 0.5 w ${x.toFixed(1)} ${(y - 40).toFixed(1)} ${tileW.toFixed(1)} 42 re S`);
    drawText('F2', 7, lblCol, x + 8, y - 12, lbl);
    drawText('F2', 15, valCol, x + 8, y - 32, String(val));
  });
  y -= 60;

  // Severity Distribution Bar Chart
  drawSectionHeading('Severity Distribution');
  const bars: Array<[string, number, string]> = [
    ['Critical', model.summary.critical, C_BLACK],
    ['High', model.summary.high, C_NAVY],
    ['Medium', model.summary.medium, C_BLUE],
    ['Low', model.summary.low, C_SLATE],
    ['Info', model.summary.info, '0.62 0.72 0.84'],
  ];
  const maxVal = Math.max(1, ...bars.map((b) => b[1]));
  const barAreaX = MARGIN + 68;
  const barAreaW = CONTENT_W - 108;
  for (const [label, count, color] of bars) {
    ensureSpace(18);
    drawText('F1', 8.5, C_NAVY, MARGIN, y - 3, label);
    ops.push(`${C_ICE} rg ${barAreaX} ${(y - 7).toFixed(1)} ${barAreaW} 10 re f`);
    const fillW = count > 0 ? Math.max(4, (count / maxVal) * barAreaW) : 0;
    if (fillW > 0) ops.push(`${color} rg ${barAreaX} ${(y - 7).toFixed(1)} ${fillW.toFixed(1)} 10 re f`);
    drawText('F2', 8.5, C_BLACK, barAreaX + barAreaW + 8, y - 3, String(count));
    y -= 16;
  }
  y -= 14;

  // Included Scans snapshot (for combined reports)
  if (model.isCombined && model.includedScans.length > 0) {
    drawSectionHeading(`Included Assessments (${model.includedScans.length})`);
    for (const s of model.includedScans.slice(0, 25)) {
      ensureSpace(15);
      drawText('F1', 8, C_BLACK, MARGIN, y, `- ${s.scanner} | ${s.findingCount} finding(s) | ${s.generatedAt} | src:${s.hashPrefix}`);
      y -= 12;
    }
    y -= 12;
  }

  // Detailed Findings
  drawSectionHeading(`Detailed Security Findings (${model.findings.length})`);
  if (model.findings.length === 0) {
    ensureSpace(22);
    drawText('F1', 9, C_SLATE, MARGIN, y, 'No findings detected within the scope of this assessment.');
    y -= 22;
  } else {
    for (const f of model.findings) {
      const titleLines = wrapText(`[${f.severity.toUpperCase()}] ${f.ruleId} - ${f.title}`, 86);
      const locLines = f.location ? wrapText(`Location: ${f.location}`, 92) : [];
      const evLines = f.evidence ? wrapText(`Evidence: ${f.evidence}`, 92) : [];
      const impLines = f.impact ? wrapText(`Impact: ${f.impact}`, 92) : [];
      const remLines = f.remediation ? wrapText(`Remediation: ${f.remediation}`, 92) : [];
      const codeLines = f.codeExample ? wrapText(`Example: ${f.codeExample.replace(/\r?\n/g, ' | ')}`, 86) : [];
      const provLine = `Provenance: ${f.originLabel}${f.unverified ? ' [UNVERIFIED IMPORT]' : ''}`;
      const blockH = 16 + titleLines.length * 11 + locLines.length * 10 + evLines.length * 10 + impLines.length * 10 + remLines.length * 10 + codeLines.length * 10 + 12;
      ensureSpace(blockH + 10);

      const topY = y;
      ops.push(`${C_ICE} rg ${MARGIN} ${(topY - blockH).toFixed(1)} ${CONTENT_W} ${blockH.toFixed(1)} re f`);
      ops.push(`${C_BLUE} rg ${MARGIN} ${(topY - blockH).toFixed(1)} 3 ${blockH.toFixed(1)} re f`);
      ops.push(`${C_LINE} RG 0.5 w ${MARGIN} ${(topY - blockH).toFixed(1)} ${CONTENT_W} ${blockH.toFixed(1)} re S`);

      let cy = topY - 12;
      for (const l of titleLines) { drawText('F2', 9, C_NAVY, MARGIN + 10, cy, l); cy -= 11; }
      for (const l of locLines)   { drawText('F1', 8.2, C_SLATE, MARGIN + 10, cy, l); cy -= 10; }
      for (const l of evLines)    { drawText('F1', 8.2, C_BLACK, MARGIN + 10, cy, l); cy -= 10; }
      for (const l of impLines)   { drawText('F1', 8.2, C_SLATE, MARGIN + 10, cy, l); cy -= 10; }
      for (const l of remLines)   { drawText('F1', 8.2, C_NAVY, MARGIN + 10, cy, l); cy -= 10; }
      for (const l of codeLines)  { drawText('F3', 7.6, C_BLACK, MARGIN + 10, cy, l); cy -= 10; }
      drawText('F1', 7.5, C_SLATE, MARGIN + 10, cy - 1, provLine);

      y -= blockH + 8;
    }
  }

  // Optional Scanner Coverage & Outcomes table (shows completed/skipped/unavailable/failed/restricted scanners)
  if (model.coverageRows.length > 0) {
    drawSectionHeading('Scanner Coverage & Outcomes');
    for (const row of model.coverageRows) {
      const text = `${row.scanner} [${row.status.toUpperCase()}] — ${row.detail || '—'}`;
      for (const l of wrapText(text, 96)) {
        ensureSpace(12);
        drawText('F1', 8.0, C_BLACK, MARGIN, y, l);
        y -= 10;
      }
    }
    y -= 6;
  }

  // Methodology, Limitations & Integrity — keep heading, notes, and SHA-256 footer together when possible
  const noteLines = model.limitations.flatMap((note) => wrapText(`- ${note}`, 96));
  const methodologyBlockH = 26 + noteLines.length * 10 + 20;
  ensureSpace(Math.min(methodologyBlockH, 200));
  y -= 6;
  drawSectionHeading('Methodology, Limitations & Integrity');
  for (const l of noteLines) {
    ensureSpace(12);
    drawText('F1', 8.2, C_BLACK, MARGIN, y, l);
    y -= 10;
  }
  ensureSpace(20);
  y -= 5;
  drawText('F2', 8.5, C_NAVY, MARGIN, y, 'Payload SHA-256:');
  drawText('F3', 7.8, C_BLACK, MARGIN + 88, y, model.integritySha256);
  y -= 12;

  finishPage();

  const totalPages = pages.length;
  for (let i = 0; i < totalPages; i++) {
    const pOps = pages[i];
    pOps.push(`${C_LINE} RG 0.5 w ${MARGIN} 42 m ${PAGE_W - MARGIN} 42 l S`);
    pOps.push(`${C_SLATE} rg BT /F1 7.3 Tf ${MARGIN} 30 Td (SentinelAudit  |  ${escPdf(model.reportId)}  |  Payload SHA-256: ${escPdf(model.integritySha256.slice(0, 16))}...) Tj ET`);
    pOps.push(`${C_NAVY} rg BT /F2 7.5 Tf ${PAGE_W - MARGIN - 54} 30 Td (Page ${i + 1} of ${totalPages}) Tj ET`);
  }
  return pages.map((p) => p.join('\n'));
}

export function buildPdfReportBytes(reports: UnifiedReport | UnifiedReport[], opts: PdfExportOptions = {}): Uint8Array<ArrayBuffer> {
  const list = Array.isArray(reports) ? reports : [reports];
  const model = buildCombinedModel(list, opts);
  const pageStreams = renderPdfPages(model);

  const objects: string[] = [];
  const addObj = (body: string) => { objects.push(body); return objects.length; };

  const f1Id = addObj('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>');
  const f2Id = addObj('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>');
  const f3Id = addObj('<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>');
  const pagesIdPlaceholder = addObj('');
  const pageIds: number[] = [];

  for (const stream of pageStreams) {
    const contentId = addObj(`<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`);
    const pageId = addObj(
      `<< /Type /Page /Parent ${pagesIdPlaceholder} 0 R /MediaBox [0 0 ${PAGE_W} ${PAGE_H}] ` +
      `/Resources << /Font << /F1 ${f1Id} 0 R /F2 ${f2Id} 0 R /F3 ${f3Id} 0 R >> >> ` +
      `/Contents ${contentId} 0 R >>`
    );
    pageIds.push(pageId);
  }
  objects[pagesIdPlaceholder - 1] = `<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${pageIds.length} >>`;
  const catalogId = addObj(`<< /Type /Catalog /Pages ${pagesIdPlaceholder} 0 R >>`);

  let pdf = '%PDF-1.4\n%\xE2\xE3\xCF\xD3\n';
  const offsets: number[] = [0];
  for (let i = 0; i < objects.length; i++) {
    offsets.push(pdf.length);
    pdf += `${i + 1} 0 obj\n${objects[i]}\nendobj\n`;
  }
  const xrefOffset = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i <= objects.length; i++) {
    pdf += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root ${catalogId} 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;

  const buf = new ArrayBuffer(pdf.length);
  const out = new Uint8Array(buf);
  for (let i = 0; i < pdf.length; i++) out[i] = pdf.charCodeAt(i) & 0xff;
  return out;
}

export function downloadPdfReport(filename: string, reports: UnifiedReport | UnifiedReport[], opts: PdfExportOptions = {}) {
  const bytes = buildPdfReportBytes(reports, opts);
  const blob = new Blob([bytes], { type: 'application/pdf' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename.endsWith('.pdf') ? filename : `${filename}.pdf`;
  a.click();
  URL.revokeObjectURL(url);
}
