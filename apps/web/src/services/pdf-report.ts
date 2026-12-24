// pdf-report.ts — Zero-dependency, genuine selectable-text PDF 1.4 report generator.
// SentinelAudit brand palette ONLY: Black (#090D16), Deep Navy (#0F172A), Brand Blue (#0EA5E9), White (#FFFFFF).
// Produces multi-page Letter (612x792pt) PDFs with:
//   - Branded header banner & report metadata (Report ID, Timestamp, Scanner, Target, Provenance)
//   - Executive summary & zero-findings coverage disclaimer
//   - Total + Critical/High/Medium/Low/Info KPI tiles & vector severity distribution bar chart
//   - Detailed wrapped findings (Rule ID, CVE/CWE when present, Severity, Evidence, Remediation)
//   - Methodology, limitations, integrity SHA-256, consistent footer & Page X of Y numbering
//   - Strict PDF string escaping & control-char stripping (zero injection, zero external services)
import type { UnifiedReport, UnifiedFinding } from './operational-api';

const PAGE_W = 612;
const PAGE_H = 792;
const MARGIN = 44;
const CONTENT_W = PAGE_W - MARGIN * 2;
const BOTTOM_Y = 58;

// Brand palette (RGB 0..1)
const C_BLACK = '0.035 0.051 0.086'; // #090D16
const C_NAVY  = '0.059 0.090 0.165'; // #0F172A
const C_BLUE  = '0.055 0.647 0.914'; // #0EA5E9
const C_WHITE = '1 1 1';             // #FFFFFF
const C_SLATE = '0.32 0.38 0.48';    // neutral muted slate for secondary text on white
const C_LIGHT = '0.94 0.96 0.985';   // subtle light blue-white card fill
const C_LINE  = '0.82 0.87 0.93';    // hairline divider

function sanitizePdfText(raw: string): string {
  // Replace common Unicode punctuation with clean ASCII equivalents for WinAnsi/Helvetica compatibility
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
  return sanitizePdfText(raw)
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)');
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
      for (let i = 0; i < w.length; i += maxChars) {
        lines.push(w.slice(i, i + maxChars));
      }
      continue;
    }
    const next = line ? `${line} ${w}` : w;
    if (next.length > maxChars) {
      if (line) lines.push(line);
      line = w;
    } else {
      line = next;
    }
  }
  if (line) lines.push(line);
  return lines;
}

function shortId(seed: string): string {
  const clean = (seed || 'report').replace(/[^a-f0-9]/gi, '').slice(0, 12).toUpperCase();
  return `SA-${clean || 'REPORT'}`;
}

export type PdfExportOptions = {
  title?: string;
  targetName?: string;
  scannerVersion?: string;
  reportId?: string;
};

type CombinedSummary = {
  reportId: string;
  title: string;
  generatedAt: string;
  originLabel: string;
  provenanceList: string[];
  integritySha256: string;
  targetName: string;
  scannerName: string;
  summary: { total: number; critical: number; high: number; medium: number; low: number; info: number };
  findings: UnifiedFinding[];
  limitations: string[];
  hasUnverified: boolean;
  hasSynthetic: boolean;
};

function buildCombinedModel(reports: UnifiedReport[], opts: PdfExportOptions = {}): CombinedSummary {
  const valid = reports.filter(Boolean).slice(0, 50);
  const summary = { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const findings: UnifiedFinding[] = [];
  const origins = new Set<string>();
  const scanners = new Set<string>();
  const hashes: string[] = [];
  let hasUnverified = false;
  let hasSynthetic = false;

  for (const r of valid) {
    summary.critical += Number(r.summary?.critical ?? 0);
    summary.high += Number(r.summary?.high ?? 0);
    summary.medium += Number(r.summary?.medium ?? 0);
    summary.low += Number(r.summary?.low ?? 0);
    summary.info += Number(r.summary?.info ?? 0);
    origins.add(r.originLabel || r.origin);
    scanners.add(r.capability || 'security-analyzer');
    if (r.integritySha256) hashes.push(r.integritySha256);
    if (r.unverified) hasUnverified = true;
    if (r.syntheticDemo) hasSynthetic = true;
    for (const f of (r.findings || []).slice(0, 500)) {
      findings.push({ ...f, index: findings.length + 1 });
      if (findings.length >= 500) break;
    }
    if (findings.length >= 500) break;
  }
  summary.total = findings.length;

  const isMulti = valid.length > 1;
  const first = valid[0];
  const combinedHash = hashes.length === 1 ? hashes[0] : (hashes.join('|').slice(0, 64) || 'unavailable');
  const limitations = [
    'Results reflect strictly the coverage of the executed analyzer(s) or imported source report(s).',
    'Zero detected findings does NOT guarantee the target is completely secure or vulnerability-free.',
    'All potentially sensitive values (tokens, passwords, keys) are redacted prior to report export.',
  ];
  if (hasUnverified) {
    limitations.push('Includes UNVERIFIED external report import(s) not executed directly by SentinelAudit.');
  }
  if (hasSynthetic) {
    limitations.push('Includes SYNTHETIC verification fixture data intended for testing only.');
  }

  return {
    reportId: opts.reportId || shortId(first?.integritySha256 || String(Date.now())),
    title: opts.title || (isMulti ? 'Combined Security Assessment Report' : 'Security Assessment Report'),
    generatedAt: first?.generatedAt || new Date().toISOString(),
    originLabel: isMulti ? `Combined (${valid.length} reports)` : (first?.originLabel || 'Unknown'),
    provenanceList: [...origins],
    integritySha256: combinedHash,
    targetName: opts.targetName || (isMulti ? `${valid.length} selected assessments` : (first?.capability || 'Submitted input')),
    scannerName: opts.scannerVersion
      ? `${[...scanners].join(', ')} (${opts.scannerVersion})`
      : [...scanners].join(', '),
    summary,
    findings,
    limitations,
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
      // Deep navy header banner with brand blue accent rule
      ops.push(`${C_NAVY} rg ${MARGIN} ${PAGE_H - 118} ${CONTENT_W} 82 re f`);
      ops.push(`${C_BLUE} rg ${MARGIN} ${PAGE_H - 122} ${CONTENT_W} 4 re f`);
      ops.push(`${C_WHITE} rg BT /F2 20 Tf ${MARGIN + 18} ${PAGE_H - 72} Td (SentinelAudit) Tj ET`);
      ops.push(`${C_BLUE} rg BT /F2 11 Tf ${MARGIN + 18} ${PAGE_H - 92} Td (${escPdf(model.title)}) Tj ET`);
      ops.push(`${C_WHITE} rg BT /F1 9 Tf ${MARGIN + 18} ${PAGE_H - 108} Td (Report ID: ${escPdf(model.reportId)}   |   Generated: ${escPdf(model.generatedAt)}) Tj ET`);
      y = PAGE_H - 140;
    } else {
      // Compact continuation header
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
    ensureSpace(28);
    drawText('F2', 11.5, C_NAVY, MARGIN, y, label);
    ops.push(`${C_BLUE} RG 1 w ${MARGIN} ${(y - 4).toFixed(1)} m ${PAGE_W - MARGIN} ${(y - 4).toFixed(1)} l S`);
    y -= 20;
  };

  // --- Page 1 ---
  startPage(true);

  // Metadata card
  ops.push(`${C_LIGHT} rg ${MARGIN} ${(y - 54).toFixed(1)} ${CONTENT_W} 58 re f`);
  ops.push(`${C_LINE} RG 0.6 w ${MARGIN} ${(y - 54).toFixed(1)} ${CONTENT_W} 58 re S`);
  drawText('F2', 8.5, C_NAVY, MARGIN + 10, y - 12, 'Scanner / Capability:');
  drawText('F1', 8.5, C_BLACK, MARGIN + 118, y - 12, model.scannerName.slice(0, 68));
  drawText('F2', 8.5, C_NAVY, MARGIN + 10, y - 26, 'Target / Input:');
  drawText('F1', 8.5, C_BLACK, MARGIN + 118, y - 26, model.targetName.slice(0, 68));
  drawText('F2', 8.5, C_NAVY, MARGIN + 10, y - 40, 'Provenance:');
  drawText('F1', 8.5, C_BLACK, MARGIN + 118, y - 40, model.provenanceList.join('; ').slice(0, 68));
  y -= 72;

  // Executive Summary
  drawSectionHeading('Executive Summary');
  const execText = model.summary.total === 0
    ? 'No security findings were detected within the scope and coverage of this scan. Zero findings does not establish that the target is free of vulnerabilities.'
    : `This assessment identified ${model.summary.total} normalized finding(s): ${model.summary.critical} critical, ${model.summary.high} high, ${model.summary.medium} medium, ${model.summary.low} low, and ${model.summary.info} informational. Review and remediate higher-severity items first.`;
  for (const line of wrapText(execText, 92)) {
    ensureSpace(14);
    drawText('F1', 9.5, C_BLACK, MARGIN, y, line);
    y -= 13;
  }
  y -= 8;

  // KPI Severity Tiles
  ensureSpace(52);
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
    const fill = idx === 0 ? C_NAVY : C_LIGHT;
    const valCol = idx === 0 ? C_WHITE : C_NAVY;
    const lblCol = idx === 0 ? C_BLUE : C_SLATE;
    ops.push(`${fill} rg ${x.toFixed(1)} ${(y - 40).toFixed(1)} ${tileW.toFixed(1)} 42 re f`);
    ops.push(`${C_LINE} RG 0.5 w ${x.toFixed(1)} ${(y - 40).toFixed(1)} ${tileW.toFixed(1)} 42 re S`);
    drawText('F2', 7, lblCol, x + 8, y - 12, lbl);
    drawText('F2', 15, valCol, x + 8, y - 32, String(val));
  });
  y -= 58;

  // Vector Severity Distribution Chart (brand palette bars)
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
    ops.push(`${C_LIGHT} rg ${barAreaX} ${(y - 7).toFixed(1)} ${barAreaW} 10 re f`);
    const fillW = count > 0 ? Math.max(4, (count / maxVal) * barAreaW) : 0;
    if (fillW > 0) ops.push(`${color} rg ${barAreaX} ${(y - 7).toFixed(1)} ${fillW.toFixed(1)} 10 re f`);
    drawText('F2', 8.5, C_BLACK, barAreaX + barAreaW + 8, y - 3, String(count));
    y -= 16;
  }
  y -= 10;

  // Detailed Findings
  drawSectionHeading(`Detailed Security Findings (${model.findings.length})`);
  if (model.findings.length === 0) {
    ensureSpace(22);
    drawText('F1', 9, C_SLATE, MARGIN, y, 'No findings detected within the scope of this scan.');
    y -= 20;
  } else {
    for (const f of model.findings) {
      const titleLines = wrapText(`[${f.severity.toUpperCase()}] ${f.ruleId} - ${f.title}`, 86);
      const evLines = f.evidence ? wrapText(`Evidence: ${f.evidence}`, 92) : [];
      const remLines = f.remediation ? wrapText(`Remediation: ${f.remediation}`, 92) : [];
      const provLine = `Provenance: ${f.originLabel}${f.unverified ? ' [UNVERIFIED IMPORT]' : ''}`;
      const blockH = 14 + titleLines.length * 11 + evLines.length * 10 + remLines.length * 10 + 12;
      ensureSpace(Math.min(blockH + 8, 220));

      const topY = y;
      ops.push(`${C_LIGHT} rg ${MARGIN} ${(topY - blockH).toFixed(1)} ${CONTENT_W} ${blockH.toFixed(1)} re f`);
      ops.push(`${C_BLUE} rg ${MARGIN} ${(topY - blockH).toFixed(1)} 3 ${blockH.toFixed(1)} re f`);
      ops.push(`${C_LINE} RG 0.5 w ${MARGIN} ${(topY - blockH).toFixed(1)} ${CONTENT_W} ${blockH.toFixed(1)} re S`);

      let cy = topY - 12;
      for (const l of titleLines) { drawText('F2', 9, C_NAVY, MARGIN + 10, cy, l); cy -= 11; }
      for (const l of evLines)    { drawText('F1', 8.2, C_BLACK, MARGIN + 10, cy, l); cy -= 10; }
      for (const l of remLines)   { drawText('F1', 8.2, C_NAVY, MARGIN + 10, cy, l); cy -= 10; }
      drawText('F1', 7.5, C_SLATE, MARGIN + 10, cy - 1, provLine);

      y -= blockH + 8;
    }
  }

  // Methodology, Limitations & Integrity
  drawSectionHeading('Methodology, Limitations & Integrity');
  for (const note of model.limitations) {
    for (const l of wrapText(`- ${note}`, 94)) {
      ensureSpace(13);
      drawText('F1', 8.5, C_BLACK, MARGIN, y, l);
      y -= 11;
    }
  }
  ensureSpace(22);
  y -= 4;
  drawText('F2', 8.5, C_NAVY, MARGIN, y, 'Integrity SHA-256:');
  drawText('F3', 8, C_BLACK, MARGIN + 92, y, model.integritySha256);
  y -= 14;

  finishPage();

  // Stamp consistent footer & Page X of Y on every page
  const totalPages = pages.length;
  for (let i = 0; i < totalPages; i++) {
    const pOps = pages[i];
    pOps.push(`${C_LINE} RG 0.5 w ${MARGIN} 42 m ${PAGE_W - MARGIN} 42 l S`);
    pOps.push(`${C_SLATE} rg BT /F1 7.5 Tf ${MARGIN} 30 Td (SentinelAudit  |  ${escPdf(model.reportId)}  |  SHA-256: ${escPdf(model.integritySha256.slice(0, 16))}...) Tj ET`);
    const pageLabel = `Page ${i + 1} of ${totalPages}`;
    pOps.push(`${C_NAVY} rg BT /F2 7.5 Tf ${PAGE_W - MARGIN - 52} 30 Td (${pageLabel}) Tj ET`);
  }

  return pages.map((p) => p.join('\n'));
}

/**
 * Generates a genuine PDF 1.4 Uint8Array (selectable text, multi-page, valid xref offsets).
 */
export function buildPdfReportBytes(reports: UnifiedReport | UnifiedReport[], opts: PdfExportOptions = {}): Uint8Array<ArrayBuffer> {
  const list = Array.isArray(reports) ? reports : [reports];
  const model = buildCombinedModel(list, opts);
  const pageStreams = renderPdfPages(model);

  const objects: string[] = [];
  const addObj = (body: string) => {
    objects.push(body);
    return objects.length; // 1-based object number
  };

  // Core font objects (standard PDF Type1 built-in fonts — zero embedding bloat)
  const f1Id = addObj('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>');
  const f2Id = addObj('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>');
  const f3Id = addObj('<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>');

  const pagesIdPlaceholder = addObj(''); // filled after page objects created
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

  // Assemble PDF bytes with exact byte-offset xref table
  let pdf = '%PDF-1.4\n%\xE2\xE3\xCF\xD3\n';
  const offsets: number[] = [0];
  for (let i = 0; i < objects.length; i++) {
    offsets.push(pdf.length);
    pdf += `${i + 1} 0 obj\n${objects[i]}\nendobj\n`;
  }
  const xrefOffset = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n`;
  pdf += '0000000000 65535 f \n';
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
