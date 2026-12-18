/** Inactive synthetic preparation. No discovery, persistence, or application imports. */
import { createHash } from 'node:crypto';
import { scanDockerfileExpansion } from './dockerfile-expansion.mjs';

export const profile = 'SA-DF-EXP-prep-0.3';
export const bounds = Object.freeze({
  entries: 256, depth: 4, files: 16, bytes: 32768, total: 131072, lines: 1024,
  line: 1024, ms: 5000, findings: 48, diagnostics: 64, serialized: 65536
});
export type Context = Readonly<Record<'owner'|'audit'|'inspection'|'attempt'|'run', string>>;
export type Source = Readonly<{path: string; text: string}>;
export type Batch = Readonly<{
  context: Context; entries: number; files: readonly Source[];
  startedAt: number; signal: AbortSignal;
}>;
type Finding = {
  key: string; ruleId: string; line: number; stage: number; title: string;
  variant: string; confidence: string; severity: string; remediation: string;
  provenance: string; evidence: string;
};
type Subset = {
  findings: Finding[]; diagnostics: {code: string; line?: number}[];
  coverage: {ruleId: string; status: string}[]; analysisStatus: string;
};
const digest = (values: unknown[]) => createHash('sha256').update(JSON.stringify(values)).digest('hex');
const fields = ['owner','audit','inspection','attempt','run'] as const;
function binding(context: Context) {
  const ids = fields.map(k => context[k]);
  if (!ids.every(id => typeof id === 'string' && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(id))) return null;
  return digest([profile, ...ids]);
}
const reject = (reason: string) => ({status: 'unavailable' as const, reason});

// The synthetic authority is supplied separately. Matching it does not authenticate anyone.
export function prepare(batch: Batch, authority: Context) {
  try {
    const scope = binding(batch.context);
    if (!scope || scope !== binding(authority)) return reject('context');
    const {files, entries, startedAt, signal} = batch;
    if (!(signal instanceof AbortSignal) || !Number.isFinite(startedAt) ||
        startedAt < 0 || startedAt > performance.now()) return reject('control');
    const stopped = () => signal.aborted ? 'cancelled' :
      performance.now() - startedAt >= bounds.ms ? 'deadline' : null;
    if (!Array.isArray(files) || files.length > bounds.files || !Number.isSafeInteger(entries) ||
        entries < files.length || entries > bounds.entries) return reject('inventory');
    const seen = new Set<string>();
    const inputs: Source[] = [];
    let total = 0;
    for (const {path,text} of files) {
      const stop = stopped();
      if (stop) return reject(stop);
      if (typeof path !== 'string' || path.length > 174 ||
          !/^(?:[a-zA-Z0-9_-]{1,40}\/){0,4}Dockerfile$/.test(path) ||
          seen.has(path.toLowerCase())) return reject('path');
      seen.add(path.toLowerCase());
      if (typeof text !== 'string' || text.length > bounds.bytes ||
          /[^\x20-\x7e\t\r\n]|\r(?!\n)/.test(text)) return reject('text');
      total += text.length; // ASCII only
      if (total > bounds.total) return reject('aggregate');
      const lines = text.split(/\r?\n/);
      if (lines.length > bounds.lines || lines.some(line => line.length > bounds.line)) return reject('lines');
      inputs.push({path, text});
    }
    // Ensure deterministic retention when the aggregate evidence budget is exhausted.
    inputs.sort((a,b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
    let room = bounds.findings, notes = bounds.diagnostics;
    const records = [];
    for (const {path,text} of inputs) {
      const stop = stopped();
      if (stop) return reject(stop);
      const artifact = digest([scope,path,createHash('sha256').update(text).digest('hex')]);
      const result = scanDockerfileExpansion(text) as Subset;
      const findings = result.findings.slice(0,room).map(({key,...finding}) => ({
        ...finding, fingerprint: digest([artifact,key])
      }));
      const diagnostics = result.diagnostics.slice(0,notes);
      room -= findings.length;
      notes -= diagnostics.length;
      const omittedFindings = result.findings.length - findings.length;
      const omittedDiagnostics = result.diagnostics.length - diagnostics.length;
      const truncated = omittedFindings > 0 || omittedDiagnostics > 0;
      records.push({artifact, findings, diagnostics, omittedFindings, omittedDiagnostics,
        coverage: truncated ? result.coverage.map(({ruleId}) => ({ruleId,status:'partial'})) : result.coverage,
        status: truncated ? 'partial' : result.analysisStatus});
    }
    const report = {profile, scope, userPolicy: 'excluded' as const, records,
      status: !records.length ? 'unassessed' : records.some(r => r.status === 'partial') ?
        'partial' : 'supported-subset-only'};
    if (Buffer.byteLength(JSON.stringify(report)) > bounds.serialized) return reject('output');
    const stop = stopped();
    if (stop) return reject(stop);
    if (scope !== binding(authority) || scope !== binding(batch.context)) return reject('context');
    return report;
  } catch {
    return reject('invalid-input');
  }
}
