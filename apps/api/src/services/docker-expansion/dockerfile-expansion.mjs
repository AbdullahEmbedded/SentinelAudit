/**
 * SentinelAudit standalone Dockerfile expansion candidate.
 * Pure, bounded analysis of supplied text. Never reads files or environment,
 * builds images, runs commands, expands variables, or fetches remote content.
 * IDs are provisional until reconciliation with the accepted baseline.
 */
export const RULES = Object.freeze({
  PIN: 'SA-DF-CAND-02',
  SECRET: 'SA-DF-CAND-03',
  MODE: 'SA-DF-CAND-04',
  ADD: 'SA-DF-CAND-05',
});
const IDS = Object.freeze(Object.values(RULES));
export const LIMITS = Object.freeze({ bytes: 256 * 1024, lines: 4096, logical: 16384, instructions: 2048 });
const META = Object.freeze({
  [RULES.PIN]: ['Base image is not digest-pinned', 'Pin the external base to a trusted immutable digest and maintain a controlled update process.'],
  [RULES.SECRET]: ['Potentially sensitive build variable name', 'Use a build secret mount or inject runtime secrets securely; review whether an actual secret was supplied.'],
  [RULES.MODE]: ['Potentially excessive permission mode', 'Use least-privilege ownership and permissions; document justified write or special-bit exceptions.'],
  [RULES.ADD]: ['Security-sensitive ADD source', 'Prefer COPY for local files; verify remote content integrity and explicitly review any intended archive extraction.'],
});
const KNOWN = new Set('ADD ARG CMD COPY ENTRYPOINT ENV EXPOSE FROM HEALTHCHECK LABEL MAINTAINER ONBUILD RUN SHELL STOPSIGNAL USER VOLUME WORKDIR'.split(' '));
const SHA256 = /^sha256:[0-9a-f]{64}$/i;
const KEY = /^[A-Za-z_][A-Za-z0-9_]*$/;
const NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]*$/;
const SENSITIVE = /(?:^|_)(?:password|passwd|pwd|secrets?|token|credentials?|private_key|api_key|access_key|client_secret|auth_key|signing_key)(?:_|$)/i;
const REMOTE = /^(?:(?:https?|git|ssh|ftp):\/\/|[^\s/@]+@[^\s/:]+:)/i;
const ARCHIVE = /\.(?:tar(?:\.(?:gz|bz2|xz|zst))?|tgz|tbz2?|txz)$/i;
const VAR = /\$/;

// Conservative Docker word subset: retain quoted whitespace, without variable
// expansion or shell evaluation. A dangling quote/escape is unsupported.
function words(s) {
  const out = [];
  let word = '', quote = '', active = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '\\' && quote !== "'") {
      if (++i === s.length) return null;
      word += s[i]; active = true; continue;
    }
    if (quote) {
      if (c === quote) quote = '';
      else word += c;
      active = true; continue;
    }
    if (c === '"' || c === "'") { quote = c; active = true; }
    else if (/\s/.test(c)) {
      if (active) out.push(word);
      word = ''; active = false;
    } else { word += c; active = true; }
  }
  if (quote) return null;
  if (active) out.push(word);
  return out;
}

function parse(text) {
  if (typeof text !== 'string') return { error: 'invalid-input' };
  if (text.length > LIMITS.bytes || Buffer.byteLength(text, 'utf8') > LIMITS.bytes) return { error: 'input-limit' };
  if (text.includes('\0')) return { error: 'invalid-input' };
  const lines = text.replace(/^\uFEFF/, '').split(/\r\n|\n|\r/);
  if (lines.length > LIMITS.lines) return { error: 'line-limit' };
  const instructions = [];
  let buffer = '', start = 0, pending = false;
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed) continue;
    if (trimmed.startsWith('#')) {
      // Even if misplaced, an unsupported escape directive is not guessed.
      const directive = trimmed.match(/^#\s*escape\s*=\s*(.*)$/i);
      if (directive && directive[1] !== '\\') return { error: 'unsupported-escape', line: i + 1 };
      continue;
    }
    if (!pending) start = i + 1;
    const fragment = pending ? lines[i].trimEnd() : trimmed;
    let end = fragment.length;
    while (end && fragment[end - 1] === '\\') end--;
    const continued = (fragment.length - end) % 2 === 1;
    buffer += continued ? fragment.slice(0, -1) : fragment;
    if (buffer.length > LIMITS.logical) return { error: 'instruction-limit', line: start };
    pending = continued;
    if (continued) continue;
    const match = /^([A-Za-z]+)\s+([\s\S]+)$/.exec(buffer);
    buffer = '';
    if (!match || !KNOWN.has(match[1].toUpperCase())) return { error: 'unsupported-instruction', line: start };
    const op = match[1].toUpperCase();
    // Do not misinterpret heredoc contents as Dockerfile instructions.
    if (/<<-?/.test(match[2]) && ['RUN', 'COPY', 'ADD', 'ONBUILD'].includes(op)) return { error: 'unsupported-heredoc', line: start };
    instructions.push({ op, body: match[2].trim(), line: start });
    if (instructions.length > LIMITS.instructions) return { error: 'instruction-count-limit', line: start };
  }
  if (pending) return { error: 'dangling-continuation', line: start };
  return { instructions };
}

function splitFlags(body) {
  const flags = new Map();
  let rest = body.trim();
  while (rest.startsWith('--')) {
    const m = /^--([a-z][a-z0-9-]*)(?:=([^\s]+))?(?:\s+|$)/i.exec(rest);
    if (!m) return null;
    const key = m[1].toLowerCase();
    if (flags.has(key)) return null;
    flags.set(key, m[2] ?? null);
    rest = rest.slice(m[0].length).trim();
  }
  return { flags, rest };
}
function operands(rest) {
  if (!rest.startsWith('[')) return words(rest);
  try {
    const a = JSON.parse(rest);
    return Array.isArray(a) && a.every(x => typeof x === 'string') ? a : null;
  } catch { return null; }
}

// Policy is review-oriented: other-write or explicit setuid/setgid modes.
// Unknown/symbolic modes outside this subset are not classified as safe.
function assessMode(mode) {
  if (/^(?:[0-7]{1,4}|0[0-7]{4})$/.test(mode)) {
    const n = Number.parseInt(mode, 8);
    if (n > 0o7777) return null;
    return Boolean(n & 0o6002);
  }
  if (typeof mode !== 'string' || !/^[ugoa]*[+=-][rwxst]+(?:,[ugoa]*[+=-][rwxst]+)*$/.test(mode)) return null;
  for (const clause of mode.split(',')) {
    const [, who, op, what] = /^([ugoa]*)([+=-])([rwxst]+)$/.exec(clause);
    if (op === '-') continue;
    if ((who === '' || /[ao]/.test(who)) && what.includes('w')) return true;
    if (what.includes('s') && (who === '' || /[aug]/.test(who))) return true;
  }
  return false;
}
function directChmod(args) {
  if (!args?.length || !/^(?:\/bin\/|\/usr\/bin\/)?chmod$/.test(args[0])) return { relevant: false };
  let i = 1;
  for (; i < args.length; i++) {
    const x = args[i];
    if (x === '--') { i++; break; }
    if (/^-(?:[Rfvvc]+)$/.test(x) || ['--recursive','--verbose','--quiet','--silent','--changes'].includes(x)) continue;
    if (x.startsWith('-')) return { relevant: true, mode: null };
    break;
  }
  if (!args[i] || i + 1 >= args.length || args.slice(i + 1).some(x => !x || x.startsWith('-'))) {
    return { relevant: true, mode: null };
  }
  return { relevant: true, mode: assessMode(args[i]) };
}

/**
 * @param {string} text caller-provided Dockerfile content (not a path)
 * @returns {{findings: object[], coverage: object[], diagnostics: object[], analysisStatus: string}}
 */
export function scanDockerfileExpansion(text) {
  const findings = [];
  const findingKeys = new Set();
  const diagnostics = [];
  const partial = new Set();
  const applicable = new Set();
  function gap(code, line, ids = IDS) {
    if (diagnostics.at(-1)?.code !== code || diagnostics.at(-1)?.line !== line) diagnostics.push({ code, ...(line ? { line } : {}) });
    ids.forEach(id => partial.add(id));
  }
  function hit(id, line, stage, variant, severity, confidence) {
    const [title, remediation] = META[id];
    const key = [id, line, stage, variant].join(':');
    if (findingKeys.has(key)) return;
    findingKeys.add(key);
    findings.push({ key, ruleId: id, title, line, stage, variant, severity, confidence, remediation,
      provenance: 'native-offline-dockerfile-configuration', evidence: 'literal-structure-only' });
  }
  function finish() {
    const coverage = IDS.map(ruleId => ({
      ruleId, status: partial.has(ruleId) ? 'partial' : applicable.has(ruleId) ? 'evaluated-supported-subset' : 'not-applicable',
    }));
    findings.sort((a,b) => a.line-b.line || a.stage-b.stage || a.ruleId.localeCompare(b.ruleId) || a.variant.localeCompare(b.variant));
    return { findings, coverage, diagnostics, analysisStatus: partial.size ? 'partial' : 'supported-subset-only' };
  }
  const parsed = parse(text);
  if (parsed.error) { gap(parsed.error, parsed.line); return finish(); }
  const stages = [], aliases = new Map();
  let stage = null;
  for (const ins of parsed.instructions) {
    const { op, body, line } = ins;
    if (op === 'FROM') {
      applicable.add(RULES.PIN);
      const p = splitFlags(body);
      const xs = p && words(p.rest);
      if (!xs || ![1,3].includes(xs.length) || (xs.length === 3 && (xs[1].toLowerCase() !== 'as' || !NAME.test(xs[2]))) ||
          [...p.flags].some(([k,v]) => k !== 'platform' || !v)) {
        gap('unsupported-from', line); return finish();
      }
      const image = xs[0], alias = xs[2]?.toLowerCase();
      if (!image || (alias && aliases.has(alias))) { gap('invalid-stage', line); return finish(); }
      const previous = aliases.get(image.toLowerCase());
      stage = { index: stages.length + 1, customShell: previous?.customShell ?? false };
      stages.push(stage);
      if (alias) aliases.set(alias, stage);
      if (previous || image === 'scratch') continue;
      if (VAR.test(image)) { stage.customShell = true; gap('unresolved-base-reference', line, [RULES.PIN]); continue; }
      const parts = image.split('@');
      if (!/^[A-Za-z0-9][A-Za-z0-9._:/-]*$/.test(parts[0]) || parts.length > 2 || (parts.length === 2 && !SHA256.test(parts[1]))) {
        gap('unsupported-base-reference', line, [RULES.PIN]); continue;
      }
      if (parts.length === 1) hit(RULES.PIN, line, stage.index, 'mutable-external-reference', 'medium', 'high');
      continue;
    }
    if (!stage && op !== 'ARG') { gap('instruction-outside-stage', line); continue; }
    const idx = stage?.index ?? 0;
    if (op === 'ONBUILD') { gap('deferred-onbuild-instruction', line); continue; }
    if (op === 'SHELL') {
      stage.customShell = true;
      gap('custom-shell-semantics', line, [RULES.MODE]);
      continue;
    }
    // SA-DF-USER-01 alone owns USER findings and coverage.
    if (op === 'USER') continue;
    if (op === 'ARG' || op === 'ENV') {
      applicable.add(RULES.SECRET);
      const xs = words(body);
      if (!xs?.length) { gap('unsupported-variable-declaration', line, [RULES.SECRET]); continue; }
      let keys;
      if (op === 'ARG') {
        if (xs.length !== 1) { gap('unsupported-arg-declaration', line, [RULES.SECRET]); continue; }
        keys = [xs[0].split('=', 1)[0]];
      } else if (xs[0].includes('=')) {
        if (xs.some(x => !x.includes('='))) { gap('unsupported-env-declaration', line, [RULES.SECRET]); continue; }
        keys = xs.map(x => x.split('=', 1)[0]);
      } else {
        if (xs.length < 2) { gap('unsupported-env-declaration', line, [RULES.SECRET]); continue; }
        keys = [xs[0]];
      }
      if (keys.some(k => !KEY.test(k))) { gap('unsupported-variable-name', line, [RULES.SECRET]); continue; }
      if (keys.some(k => SENSITIVE.test(k.replace(/([A-Z])([A-Z][a-z])/g, '$1_$2').replace(/([a-z0-9])([A-Z])/g, '$1_$2')))) hit(RULES.SECRET, line, idx, 'sensitive-name-heuristic', 'medium', 'medium');
    }
    if (op === 'COPY' || op === 'ADD') {
      applicable.add(RULES.MODE);
      if (op === 'ADD') applicable.add(RULES.ADD);
      const p = splitFlags(body);
      const xs = p && operands(p.rest);
      // Unknown flags, invalid value forms, and missing sources are not safe results.
      const relevant = op === 'ADD' ? [RULES.MODE,RULES.ADD] : [RULES.MODE];
      const valueFlags = new Set(op === 'ADD' ? ['chmod','chown','checksum','exclude'] : ['chmod','chown','from','exclude']);
      const booleanFlags = new Set(op === 'ADD' ? ['link','keep-git-dir','unpack'] : ['link','parents']);
      if (!xs || xs.length < 2 || xs.some(x => !x) || [...p.flags].some(([k,v]) =>
        valueFlags.has(k) ? v === null : booleanFlags.has(k) ? v !== null && !['true','false'].includes(v) : true)) {
        gap('unsupported-copy-or-add', line, relevant); continue;
      }
      if (p.flags.has('chmod')) {
        const mode = assessMode(p.flags.get('chmod'));
        if (mode === null) gap('unsupported-copy-mode', line, [RULES.MODE]);
        if (mode === true) hit(RULES.MODE, line, idx, 'copy-add-permission-mode', 'medium', 'high');
      }
      if (op === 'ADD') {
        const sources = xs.slice(0, -1);
        for (const source of sources) {
          if (VAR.test(source)) { gap('unresolved-add-source', line, [RULES.ADD]); continue; }
          if (!REMOTE.test(source) && /[*?\[\]]/.test(source)) gap('wildcard-add-source', line, [RULES.ADD]);
          if (REMOTE.test(source)) {
            const checksum = p.flags.get('checksum');
            const verifiedSyntax = /^https?:\/\//i.test(source) && typeof checksum === 'string' && SHA256.test(checksum);
            if (!verifiedSyntax) hit(RULES.ADD, line, idx, 'remote-source-integrity-not-established', 'medium', 'high');
            else if (/^http:\/\//i.test(source)) hit(RULES.ADD, line, idx, 'cleartext-remote-source', 'medium', 'high');
          } else if (ARCHIVE.test(source) && p.flags.get('unpack') !== 'false') {
            hit(RULES.ADD, line, idx, 'possible-local-archive-extraction', 'low', 'medium');
          }
        }
      }
    }
    if (op === 'RUN') {
      applicable.add(RULES.MODE);
      // Only direct chmod; arbitrary shell and indirect behavior are out of scope.
      const p = splitFlags(body);
      if (!p || p.flags.size) { gap('opaque-run-options', line, [RULES.MODE]); continue; }
      const isJson = p.rest.startsWith('[');
      if (!isJson && stage.customShell) { gap('custom-shell-run', line, [RULES.MODE]); continue; }
      if (!isJson && /[;&|<>\x60$()#]/.test(p.rest)) { gap('opaque-run-shell', line, [RULES.MODE]); continue; }
      const xs = operands(p.rest);
      const c = directChmod(xs);
      if (!xs || !c.relevant || c.mode === null) { gap('opaque-or-unsupported-run', line, [RULES.MODE]); continue; }
      if (c.mode === true) hit(RULES.MODE, line, idx, 'direct-chmod-permission-mode', 'medium', isJson ? 'high' : 'medium');
    }
  }
  if (!stages.length) gap('no-build-stage', undefined);
  return finish();
}
