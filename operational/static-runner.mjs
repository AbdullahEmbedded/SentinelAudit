// static-runner.mjs â€” Phase C2 owner-only wrapper around the 4 existing pure-JS static analyzers.
// Reuses reviewed candidates/google-65 modules verbatim (zero rebuilding, zero binaries, zero network).
import { assertCapability } from './capabilities.mjs';
import { dependencies } from '../release/apps/api/dist/services/offline/dependencies.mjs';
import { openapi } from '../release/apps/api/dist/services/offline/openapi.mjs';
import { configuration } from '../release/apps/api/dist/services/offline/configuration.mjs';
import { scanDockerfileExpansion, LIMITS as DOCKER_LIMITS } from '../release/apps/api/dist/services/docker-expansion/dockerfile-expansion.mjs';

export const MAX_TEXT_BYTES = Object.freeze({
  static_dockerfile: DOCKER_LIMITS.bytes, // 256 KiB
  static_deps: 64 * 1024,                 // 64 KiB
  static_openapi: 128 * 1024,             // 128 KiB
  static_config: 64 * 1024,               // 64 KiB
});

function validateText(id, text) {
  if (typeof text !== 'string' || text.length === 0) {
    const err = new Error('Input text must be a non-empty string');
    err.statusCode = 400;
    throw err;
  }
  if (text.includes('\0')) {
    const err = new Error('Input contains prohibited null byte');
    err.statusCode = 400;
    throw err;
  }
  const bytes = Buffer.byteLength(text, 'utf8');
  if (bytes > MAX_TEXT_BYTES[id]) {
    const err = new Error(`Input exceeds limit (${bytes} > ${MAX_TEXT_BYTES[id]} bytes)`);
    err.statusCode = 413;
    throw err;
  }
  return bytes;
}

function formatOfflineResult(capability, raw, bytes) {
  if (raw?.rejected === true) {
    const err = new Error(`Input structure was rejected by ${raw?.tool || capability} analyzer`);
    err.statusCode = 400;
    throw err;
  }
  let findings = [];
  let gapCount = 0;
  if (Array.isArray(raw?.rules)) {
    for (const r of raw.rules) {
      if (r?.gaps > 0) gapCount += r.gaps;
      if (r?.flags > 0) {
        findings.push({
          ruleId: r.id ?? 'UNKNOWN',
          title: r.title ?? 'Observation',
          severity: r.severity ?? 'info',
          state: 'flagged',
          evidence: `${r.flags} flagged across ${r.observations} observation(s) (coverage: ${r.coverage ?? 'evaluated-subset'})`,
          remediation: r.remedy ?? '',
          origin: 'native_static_analysis',
        });
      }
    }
  } else if (Array.isArray(raw?.findings)) {
    findings = raw.findings.map((f) => ({
      ruleId: f.ruleId ?? f.id ?? 'UNKNOWN',
      title: f.title ?? 'Observation',
      severity: f.severity ?? 'info',
      state: f.state ?? 'flagged',
      evidence: f.evidence ?? '',
      remediation: f.remediation ?? f.recommendation ?? '',
      origin: 'native_static_analysis',
    }));
    gapCount = findings.filter((f) => f.state === 'gap').length;
  }
  return {
    capability,
    origin: 'native_static_analysis',
    syntheticDemo: false,
    inputBytes: bytes,
    analyzedAt: new Date().toISOString(),
    rawStatus: raw?.status ?? (raw?.rejected ? 'rejected' : 'reviewed'),
    ruleCount: Array.isArray(raw?.rules) ? raw.rules.length : findings.length,
    flaggedCount: findings.length,
    gapCount,
    findings,
    raw,
  };
}

// Safe, input-derived evidence enrichment for existing accepted rule IDs only.
// Never creates new findings or fabricates CVEs/CWEs; never echoes sensitive config values.
function enrichDockerfileFindings(text, findings) {
  const lines = text.split(/\r?\n/);
  const fromHits = [];
  const userHits = [];
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (/^FROM\s+/i.test(trimmed) && !/@sha256:[a-f0-9]{64}/i.test(trimmed)) {
      fromHits.push(`Line ${i + 1}: ${trimmed.slice(0, 120)}`);
    }
    if (/^USER\s+/i.test(trimmed)) {
      userHits.push(`Line ${i + 1}: ${trimmed.slice(0, 100)}`);
    }
  }
  return findings.map((f) => {
    const rid = String(f.ruleId || '');
    const titleLower = String(f.title || '').toLowerCase();
    if (fromHits.length > 0 && (rid.includes('02') || titleLower.includes('digest') || titleLower.includes('pin') || titleLower.includes('from') || titleLower.includes('tag'))) {
      return {
        ...f,
        location: fromHits[0].split(':')[0],
        evidence: f.evidence || fromHits.slice(0, 3).join(' | '),
        codeExample: 'FROM node:22-alpine@sha256:<64-hex-digest>\nUSER node',
        impact: 'Unpinned mutable base image tags can change silently between builds, introducing supply-chain risk.',
      };
    }
    if (titleLower.includes('root') || titleLower.includes('user')) {
      return {
        ...f,
        location: userHits[0]?.split(':')[0] || 'Dockerfile (final stage)',
        evidence: f.evidence || (userHits.length ? userHits.slice(0, 3).join(' | ') : 'No non-root USER directive detected in final stage.'),
        codeExample: 'USER 65534:65534',
        impact: 'Running container processes as root increases blast radius if the application is compromised.',
      };
    }
    return f;
  });
}

function sanitizeUrlForEvidence(raw) {
  const s = String(raw ?? '').trim();
  const hasGitPlus = /^git\+/i.test(s);
  const candidate = hasGitPlus ? s.slice(4) : s;
  try {
    const u = new URL(candidate);
    const cleaned = `${u.protocol}//${u.host}${u.pathname}`;
    return (hasGitPlus ? `git+${cleaned}` : cleaned).slice(0, 80);
  } catch {
    return s.replace(/\/\/[^@/\s]+@/g, '//[redacted]@').split(/[?#]/)[0].slice(0, 80);
  }
}

function enrichDepsEvidence(format, text, findings) {
  let obj;
  try { obj = JSON.parse(text); } catch { return findings; }
  const riskyPkgs = [];
  const sections = format === 'composer'
    ? [obj.require, obj['require-dev']]
    : [obj.dependencies, obj.devDependencies, obj.optionalDependencies];
  for (const sec of sections) {
    if (!sec || typeof sec !== 'object' || Array.isArray(sec)) continue;
    for (const [pkg, ver] of Object.entries(sec)) {
      const v = String(ver ?? '');
      if (v === '*' || v.toLowerCase() === 'latest') {
        riskyPkgs.push(`${pkg}@${v}`);
      } else if (/^git\+/i.test(v) || /^https?:\/\//i.test(v)) {
        riskyPkgs.push(`${pkg}@${sanitizeUrlForEvidence(v)}`);
      }
    }
  }
  const hooks = [];
  if (obj.scripts && typeof obj.scripts === 'object' && !Array.isArray(obj.scripts)) {
    for (const h of ['preinstall', 'install', 'postinstall', 'prepare']) {
      if (obj.scripts[h]) hooks.push(h);
    }
  }
  return findings.map((f) => {
    const t = `${f.ruleId} ${f.title}`.toLowerCase();
    const parts = [];
    if (riskyPkgs.length > 0 && (t.includes('wild') || t.includes('mutab') || t.includes('pin') || t.includes('remote') || t.includes('insecure') || t.includes('url') || t.includes('dep'))) {
      parts.push(`Affected: ${riskyPkgs.slice(0, 6).join(', ')}${riskyPkgs.length > 6 ? ` (+${riskyPkgs.length - 6} more)` : ''}`);
    }
    if (hooks.length > 0 && (t.includes('script') || t.includes('lifecycle') || t.includes('install'))) {
      parts.push(`Lifecycle hooks: ${hooks.join(', ')}`);
    }
    if (parts.length === 0) return f;
    return {
      ...f,
      evidence: `${f.evidence ? f.evidence + ' · ' : ''}${parts.join(' · ')}`,
      codeExample: hooks.length > 0 && t.includes('script') ? 'npm ci --ignore-scripts' : '"package": "1.2.3" (exact pin + committed lockfile)',
    };
  });
}

function enrichOpenApiEvidence(text, findings) {
  let obj;
  try { obj = JSON.parse(text); } catch { return findings; }
  const httpServers = (Array.isArray(obj.servers) ? obj.servers : [])
    .map((s) => String(s?.url || ''))
    .filter((u) => /^http:\/\//i.test(u))
    .map((u) => sanitizeUrlForEvidence(u));
  const rootSecured = Array.isArray(obj.security) && obj.security.length > 0;
  const openOps = [];
  if (obj.paths && typeof obj.paths === 'object' && !Array.isArray(obj.paths)) {
    for (const [p, ops] of Object.entries(obj.paths)) {
      if (!ops || typeof ops !== 'object' || Array.isArray(ops)) continue;
      for (const m of ['get', 'post', 'put', 'patch', 'delete']) {
        const op = ops[m];
        if (!op || typeof op !== 'object') continue;
        const hasOpSec = Array.isArray(op.security) && op.security.length > 0;
        const explicitlyEmpty = Array.isArray(op.security) && op.security.length === 0;
        if (explicitlyEmpty || (!hasOpSec && !rootSecured)) {
          openOps.push(`${m.toUpperCase()} ${p}`);
        }
      }
    }
  }
  return findings.map((f) => {
    const t = `${f.ruleId} ${f.title}`.toLowerCase();
    if (httpServers.length > 0 && (t.includes('http') || t.includes('tls') || t.includes('cleartext') || t.includes('server') || t.includes('transport'))) {
      return {
        ...f,
        evidence: `${f.evidence ? f.evidence + ' · ' : ''}Servers: ${httpServers.slice(0, 4).join(', ')}`,
        codeExample: '"servers": [{ "url": "https://api.example.com" }]',
      };
    }
    if (openOps.length > 0 && (t.includes('auth') || t.includes('security') || t.includes('unauth'))) {
      return {
        ...f,
        evidence: `${f.evidence ? f.evidence + ' · ' : ''}Operations: ${openOps.slice(0, 6).join(', ')}${openOps.length > 6 ? ` (+${openOps.length - 6} more)` : ''}`,
        codeExample: '"security": [{ "bearerAuth": [] }]',
      };
    }
    return f;
  });
}

function enrichConfigEvidence(profile, text, findings) {
  let obj;
  try { obj = JSON.parse(text); } catch { return findings; }
  const isSpring = profile === 'spring';
  const lookup = isSpring
    ? {
        'SA-CFG-01': { key: 'debug', rec: 'debug=false' },
        'SA-CFG-02': { key: 'server.servlet.session.cookie.secure', rec: 'server.servlet.session.cookie.secure=true' },
        'SA-CFG-03': { key: 'server.servlet.session.cookie.http-only', rec: 'server.servlet.session.cookie.http-only=true' },
      }
    : {
        'SA-CFG-01': { key: 'DEBUG', rec: 'DEBUG = False' },
        'SA-CFG-02': { key: 'SESSION_COOKIE_SECURE', rec: 'SESSION_COOKIE_SECURE = True' },
        'SA-CFG-03': { key: 'CSRF_COOKIE_HTTPONLY', rec: 'CSRF_COOKIE_HTTPONLY = True' },
      };
  return findings.map((f) => {
    const meta = lookup[f.ruleId];
    if (!meta) return f;
    const rawVal = obj[meta.key];
    const shownVal = typeof rawVal === 'boolean' || typeof rawVal === 'number' ? String(rawVal) : (rawVal === undefined ? 'unset' : '[redacted]');
    return {
      ...f,
      location: `${isSpring ? 'Spring Boot' : 'Django'} config: ${meta.key}`,
      evidence: `${f.evidence ? f.evidence + ' · ' : ''}${meta.key} = ${shownVal}`,
      codeExample: meta.rec,
      ...(isSpring && f.ruleId === 'SA-CFG-02'
        ? { remediation: 'Set server.servlet.session.cookie.secure=true in Spring Boot production configuration and verify HTTPS termination.' }
        : isSpring && f.ruleId === 'SA-CFG-03'
        ? { remediation: 'Set server.servlet.session.cookie.http-only=true in Spring Boot production configuration.' }
        : {}),
    };
  });
}

export function runStaticAnalysis({ capability, text, format, profile, env = process.env, isOwner = false, isAuthenticated = isOwner === true }) {
  assertCapability(capability, env, { isOwner, isAuthenticated });
  const bytes = validateText(capability, text);

  try {
    if (capability === 'static_dockerfile') {
      const raw = scanDockerfileExpansion(text);
      const rawFindings = Array.isArray(raw?.findings) ? raw.findings : [];
      const baseFindings = rawFindings.map((f) => ({
        ruleId: f.ruleId ?? f.code ?? f.id ?? 'SA-DF',
        title: f.title ?? f.message ?? 'Dockerfile observation',
        severity: f.severity ?? 'medium',
        state: 'flagged',
        evidence: f.evidence ?? f.line ?? '',
        remediation: f.remediation ?? f.recommendation ?? 'Review Dockerfile stage and USER directives.',
        origin: 'native_static_analysis',
      }));
      const findings = enrichDockerfileFindings(text, baseFindings);
      return {
        capability,
        origin: 'native_static_analysis',
        syntheticDemo: false,
        inputBytes: bytes,
        analyzedAt: new Date().toISOString(),
        rawStatus: raw?.status ?? 'completed',
        ruleCount: findings.length,
        flaggedCount: findings.length,
        gapCount: 0,
        findings,
        raw,
      };
    }

    if (capability === 'static_deps') {
      if (format !== 'npm' && format !== 'composer') {
        const err = new Error('format must be "npm" or "composer"');
        err.statusCode = 400;
        throw err;
      }
      JSON.parse(text);
      const formatted = formatOfflineResult(capability, dependencies(format, text), bytes);
      formatted.findings = enrichDepsEvidence(format, text, formatted.findings);
      return formatted;
    }

    if (capability === 'static_openapi') {
      JSON.parse(text);
      const formatted = formatOfflineResult(capability, openapi(text), bytes);
      formatted.findings = enrichOpenApiEvidence(text, formatted.findings);
      return formatted;
    }

    if (capability === 'static_config') {
      if (profile !== 'django' && profile !== 'spring') {
        const err = new Error('profile must be "django" or "spring"');
        err.statusCode = 400;
        throw err;
      }
      JSON.parse(text);
      const mappedProfile = profile === 'django' ? 'django-json-v1' : 'spring-json-v1';
      const formatted = formatOfflineResult(capability, configuration(mappedProfile, text), bytes);
      formatted.findings = enrichConfigEvidence(profile, text, formatted.findings);
      return formatted;
    }
  } catch (err) {
    if (err.statusCode) throw err;
    const wrapped = new Error(`Static analysis rejected input: ${err.message || 'invalid input'}`);
    wrapped.statusCode = 400;
    throw wrapped;
  }

  const err = new Error(`Unsupported static capability: ${capability}`);
  err.statusCode = 400;
  throw err;
}
