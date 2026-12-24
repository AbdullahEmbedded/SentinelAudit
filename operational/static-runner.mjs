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

export function runStaticAnalysis({ capability, text, format, profile, env = process.env, isOwner = false }) {
  assertCapability(capability, env, { isOwner });
  const bytes = validateText(capability, text);

  try {
    if (capability === 'static_dockerfile') {
      const raw = scanDockerfileExpansion(text);
      const rawFindings = Array.isArray(raw?.findings) ? raw.findings : [];
      const findings = rawFindings.map((f) => ({
        ruleId: f.ruleId ?? f.code ?? f.id ?? 'SA-DF',
        title: f.title ?? f.message ?? 'Dockerfile observation',
        severity: f.severity ?? 'medium',
        state: 'flagged',
        remediation: f.remediation ?? f.recommendation ?? 'Review Dockerfile stage and USER directives.',
        origin: 'native_static_analysis',
      }));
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
      return formatOfflineResult(capability, dependencies(format, text), bytes);
    }

    if (capability === 'static_openapi') {
      JSON.parse(text);
      return formatOfflineResult(capability, openapi(text), bytes);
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
      // Framework-specific remediation correction (Spring Boot must never cite Django CSRF cookies)
      if (profile === 'spring') {
        formatted.findings = formatted.findings.map((f) =>
          f.ruleId === 'SA-CFG-02'
            ? { ...f, remediation: 'Set server.servlet.session.cookie.secure=true in Spring Boot production configuration and verify HTTPS termination.' }
            : f.ruleId === 'SA-CFG-03'
            ? { ...f, remediation: 'Set server.servlet.session.cookie.http-only=true in Spring Boot production configuration.' }
            : f
        );
      }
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
