// capabilities.mjs — Fail-closed granular capability registry for Option C operational platform.
// Every capability defaults to FALSE and requires BOTH:
//   1. Exact environment flag === '1'
//   2. Verified owner identity (isOwner === true) for Phase C2-C7 owner-only rollouts.
// Never mutates process.env, never enables scanners implicitly, zero network/FS side effects.

export const CAPABILITY_FLAGS = Object.freeze({
  static_dockerfile: 'CAP_STATIC_DOCKERFILE',
  static_deps:       'CAP_STATIC_DEPS',
  static_openapi:    'CAP_STATIC_OPENAPI',
  static_config:     'CAP_STATIC_CONFIG',
  import_reports:    'CAP_IMPORT_REPORTS',
  worker_gitleaks:      'CAP_WORKER_GITLEAKS',
  live_http_tls:        'CAP_LIVE_HTTP_TLS',
  automated_assessment: 'CAP_AUTOMATED_ASSESSMENT',
});

export function listCapabilities(env = process.env, { isOwner = false } = {}) {
  const result = {};
  for (const [id, envKey] of Object.entries(CAPABILITY_FLAGS)) {
    const enabledByFlag = env?.[envKey] === '1';
    result[id] = {
      envKey,
      enabled: enabledByFlag && isOwner === true,
      ownerOnly: true,
      execution: id === 'worker_gitleaks' ? 'local_worker' : 'serverless_pure_js',
    };
  }
  return Object.freeze(result);
}

export function isCapabilityEnabled(id, env = process.env, { isOwner = false } = {}) {
  if (!Object.prototype.hasOwnProperty.call(CAPABILITY_FLAGS, id)) return false;
  if (isOwner !== true) return false;
  return env?.[CAPABILITY_FLAGS[id]] === '1';
}

export function assertCapability(id, env = process.env, { isOwner = false } = {}) {
  if (!isCapabilityEnabled(id, env, { isOwner })) {
    const err = new Error(`Capability unavailable: ${id}`);
    err.statusCode = 403;
    throw err;
  }
}
