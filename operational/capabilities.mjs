// capabilities.mjs — Fail-closed granular capability registry for Option C operational platform.
// Every capability defaults to FALSE and requires exact environment flag === '1'.
// Docker-independent capabilities are available to every authenticated, non-suspended Google user.
// Owner-exclusive capabilities (personal local Docker worker) additionally require isOwner === true.
// Never mutates process.env, never enables scanners implicitly, zero network/FS side effects.

export const CAPABILITY_FLAGS = Object.freeze({
  static_dockerfile:    'CAP_STATIC_DOCKERFILE',
  static_deps:          'CAP_STATIC_DEPS',
  static_openapi:       'CAP_STATIC_OPENAPI',
  static_config:        'CAP_STATIC_CONFIG',
  import_reports:       'CAP_IMPORT_REPORTS',
  worker_gitleaks:      'CAP_WORKER_GITLEAKS',
  live_http_tls:        'CAP_LIVE_HTTP_TLS',
  automated_assessment: 'CAP_AUTOMATED_ASSESSMENT',
});

export const OWNER_ONLY_CAPABILITIES = new Set(['worker_gitleaks']);

export function listCapabilities(env = process.env, { isOwner = false, isAuthenticated = isOwner === true } = {}) {
  const result = {};
  for (const [id, envKey] of Object.entries(CAPABILITY_FLAGS)) {
    const enabledByFlag = env?.[envKey] === '1';
    const ownerOnly = OWNER_ONLY_CAPABILITIES.has(id);
    const allowedForUser = ownerOnly ? isOwner === true : isAuthenticated === true || isOwner === true;
    result[id] = {
      envKey,
      enabled: enabledByFlag && allowedForUser,
      ownerOnly,
      execution: id === 'worker_gitleaks' ? 'local_worker' : 'serverless_pure_js',
    };
  }
  return Object.freeze(result);
}

export function isCapabilityEnabled(id, env = process.env, { isOwner = false, isAuthenticated = isOwner === true } = {}) {
  if (!Object.prototype.hasOwnProperty.call(CAPABILITY_FLAGS, id)) return false;
  if (OWNER_ONLY_CAPABILITIES.has(id)) {
    if (isOwner !== true) return false;
  } else if (isAuthenticated !== true && isOwner !== true) {
    return false;
  }
  return env?.[CAPABILITY_FLAGS[id]] === '1';
}

export function assertCapability(id, env = process.env, { isOwner = false, isAuthenticated = isOwner === true } = {}) {
  if (!isCapabilityEnabled(id, env, { isOwner, isAuthenticated })) {
    const err = new Error(`Capability unavailable: ${id}`);
    err.statusCode = 403;
    throw err;
  }
}
