// c5-transport.mjs — Phase C5 bounded passive HTTP/TLS executor.
// Enforces DNS validation & IP pinning directly inside the Node HTTPS transport via custom lookup,
// strict TLS certificate verification (rejectUnauthorized: true), zero redirect following (refuses 3xx),
// hard timeout (default 5000ms, max 10000ms), and bounded response drain (HEAD / <= 64 KiB).
import https from 'node:https';
import {
  resolveAndVerifyTarget,
  buildSafePassiveRequestOptions,
  evaluateSecurityHeaders,
  isBlockedIp,
} from './c5-http-tls-check.mjs';
import { normalizeUnifiedFindings } from './unified-report.mjs';

export function parseAllowlist(env = process.env) {
  const raw = String(env?.SA_PASSIVE_ALLOWLIST || '').trim();
  if (!raw) return [];
  return raw
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter((h) => h.length > 0 && h.length <= 253);
}

/**
 * Executes a single bounded passive HTTPS HEAD request pinned to the verified resolved IP.
 * No second DNS lookup can occur because the custom lookup callback returns the pinned IP verbatim.
 * Any 3xx redirect is refused immediately and reported as a non-followed redirect finding.
 */
export async function executePassiveHttpTlsCheck({
  targetUrl,
  allowlist,
  env = process.env,
  isOwner = false,
  isAuthenticated = isOwner === true,
  lookupFn,
  httpsRequest = https.request,
  timeoutMs = 5000,
} = {}) {
  const effectiveAllowlist = Array.isArray(allowlist) ? allowlist : parseAllowlist(env);
  const pinned = await resolveAndVerifyTarget(targetUrl, effectiveAllowlist, {
    env,
    isOwner,
    isAuthenticated,
    ...(lookupFn ? { lookupFn } : {}),
  });
  if (isBlockedIp(pinned.pinnedAddress)) {
    const e = new Error('Pinned IP address is blocked'); e.statusCode = 403; throw e;
  }
  const safeOpts = buildSafePassiveRequestOptions(pinned, { timeoutMs, maxBytes: 64 * 1024 });

  const startedAt = Date.now();
  const transportResult = await new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      if (err) reject(err);
      else resolve(val);
    };

    const req = httpsRequest(
      {
        method: safeOpts.method,
        hostname: safeOpts.servername,
        port: safeOpts.port,
        path: safeOpts.path,
        servername: safeOpts.servername,
        rejectUnauthorized: true,
        headers: safeOpts.headers,
        agent: false, // Never reuse pooled sockets across distinct pinned targets
        lookup: (_host, opts, cb) => {
          // Strict DNS-rebinding prevention: always return the already-verified pinned IP.
          if (opts && opts.all) {
            return cb(null, [{ address: pinned.pinnedAddress, family: pinned.pinnedFamily }]);
          }
          return cb(null, pinned.pinnedAddress, pinned.pinnedFamily);
        },
        timeout: safeOpts.timeoutMs,
      },
      (res) => {
        const statusCode = res.statusCode || 0;
        const headers = res.headers || {};
        const sock = res.socket;
        let tls = null;
        if (sock && typeof sock.getPeerCertificate === 'function') {
          const cert = sock.getPeerCertificate();
          const validTo = cert?.valid_to ? new Date(cert.valid_to) : null;
          const daysRemaining = validTo && !Number.isNaN(validTo.getTime())
            ? Math.floor((validTo.getTime() - Date.now()) / 86400000)
            : null;
          tls = {
            protocol: typeof sock.getProtocol === 'function' ? sock.getProtocol() : null,
            authorized: sock.authorized === true,
            subjectCN: cert?.subject?.CN || null,
            issuerCN: cert?.issuer?.CN || null,
            validTo: validTo && !Number.isNaN(validTo.getTime()) ? validTo.toISOString() : null,
            daysRemaining,
          };
        }
        // Never follow redirects and never buffer large response bodies
        res.destroy();
        if (statusCode >= 300 && statusCode < 400) {
          return finish(null, { statusCode, headers, tls, redirectRefused: true });
        }
        return finish(null, { statusCode, headers, tls, redirectRefused: false });
      }
    );

    req.on('timeout', () => {
      req.destroy(Object.assign(new Error('Passive check timed out'), { statusCode: 504 }));
    });
    req.on('error', (err) => {
      const statusCode = err?.statusCode || 502;
      const wrapped = new Error(`Passive TLS/HTTP check failed: ${err?.code || err?.message || 'network_error'}`);
      wrapped.statusCode = statusCode;
      finish(wrapped);
    });
    req.end();
  });

  const evalResult = evaluateSecurityHeaders(transportResult.headers);
  const findings = [...evalResult.findings];
  if (transportResult.redirectRefused) {
    findings.push({
      ruleId: 'SA-HDR-REDIR',
      severity: 'info',
      title: `Redirect response (${transportResult.statusCode}) was intentionally not followed`,
      remediation: 'Verify final canonical target URL and allowlist it explicitly if assessment is needed.',
      origin: 'passive_http_tls',
    });
  }
  if (transportResult.tls?.daysRemaining !== null && transportResult.tls?.daysRemaining < 14) {
    findings.push({
      ruleId: 'SA-TLS-EXP',
      severity: transportResult.tls.daysRemaining < 0 ? 'high' : 'medium',
      title: `TLS certificate expires in ${transportResult.tls.daysRemaining} day(s)`,
      remediation: 'Renew the TLS certificate before expiry.',
      origin: 'passive_http_tls',
    });
  }
  if (transportResult.tls?.protocol && !['TLSv1.2', 'TLSv1.3'].includes(transportResult.tls.protocol)) {
    findings.push({
      ruleId: 'SA-TLS-PROTO',
      severity: 'high',
      title: `Weak or legacy TLS protocol negotiated: ${transportResult.tls.protocol}`,
      remediation: 'Disable TLS 1.0/1.1 and enforce TLS 1.2+.',
      origin: 'passive_http_tls',
    });
  }

  const durationMs = Math.max(0, Date.now() - startedAt);
  const rawHeaders = transportResult.headers || {};
  const headerKeys = [
    'strict-transport-security',
    'content-security-policy',
    'x-content-type-options',
    'x-frame-options',
    'referrer-policy',
    'permissions-policy',
  ];
  const observedHeaders = {};
  for (const k of headerKeys) {
    const val = rawHeaders[k];
    observedHeaders[k] = val !== undefined ? String(val).slice(0, 240) : null;
  }
  const checks = {
    completed: [
      'HTTPS HEAD transport (pinned IP, no DNS rebinding)',
      'TLS certificate validation (rejectUnauthorized: true)',
      'Security header inspection (HSTS, CSP, X-Content-Type-Options, X-Frame-Options)',
    ],
    skipped: [
      'Response body & cookie inspection (HEAD-only passive check)',
      ...(transportResult.redirectRefused ? ['Redirect following (intentionally refused to prevent SSRF)'] : []),
    ],
    unavailable: transportResult.tls ? [] : ['Peer TLS certificate details (not exposed by transport)'],
  };
  const limitations = [
    'Passive HEAD-only observation against an owner-allowlisted origin.',
    'Does not probe authenticated endpoints, response bodies, or application business logic.',
  ];

  return normalizeUnifiedFindings({
    capability: 'live_http_tls',
    origin: 'passive_http_tls',
    syntheticDemo: false,
    checkedAt: new Date().toISOString(),
    inputBytes: 0,
    target: {
      origin: pinned.origin,
      hostname: pinned.hostname,
      pinnedAddress: pinned.pinnedAddress,
      statusCode: transportResult.statusCode,
      durationMs,
      redirectRefused: transportResult.redirectRefused,
      tls: transportResult.tls,
      observedHeaders,
      checks,
      limitations,
    },
    findings,
  });
}
