// c5-http-tls-check.mjs — Phase C5 SSRF-guarded passive target URL validator, DNS-rebinding guard,
// and security header evaluator. Owner-only, fail-closed behind CAP_LIVE_HTTP_TLS === '1'.
// Zero live requests performed in this module (pure validation + injectable DNS lookup).
import { isIP } from 'node:net';
import { lookup as defaultDnsLookup } from 'node:dns/promises';
import { assertCapability } from './capabilities.mjs';

const BLOCKED_HOSTS = new Set(['localhost', 'metadata.google.internal', 'metadata']);

function parseIpv4(ip) {
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const octets = m.slice(1).map(Number);
  if (octets.some((n) => n < 0 || n > 255)) return null;
  return octets;
}

function isBlockedIpv4(ip) {
  const o = parseIpv4(ip);
  if (!o) return true; // fail closed on unparseable IPv4
  const [a, b, c] = o;
  if (a === 0 || a === 10 || a === 127) return true;                 // unspecified, RFC1918, loopback
  if (a === 169 && b === 254) return true;                           // link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;                  // RFC1918
  if (a === 192 && b === 168) return true;                           // RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true;                 // CGNAT (RFC6598)
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;     // IETF protocol / TEST-NET-1
  if (a === 198 && (b === 18 || b === 19)) return true;              // benchmarking (RFC2544)
  if (a === 198 && b === 51 && c === 100) return true;               // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true;                // TEST-NET-3
  if (a >= 224) return true;                                         // multicast & reserved
  return false;
}

function expandIpv6(raw) {
  let ip = raw;
  const lastColon = ip.lastIndexOf(':');
  if (lastColon !== -1 && ip.includes('.')) {
    const v4 = parseIpv4(ip.slice(lastColon + 1));
    if (!v4) return null;
    const h1 = ((v4[0] << 8) | v4[1]).toString(16);
    const h2 = ((v4[2] << 8) | v4[3]).toString(16);
    ip = `${ip.slice(0, lastColon + 1)}${h1}:${h2}`;
  }
  const halves = ip.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const parts = halves.length === 2 ? [...left, ...Array(missing).fill('0'), ...right] : left;
  if (parts.length !== 8) return null;
  const hextets = parts.map((p) => (/^[0-9a-f]{1,4}$/.test(p) ? parseInt(p, 16) : -1));
  return hextets.some((h) => h < 0 || h > 0xffff) ? null : hextets;
}

export function isBlockedIp(rawIp) {
  if (typeof rawIp !== 'string' || rawIp.length === 0) return true;
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '');
  const fam = isIP(ip);
  if (fam === 4) return isBlockedIpv4(ip);
  if (fam !== 6) return true; // fail closed

  const h = expandIpv6(ip);
  if (!h) return true; // fail closed on unparseable IPv6
  const [h0, h1, h2, h3, h4, h5, h6, h7] = h;
  const zeroPrefix96 = h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0;

  if (zeroPrefix96) {
    // ::/128 (unspecified), ::1/128 (loopback), ::/96 (IPv4-compatible legacy)
    return true;
  }
  // ::ffff:0:0/96 (IPv4-mapped IPv6) — check embedded IPv4 address
  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0xffff) {
    return isBlockedIpv4(`${(h6 >> 8) & 255}.${h6 & 255}.${(h7 >> 8) & 255}.${h7 & 255}`);
  }
  // ::ffff:0:0:0/96 (IPv4-translated)
  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0xffff && h5 === 0) return true;
  // NAT64: 64:ff9b::/96 (well-known) and 64:ff9b:1::/48 (local-use)
  if (h0 === 0x0064 && h1 === 0xff9b && ((h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) || h2 === 0x0001)) return true;
  if (h0 === 0x2001 && h1 === 0x0000) return true; // Teredo (2001::/32)
  if (h0 === 0x2001 && h1 === 0x0db8) return true; // Documentation (2001:db8::/32)
  if (h0 === 0x2002) return true;                  // 6to4 (2002::/16)
  if ((h0 & 0xfe00) === 0xfc00) return true;       // ULA (fc00::/7)
  if ((h0 & 0xffc0) === 0xfe80) return true;       // Link-local (fe80::/10)
  if ((h0 & 0xff00) === 0xff00) return true;       // Multicast (ff00::/8)
  return false;
}

export function validateAuthorizedTargetUrl(rawUrl, allowlist = [], { env = process.env, isOwner = false, isAuthenticated = isOwner === true } = {}) {
  assertCapability('live_http_tls', env, { isOwner, isAuthenticated });
  if (typeof rawUrl !== 'string' || rawUrl.length === 0 || rawUrl.length > 512) {
    const e = new Error('Target URL must be a string <= 512 chars'); e.statusCode = 400; throw e;
  }
  let u;
  try { u = new URL(rawUrl); } catch {
    const e = new Error('Invalid target URL'); e.statusCode = 400; throw e;
  }
  if (u.protocol !== 'https:') {
    const e = new Error('Only HTTPS target URLs are permitted'); e.statusCode = 400; throw e;
  }
  if (u.username || u.password) {
    const e = new Error('Embedded URL credentials are prohibited'); e.statusCode = 400; throw e;
  }
  if (u.port && u.port !== '443') {
    const e = new Error('Only port 443 is permitted'); e.statusCode = 400; throw e;
  }
  const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (BLOCKED_HOSTS.has(host) || host.endsWith('.local') || host.endsWith('.internal') || host.endsWith('.localhost')) {
    const e = new Error('Blocked internal hostname'); e.statusCode = 403; throw e;
  }
  if (isIP(host) && isBlockedIp(host)) {
    const e = new Error('Blocked private/loopback/reserved IP address'); e.statusCode = 403; throw e;
  }
  const normalizedAllow = Array.isArray(allowlist) ? allowlist.map((h) => String(h).trim().toLowerCase()) : [];
  if (!normalizedAllow.includes(host)) {
    const e = new Error('Target host is not in the explicit owner allowlist'); e.statusCode = 403; throw e;
  }
  return { origin: u.origin, hostname: host, pathname: u.pathname || '/' };
}

/**
 * Resolves all A/AAAA records for an allowlisted target and fails closed if ANY record
 * resolves to a private, loopback, link-local, CGNAT, multicast, reserved, or IPv4-mapped
 * private IPv6 address. Returns a pinned IP address so callers prevent DNS rebinding by
 * connecting to pinnedAddress with TLS SNI (servername = hostname) and Host header.
 */
export async function resolveAndVerifyTarget(
  rawUrl,
  allowlist = [],
  { env = process.env, isOwner = false, isAuthenticated = isOwner === true, lookupFn = defaultDnsLookup } = {}
) {
  const target = validateAuthorizedTargetUrl(rawUrl, allowlist, { env, isOwner, isAuthenticated });
  if (isIP(target.hostname)) {
    if (isBlockedIp(target.hostname)) {
      const e = new Error('Blocked private/loopback/reserved IP address'); e.statusCode = 403; throw e;
    }
    return { ...target, pinnedAddress: target.hostname, pinnedFamily: isIP(target.hostname), resolvedCount: 1 };
  }
  let records;
  try {
    records = await lookupFn(target.hostname, { all: true, verbatim: true });
  } catch {
    const e = new Error('DNS resolution failed for target host'); e.statusCode = 502; throw e;
  }
  if (!Array.isArray(records) || records.length === 0) {
    const e = new Error('Target host resolved to zero addresses'); e.statusCode = 403; throw e;
  }
  for (const rec of records) {
    if (!rec?.address || isBlockedIp(rec.address)) {
      const e = new Error(`Target host resolved to blocked IP: ${String(rec?.address || 'unknown')}`);
      e.statusCode = 403;
      throw e;
    }
  }
  const primary = records[0];
  return {
    ...target,
    pinnedAddress: primary.address,
    pinnedFamily: primary.family || isIP(primary.address),
    resolvedCount: records.length,
  };
}

/**
 * Builds strict non-redirecting passive TLS/HTTP request options bound to the pinned IP.
 */
export function buildSafePassiveRequestOptions(pinnedTarget, { timeoutMs = 5000, maxBytes = 64 * 1024 } = {}) {
  if (!pinnedTarget?.pinnedAddress || isBlockedIp(pinnedTarget.pinnedAddress)) {
    const e = new Error('Pinned address missing or blocked'); e.statusCode = 403; throw e;
  }
  const boundedTimeout = Math.min(Math.max(Number(timeoutMs) || 5000, 500), 10000);
  const boundedBytes = Math.min(Math.max(Number(maxBytes) || 65536, 1024), 128 * 1024);
  return Object.freeze({
    method: 'HEAD',
    hostname: pinnedTarget.pinnedAddress,
    port: 443,
    path: pinnedTarget.pathname || '/',
    servername: pinnedTarget.hostname, // TLS SNI & cert verification against hostname
    rejectUnauthorized: true,          // Strict TLS certificate validation
    redirect: 'error',                 // Never follow redirects (prevents redirect SSRF)
    followRedirects: false,
    timeoutMs: boundedTimeout,
    maxBytes: boundedBytes,
    headers: Object.freeze({
      Host: pinnedTarget.hostname,
      'User-Agent': 'SentinelAudit-PassiveCheck/1.0',
      Accept: '*/*',
    }),
  });
}

export function evaluateSecurityHeaders(headers = {}) {
  const lower = Object.create(null);
  for (const [k, v] of Object.entries(headers || {})) lower[k.toLowerCase()] = String(v);
  const findings = [];
  if (!lower['strict-transport-security']) {
    findings.push({
      ruleId: 'SA-HDR-01',
      severity: 'medium',
      title: 'Missing Strict-Transport-Security',
      remediation: 'Add header: Strict-Transport-Security: max-age=31536000 (enable includeSubDomains/preload only after confirming all subdomains serve HTTPS).',
      origin: 'passive_http_tls',
    });
  }
  if (!lower['content-security-policy']) {
    findings.push({
      ruleId: 'SA-HDR-02',
      severity: 'medium',
      title: 'Missing Content-Security-Policy',
      remediation: 'Define a restrictive Content-Security-Policy header limiting script-src, object-src, base-uri, and frame-ancestors.',
      origin: 'passive_http_tls',
    });
  }
  if ((lower['x-content-type-options'] || '').toLowerCase() !== 'nosniff') {
    findings.push({
      ruleId: 'SA-HDR-03',
      severity: 'low',
      title: 'Missing or weak X-Content-Type-Options',
      remediation: 'Set header: X-Content-Type-Options: nosniff on all HTTP responses.',
      origin: 'passive_http_tls',
    });
  }
  if (!lower['x-frame-options'] && !/frame-ancestors/i.test(lower['content-security-policy'] || '')) {
    findings.push({
      ruleId: 'SA-HDR-04',
      severity: 'low',
      title: 'Missing clickjacking protection',
      remediation: 'Set X-Frame-Options: DENY (or SAMEORIGIN) and/or CSP frame-ancestors \'none\'.',
      origin: 'passive_http_tls',
    });
  }
  return { origin: 'passive_http_tls', syntheticDemo: false, findings };
}
