import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { destinationScope, evaluateOfflinePolicy, readMetadataOutcome } from './services/outbound-policy.js';
import type { OfflinePolicyRecord } from './services/outbound-policy.js';

const tenantId = '11111111-1111-4111-8111-111111111111';
const auditId = '22222222-2222-4222-8222-222222222222';
const requesterId = '33333333-3333-4333-8333-333333333333';
const other = '44444444-4444-4444-8444-444444444444';
const destination = 'https://site.example.invalid/Team';
const request = { auditId, tenantId, requesterId, destination };
const actor = { id: requesterId, tenantId, role: 'auditor', identity: 'authenticated' } as const;
const audit = {
  id: auditId, ownerId: requesterId, tenantId, mode: 'url_only', acknowledged: true, target: destination,
} as const;
const authority = { ...request, evidence: 'synthetic', validFromMs: 100, expiresAtMs: 200, revoked: false } as const;
const record = { request, actor, audit, authority, nowMs: 100 } satisfies OfflinePolicyRecord;

describe('synthetic authorization only', () => {
  it.each(['url_only', 'source_and_url'])('matches exact owner and scope for %s', mode => {
    expect(evaluateOfflinePolicy({ ...record, audit: { ...audit, mode },
      request: { ...request, destination: 'HTTPS://SITE.EXAMPLE.INVALID:443/Team' } }))
      .toEqual({ state: 'synthetic_match' });
  });

  it.each([
    ['missing actor', { actor: undefined }],
    ['invalid requester', { actor: { ...actor, id: '' } }],
    ['missing owner', { audit: { ...audit, ownerId: null } }],
    ['unsupported role', { actor: { ...actor, role: 'unknown' } }],
    ['other tenant', { actor: { ...actor, tenantId: other } }],
    ['other owner', { audit: { ...audit, ownerId: other } }],
    ['other audit', { request: { ...request, auditId: other } }],
    ['wrong grant tenant', { authority: { ...authority, tenantId: other } }],
    ['wrong grant audit', { authority: { ...authority, auditId: other } }],
    ['wrong grant requester', { authority: { ...authority, requesterId: other } }],
    ['viewer', { actor: { ...actor, role: 'viewer' } }],
    ['no consent', { audit: { ...audit, acknowledged: false } }],
    ['missing consent', { audit: { ...audit, acknowledged: undefined } }],
    ['no external evidence', { authority: null }],
    ['expired at boundary', { nowMs: 200 }],
    ['future authority', { nowMs: 99 }],
    ['invalid clock', { nowMs: NaN }],
    ['invalid interval', { authority: { ...authority, expiresAtMs: 99 } }],
    ['revoked', { authority: { ...authority, revoked: true } }],
    ['unknown revocation', { authority: { ...authority, revoked: undefined } }],
    ['malformed revocation', { authority: { ...authority, revoked: 'false' } }],
    ['development admin', { actor: { ...actor, identity: 'development', role: 'admin' } }],
    ['source only', { audit: { ...audit, mode: 'source_code' } }],
    ['malformed target', { audit: { ...audit, target: 'SECRET' } }],
    ['different grant path', { authority: { ...authority, destination: destination + '/child' } }],
  ] as const)('denies %s', (_, change) => {
    const decision = evaluateOfflinePolicy({ ...record, ...change });
    expect(decision.state).toBe('denied');
    expect(JSON.stringify(decision)).not.toContain('SECRET');
    expect(readMetadataOutcome(decision)).toEqual(decision);
  });

  it('denies the reserved local admin even with matching synthetic records', () => {
    const id = '00000000-0000-0000-0000-000000000001';
    expect(evaluateOfflinePolicy({ ...record, actor: { ...actor, id, role: 'admin' },
      audit: { ...audit, ownerId: id }, request: { ...request, requesterId: id },
      authority: { ...authority, requesterId: id } })).toEqual({ state: 'denied', reason: 'identity_mismatch' });
  });
});

describe('exact scope', () => {
  it('normalizes HTTP default port and preserves non-default HTTPS port', () => {
    expect(destinationScope('HTTP://A.INVALID:80')).toBe('http://a.invalid/');
    expect(destinationScope('https://a.invalid:8443/X')).toBe('https://a.invalid:8443/X');
  });
  it.each(['ftp://a.invalid', 'https://user:SECRET@a.invalid', 'https://@a.invalid', 'bad',
    'https://a.invalid./', 'https://*.invalid', 'https://a.invalid/../x', 'https://a.invalid//x',
    'https://a.invalid/%2f', 'https://a.invalid:080', 'https://a.invalid?SECRET', 'https://a.invalid#SECRET',
    'https://a.invalid\\test', 'https://a.invalid\n', 'https://127.0.0.1', 'https://a.invalid:65536',
  ])('rejects unsupported input %#', value => {
    expect(destinationScope(value)).toBeNull();
  });
  it.each(['https://sub.site.example.invalid/Team', 'https://site.example.invalid:8443/Team',
    'http://site.example.invalid/Team', 'https://site.example.invalid/team', destination + '/',
  ])('does not widen scope %#', value => {
    expect(evaluateOfflinePolicy({ ...record, request: { ...request, destination: value } }))
      .toEqual({ state: 'denied', reason: 'scope_mismatch' });
  });
});

describe('metadata remains separate from findings', () => {
  it.each(['failed', 'unavailable', 'not_applicable', 'cancelled', 'unverified'])('preserves %s', state => {
    expect(readMetadataOutcome({ state })).toEqual({ state });
  });
  it('accepts only bounded observations and never infers clean coverage', () => {
    const observed = { state: 'observed', statusCode: 204 };
    expect(readMetadataOutcome(observed)).toEqual(observed);
    for (const value of [undefined, {}, { state: 'observed' }, { ...observed, statusCode: 600 },
      { ...observed, cookie: 'SECRET' }]) {
      expect(readMetadataOutcome(value)).toEqual({ state: 'unverified' });
    }
  });
  it('discards diagnostic content without converting failures into observations', () => {
    expect(readMetadataOutcome({ state: 'failed', exception: 'SECRET' })).toEqual({ state: 'failed' });
    expect(readMetadataOutcome({ state: 'cancelled', token: 'SECRET' })).toEqual({ state: 'cancelled' });
  });
  it('limits runtime imports of the policy and validator to validation code', () => {
    for (const [path, expected] of [
      ['./services/outbound-policy.ts', ['zod', '../validators/audit.js']],
      ['./validators/audit.ts', ['zod']],
    ] as const) {
      const source = readFileSync(new URL(path, import.meta.url), 'utf8');
      expect([...source.matchAll(/^import (?!type ).*? from '([^']+)'/gm)].map(m => m[1])).toEqual(expected);
      expect(source).not.toMatch(/\b(fetch|XMLHttpRequest|WebSocket|require|import)\s*\(/);
    }
  });
});
