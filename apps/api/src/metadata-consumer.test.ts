import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { OfflinePolicyRecord } from './services/outbound-policy.js';
import { presentOfflineMetadata } from './services/metadata-consumer.js';

const auditId = '11111111-1111-4111-8111-111111111111';
const assessmentId = '22222222-2222-4222-8222-222222222222';
const tenantId = '33333333-3333-4333-8333-333333333333';
const requesterId = '44444444-4444-4444-8444-444444444444';
const destination = 'https://app.example.invalid:8443/PRIVATE';
const request = { auditId, tenantId, requesterId, destination };
const policy = {
  audit: { id: auditId, tenantId, ownerId: requesterId, mode: 'source_and_url', acknowledged: true, target: destination },
  actor: { id: requesterId, tenantId, role: 'admin', identity: 'authenticated' },
  request,
  authority: { ...request, evidence: 'synthetic', validFromMs: 10, expiresAtMs: 100, revoked: false },
  nowMs: 99,
} satisfies OfflinePolicyRecord;
const observed = { state: 'observed', statusCode: 200 };
const fixture = { auditId, tenantId, assessmentId, destination, provenance: 'synthetic',
  assessment: 'completed', observation: observed };
const view = (value: unknown) => presentOfflineMetadata(policy, assessmentId, value);

describe('offline metadata boundary', () => {
  it.each([100, 200, 404, 599])('projects only a synthetic status %i', statusCode => {
    const input = { ...fixture, observation: { ...observed, statusCode } };
    const before = structuredClone({ input, policy });
    const result = view(input);
    expect(result).toEqual({ assessment: 'completed', observation: { state: 'observed', statusCode },
      provenance: 'synthetic', limitation: 'metadata_only' });
    expect(result.observation).not.toBe(input.observation);
    expect({ input, policy }).toEqual(before);
    expect(JSON.stringify(result)).not.toMatch(/PRIVATE|invalid|coverage|secure|finding|scanner/i);
  });

  it.each(['unavailable', 'unverified', 'not_applicable'])('completion with %s has no data', state => {
    expect(view({ ...fixture, observation: { state } })).toEqual({
      assessment: 'completed', observation: { state }, provenance: 'synthetic', limitation: 'metadata_only',
    });
  });

  it.each([{ state: 'denied', reason: 'revoked' }, { state: 'failed' }, { state: 'cancelled' }])(
    'retains $state and rejects conflicting completion', observation => {
      expect(view({ ...fixture, assessment: observation.state, observation })).toEqual({
        assessment: observation.state, observation, provenance: 'synthetic', limitation: 'no_observation',
      });
      expect(view({ ...fixture, observation }).assessment).toBe('unknown');
      expect(view({ ...fixture, assessment: observation.state }).assessment).toBe('unknown');
      expect(view({ ...fixture, assessment: observation.state,
        observation: { ...observation, statusCode: 200 } }).assessment).toBe('unknown');
    });

  it.each([null, undefined, false, 'PRIVATE', [], {}, { ...fixture, observation: undefined },
    { ...fixture, assessment: 'running' }, { ...fixture, provenance: 'live' },
    { ...fixture, provenance: undefined }, { ...fixture, auditId: requesterId },
    { ...fixture, assessmentId: auditId }, { ...fixture, tenantId: requesterId },
    { ...fixture, destination: destination + '/other' }, { ...fixture, destination: 'https://app.example.invalid/PRIVATE' },
    { ...fixture, destination: destination + '?PRIVATE' }, { ...fixture, headers: 'PRIVATE' },
    { ...fixture, total_findings: 1 }, { ...fixture, coverage_status: 'complete' },
    ...[{}, null, { state: 'success' }, { state: 'observed' }, { state: 'unverified', reason: 'PRIVATE' },
      { ...observed, body: 'PRIVATE' }, { ...observed, cookie: 'PRIVATE' },
      ...[99, 600, 201.5, NaN, Infinity, '200', null].map(statusCode => ({ ...observed, statusCode })),
    ].map(observation => ({ ...fixture, observation })),
    { ...fixture, assessment: 'failed', observation: { state: 'failed', diagnostics: 'PRIVATE' } },
  ])('rejects malformed, unrelated or conflicting record %#', value => {
    expect(view(value)).toEqual({ assessment: 'unknown', observation: { state: 'unverified' },
      limitation: 'invalid_record' });
  });

  it('does not allow metadata to override a policy denial', () => {
    for (const changed of [
      { ...policy, nowMs: 100 },
      { ...policy, authority: { ...policy.authority, validFromMs: 100 } },
      { ...policy, request: { ...request, requesterId: tenantId } },
      { ...policy, audit: { ...policy.audit, mode: 'source_code' as const } },
      { ...policy, actor: { ...policy.actor, identity: 'development' as const } },
    ]) {
      expect(presentOfflineMetadata(changed, assessmentId, fixture)).toMatchObject({
        assessment: 'denied', observation: { state: 'denied' }, limitation: 'no_observation',
      });
    }
  });

  it('binds a URL-only fixture independently of current and historical static scans', () => {
    const current = { total_findings: 3, coverage_status: 'partial_coverage', scanners_run: ['gitleaks'] };
    const historical = { total_findings: 0, coverage_status: 'complete' };
    const combined = { current, historical, metadata: fixture };
    const before = structuredClone(combined);
    const urlOnly = { ...policy, audit: { ...policy.audit, mode: 'url_only' as const } };
    expect(presentOfflineMetadata(urlOnly, assessmentId, combined.metadata).observation).toEqual(observed);
    expect(view(combined).assessment).toBe('unknown');
    expect(combined).toEqual(before);
  });

  it('keeps runtime dependencies limited to local policy and validation', () => {
    const source = readFileSync(new URL('./services/metadata-consumer.ts', import.meta.url), 'utf8');
    expect([...source.matchAll(/from '([^']+)'/g)].map(match => match[1])).toEqual(['zod', './outbound-policy.js']);
    expect(source).not.toMatch(/\b(fetch|XMLHttpRequest|WebSocket|require|import)\s*\(/);
  });
});
