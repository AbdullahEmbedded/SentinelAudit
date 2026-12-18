import type { AuditInputMode, UserRole } from '@sentinelaudit/contracts';
import { z } from 'zod';
import { isValidTargetUrl } from '../validators/audit.js';

// Exact application scope only. This says nothing about routing or destination safety.
// Accept ASCII DNS names and simple paths. Reject syntax the URL parser could repair.
export function destinationScope(value: unknown): string | null {
  if (typeof value !== 'string' || value.length > 2048 || /[^!-~]/.test(value)) return null;
  const parts = /^https?:\/\/([a-z0-9.-]+)(?::([1-9]\d{0,4}))?(\/[a-z0-9._~/-]*)?$/i.exec(value);
  if (!parts || !isValidTargetUrl(value)) return null;
  const [, host, , path = '/'] = parts;
  const url = new URL(value);
  const labels = host.split('.');
  if (host.length > 253 || labels.length < 2 || !/^[a-z]+$/i.test(labels[labels.length - 1]) ||
      labels.some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label) || /^xn--/i.test(label)) ||
      url.hostname !== host.toLowerCase() || url.pathname !== path || path.includes('//')) return null;
  return url.href;
}

const id = z.string().uuid().refine(value => value !== '00000000-0000-0000-0000-000000000000');
const instant = z.number().int().safe().nonnegative();
const binding = z.object({
  auditId: id, tenantId: id, requesterId: id, destination: z.string().max(2048),
});
const record = z.object({
  audit: z.object({
    id, ownerId: id, tenantId: id,
    mode: z.enum(['source_code', 'url_only', 'source_and_url'] satisfies [AuditInputMode, ...AuditInputMode[]]),
    acknowledged: z.boolean(), target: z.string().max(2048),
  }).strict(),
  actor: z.object({
    id, tenantId: id, identity: z.enum(['development', 'authenticated']),
    role: z.enum(['admin', 'auditor', 'viewer'] satisfies [UserRole, ...UserRole[]]),
  }).strict(),
  request: binding.strict(),
  authority: binding.extend({
    evidence: z.literal('synthetic'), validFromMs: instant, expiresAtMs: instant, revoked: z.boolean(),
  }).strict().nullish(),
  nowMs: instant,
}).strict();

export type OfflinePolicyRecord = z.infer<typeof record>;
const denied = z.object({
  state: z.literal('denied'),
  reason: z.enum(['invalid_input', 'unsupported_mode', 'identity_mismatch', 'role_denied',
    'missing_acknowledgement', 'missing_authority', 'revoked', 'not_yet_valid', 'expired', 'scope_mismatch']),
}).strict();
export type PolicyDecision = z.infer<typeof denied> | { state: 'synthetic_match' };

// Never consume as an access grant. Even a match only describes fixture consistency.
export function evaluateOfflinePolicy(input: unknown): PolicyDecision {
  const parsed = record.safeParse(input);
  if (!parsed.success) return { state: 'denied', reason: 'invalid_input' };
  const { audit, actor, request, authority, nowMs } = parsed.data;
  if (audit.mode === 'source_code') return { state: 'denied', reason: 'unsupported_mode' };
  if (actor.role !== 'admin' && actor.role !== 'auditor') return { state: 'denied', reason: 'role_denied' };
  if (actor.identity !== 'authenticated' || actor.id === '00000000-0000-0000-0000-000000000001' ||
      actor.id !== audit.ownerId || actor.tenantId !== audit.tenantId) {
    return { state: 'denied', reason: 'identity_mismatch' };
  }
  if (!audit.acknowledged) return { state: 'denied', reason: 'missing_acknowledgement' };
  if (!authority) return { state: 'denied', reason: 'missing_authority' };
  if (authority.revoked) return { state: 'denied', reason: 'revoked' };
  if (authority.validFromMs >= authority.expiresAtMs) return { state: 'denied', reason: 'invalid_input' };
  if (nowMs < authority.validFromMs) return { state: 'denied', reason: 'not_yet_valid' };
  if (nowMs >= authority.expiresAtMs) return { state: 'denied', reason: 'expired' };
  const scope = destinationScope(audit.target);
  if (!scope) return { state: 'denied', reason: 'invalid_input' };
  for (const item of [request, authority]) {
    if (item.tenantId !== audit.tenantId || item.auditId !== audit.id || item.requesterId !== actor.id) {
      return { state: 'denied', reason: 'identity_mismatch' };
    }
    if (destinationScope(item.destination) !== scope) return { state: 'denied', reason: 'scope_mismatch' };
  }
  return { state: 'synthetic_match' };
}

// Closed, non-finding data model. No free-form transport data or implicit success.
const metadataOutcome = z.discriminatedUnion('state', [
  denied,
  z.object({ state: z.literal('observed'), statusCode: z.number().int().min(100).max(599) }).strict(),
  z.object({ state: z.literal('unverified') }).strict(),
  z.object({ state: z.literal('unavailable') }).strict(),
  z.object({ state: z.literal('not_applicable') }).strict(),
  // Discard extra diagnostics without losing the terminal state.
  z.object({ state: z.literal('failed') }).strip(),
  z.object({ state: z.literal('cancelled') }).strip(),
]);
export type MetadataOutcome = z.infer<typeof metadataOutcome>;

export function readMetadataOutcome(value: unknown): MetadataOutcome {
  const parsed = metadataOutcome.safeParse(value);
  return parsed.success ? parsed.data : { state: 'unverified' };
}
