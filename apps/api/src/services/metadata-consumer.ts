import { z } from 'zod';
import {
  destinationScope, evaluateOfflinePolicy, readMetadataOutcome,
  type MetadataOutcome, type OfflinePolicyRecord,
} from './outbound-policy.js';

const id = z.string().length(36).uuid().refine(value => value !== '00000000-0000-0000-0000-000000000000');
const envelope = z.object({
  auditId: id,
  tenantId: id,
  assessmentId: id,
  destination: z.string().max(2048),
  provenance: z.literal('synthetic'),
  assessment: z.enum(['completed', 'denied', 'failed', 'cancelled']),
  observation: z.object({
    state: z.string().max(16),
    statusCode: z.number().optional(),
    reason: z.string().max(32).optional(),
  }).strict(),
}).strict();

type Observation = Extract<MetadataOutcome, { state: 'observed' | 'unavailable' | 'unverified' | 'not_applicable' }>;
type Terminal = Exclude<MetadataOutcome, Observation>;
type TerminalView<T extends Terminal> = T extends Terminal
  ? { assessment: T['state']; observation: T; provenance: 'synthetic'; limitation: 'no_observation' }
  : never;
export type MetadataView =
  | { assessment: 'unknown'; observation: { state: 'unverified' }; limitation: 'invalid_record' }
  | { assessment: 'completed'; observation: Observation; provenance: 'synthetic'; limitation: 'metadata_only' }
  | TerminalView<Terminal>;

function unknownView(): MetadataView {
  return { assessment: 'unknown', observation: { state: 'unverified' }, limitation: 'invalid_record' };
}

// Context comes from the caller's selected fixture, never from the observation.
// This single-record projection cannot update static evidence or authorize work.
export function presentOfflineMetadata(
  policy: OfflinePolicyRecord,
  expectedAssessmentId: string,
  input: unknown,
): MetadataView {
  const decision = evaluateOfflinePolicy(policy);
  if (decision.state === 'denied') {
    return { assessment: 'denied', observation: decision, provenance: 'synthetic', limitation: 'no_observation' };
  }
  const parsed = envelope.safeParse(input);
  if (!parsed.success) return unknownView();
  const { auditId, tenantId, assessmentId, destination, assessment, provenance, observation } = parsed.data;
  if (auditId !== policy.audit.id || tenantId !== policy.audit.tenantId ||
      assessmentId !== expectedAssessmentId ||
      destinationScope(destination) !== destinationScope(policy.audit.target)) return unknownView();

  // The base decoder tolerates diagnostics on failed/cancelled records. Here reject
  // every extra observation field, including conflicting status codes and payloads.
  const outcome = readMetadataOutcome(observation);
  if (outcome.state !== observation.state ||
      Object.keys(observation).some(key => !Object.hasOwn(outcome, key))) return unknownView();

  switch (outcome.state) {
    case 'denied':
      return assessment === 'denied'
        ? { assessment, observation: outcome, provenance, limitation: 'no_observation' } : unknownView();
    case 'failed':
      return assessment === 'failed'
        ? { assessment, observation: outcome, provenance, limitation: 'no_observation' } : unknownView();
    case 'cancelled':
      return assessment === 'cancelled'
        ? { assessment, observation: outcome, provenance, limitation: 'no_observation' } : unknownView();
    default:
      return assessment === 'completed'
        ? { assessment, observation: outcome, provenance, limitation: 'metadata_only' } : unknownView();
  }
}
