import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { z } from 'zod';

export const source = 'C1 synthetic HEAD' as const;
const presence = z.enum(['present','absent']);
const flag = z.enum(['present','absent','not_applicable']);
export const result = z.union([
  z.object({ HTTP: z.literal('unavailable'), HTTPS: z.enum(['unverified','unavailable']),
    TLS: z.enum(['verification failed','unavailable']) }).strict(),
  z.object({ HTTP: z.number().int().min(100).max(599), HTTPS: z.literal('observed'),
    TLS: z.enum(['TLSv1.3','TLSv1.2','unavailable']), Certificate: z.literal('verified'),
    Valid_from: z.string().datetime(), Valid_until: z.string().datetime(),
    CSP: presence, HSTS: presence, Cookie_Secure: flag, Cookie_HttpOnly: flag, Cookie_SameSite_Strict: flag }).strict()
]);
export const event = z.object({
  source: z.literal(source), run: z.string().uuid(), at: z.string().datetime(),
  state: z.enum(['running','completed','cancelled','denied','failed']), result: result.optional(),
}).strict();

const version = 'SA-HEAD-1.0.0';
const guide = 'https://cheatsheetseries.owasp.org/cheatsheets/';
const headers = guide + 'HTTP_Headers_Cheat_Sheet.html';
const cookies = guide + 'Session_Management_Cheat_Sheet.html';
const context = z.object({
  audit: z.string().uuid(), owner: z.string().uuid(), run: z.string().uuid(),
  observation: z.string().uuid(), at: z.string().datetime(),
  destination: z.string().regex(/^https:\/\/fixture\.sentinelaudit\.invalid:[1-9]\d{0,4}\/$/)
    .refine(value => Number(value.split(':')[2]?.slice(0,-1)) <= 65535),
}).strict();

type Outcome = 'compliant' | 'noncompliant' | 'unavailable' | 'not_applicable';
type Context = z.infer<typeof context>;
type Rule = {
  id: string; category: string; title: string; requirement: string;
  reference: string; outcome: Outcome; evidence: string; limitation: string;
};
type Finding = Rule & {
  type: 'policy'; fingerprint: string; rule: string; severity: 'Low';
  remediation: string; version: string; run: string; observation: string; at: string; source: string;
};

function digest(value: unknown) {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex');
}

// The controller supplies the audit, owner, assigned run and database row identity.
// No clock, I/O, transport, external rules or user-controlled policy options.
export function evaluate(input: unknown, expected: Context) {
  const binding = context.parse(expected);
  const data = event.parse(input);
  if (data.run !== binding.run || data.at !== binding.at) throw Error('Observation mismatch');
  const r = data.result;
  if (data.state !== 'completed') {
    if (r && (data.state !== 'failed' || r.HTTPS === 'observed' ||
        (r.HTTPS === 'unverified') !== (r.TLS === 'verification failed'))) throw Error('Inconsistent failure');
    return undefined;
  }
  if (!r || r.HTTPS !== 'observed') throw Error('No verified observation');
  const flags = [r.Cookie_Secure, r.Cookie_HttpOnly, r.Cookie_SameSite_Strict];
  if (flags.includes('not_applicable') && !flags.every(f => f === 'not_applicable')) throw Error('Inconsistent cookie evidence');

  const counts = { compliant: 0, noncompliant: 0, unavailable: 0, not_applicable: 0 };
  const rules: Rule[] = [];
  const findings: Finding[] = [];
  const identity = digest([version,binding,data]);
  function add(rule: Rule, remediation: string) {
    rules.push(rule);
    counts[rule.outcome]++;
    if (rule.outcome === 'noncompliant') {
      findings.push({ ...rule, type:'policy', rule:rule.id, version, source, run:data.run,
        observation:binding.observation, at:data.at, severity:'Low', remediation,
        fingerprint:'policy:' + digest([identity,rule.id]) });
    }
  }
  add({id:'SA-TLS-01', category:'Transport', title:'Negotiated protocol',
    requirement:'Prefer TLS 1.3 for this fixture.', reference:guide + 'Transport_Layer_Security_Cheat_Sheet.html',
    outcome:r.TLS === 'unavailable' ? 'unavailable' : r.TLS === 'TLSv1.3' ? 'compliant' : 'noncompliant',
    evidence:r.TLS, limitation:'One connection only. TLS 1.2 can be appropriate for compatibility.'},
    'Review client compatibility and server protocol preferences before changing TLS settings.');

  const at = Date.parse(data.at);
  const start = Date.parse(r.Valid_from);
  const end = Date.parse(r.Valid_until);
  const valid = start <= at && at <= end && start < end;
  add({id:'SA-CERT-01', category:'Certificate', title:'Certificate renewal window',
    requirement:'Local planning target: at least 24 hours remaining at observation.',
    reference:'https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5',
    outcome:!valid ? 'unavailable' : end - at >= 86400000 ? 'compliant' : 'noncompliant',
    evidence:valid ? 'Valid until ' + r.Valid_until + ' · ' + Math.floor((end-at)/60000) + ' min remaining' : 'Inconsistent validity interval',
    limitation:'A short-lived lab certificate is intentional. This advisory does not indicate expiry or assess revocation.'},
    'Review renewal timing and automation. Keep the disposable certificate short-lived.');

  function presenceRule(id:string, title:string, value: z.infer<typeof flag>, limitation:string, remediation:string, cookie=false) {
    add({id,title,category:cookie?'Fixture cookie':'Response header', reference:cookie?cookies:headers,
      requirement:cookie ? 'Require ' + title + ' on the synthetic sample cookie.' : 'Include ' + title + ' on this HTTPS response.',
      outcome:value === 'not_applicable' ? 'not_applicable' : value === 'present' ? 'compliant':'noncompliant',
      evidence:value === 'not_applicable' ? 'No sample cookie' : title + ' ' + value, limitation},remediation);
  }
  presenceRule('SA-HDR-01','HSTS',r.HSTS,'One response only. Duration, subdomains and preload were not checked.',
    'Review HTTPS readiness before choosing Strict-Transport-Security scope and duration.');
  presenceRule('SA-HDR-02','CSP',r.CSP,'Fixture marker only. HEAD cannot establish document type, policy strength or XSS protection.',
    'Review Content-Security-Policy against the resources needed by browser documents.');
  presenceRule('SA-CK-01','Secure',r.Cookie_Secure,'Only the first fixture cookie is observed.',
    'Review whether this sample should be limited to secure transport.',true);
  presenceRule('SA-CK-02','HttpOnly',r.Cookie_HttpOnly,'This sample needs no script access. Its purpose is not inferred from the flag.',
    'Review script access requirements and use HttpOnly when scripts do not need access.',true);
  presenceRule('SA-CK-03','SameSite Strict',r.Cookie_SameSite_Strict,'Only Strict was checked. Absence of Strict does not imply absence of SameSite.',
    'Review cross-site flows before choosing Strict. The sample has no cross-site workflow.',true);
  return {version,identity,observation:binding.observation,counts,rules,findings};
}

export type FixtureEvent = z.infer<typeof event> & {policy?: ReturnType<typeof evaluate>};

// Historical rows without a stored evaluation remain observations only.
export function readObservation(raw: unknown, expected: Context): FixtureEvent {
  const { policy, ...fields } = event.extend({policy:z.unknown().optional()}).parse(raw);
  if (fields.run !== expected.run || fields.at !== expected.at) throw Error('Wrong assessment');
  if (policy === undefined) return fields;
  const verified = evaluate(fields,expected);
  if (!verified || !isDeepStrictEqual(policy,verified)) throw Error('Policy binding mismatch');
  return {...fields,policy:verified};
}
