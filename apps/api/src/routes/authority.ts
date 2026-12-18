import { randomUUID } from 'node:crypto';
import { Router } from 'express';
import { z } from 'zod';
import { authenticateRequest, isAuthEnforced, requireAuditOwnership, requireRole } from '../auth/middleware.js';
import { LOCAL_DEV_USER_ID } from '../auth/service.js';
import { getDatabaseAdapter } from '../db/index.js';
import { destinationScope } from '../services/outbound-policy.js';

const day = 86_400_000;
const id = z.string().length(36).uuid().refine(s => s !== LOCAL_DEV_USER_ID && !/^0{8}-0{4}-0{4}-0{4}-0{12}$/.test(s));
const reference = z.string().min(3).max(48).regex(/^[a-zA-Z0-9][a-zA-Z0-9_-]+$/);
const days = z.number().int().min(1).max(30);
const command = z.union([
  z.object({ action: z.literal('request'), evidence: reference, custodian: reference, days,
    destination: z.string().max(2048) }).strict(),
  z.object({ action: z.enum(['approve','deny','revoke']), id }).strict(),
]);
const time = z.union([z.number(), z.string().regex(/^[1-9][0-9]{0,15}$/).transform(Number)])
  .pipe(z.number().int().positive().max(8640000000000000));
const row = z.object({
  id, audit_id: id, owner_id: id, requester_id: id, destination: z.string(),
  mode: z.enum(['url_only','source_and_url']), activity: z.literal('http_tls'),
  custodian: reference, evidence: reference, days, requested_at: time,
  decision: z.enum(['pending','approved','denied']), decided_by: id.nullable(),
  decided_at: time.nullable(), expires_at: time.nullable(),
  revoked_at: time.nullable(), revoked_by: id.nullable(),
}).strict();

function state(r: z.infer<typeof row>, now: number) {
  const { requested_at: start, decided_at: decision, expires_at: end, revoked_at: revoked } = r;
  if (start > now || r.owner_id !== r.requester_id || r.decided_by === r.requester_id ||
      destinationScope(r.destination) !== r.destination ||
      (decision === null) !== (r.decision === 'pending') ||
      (decision === null) !== (r.decided_by === null) ||
      (decision !== null && (decision < start || decision > now)) ||
      (end === null) !== (r.decision !== 'approved') ||
      (end !== null && (!decision || end !== decision + r.days * day)) ||
      (revoked === null) !== (r.revoked_by === null) ||
      (revoked && (!decision || !end || revoked < decision || revoked >= end || revoked > now))) {
    throw new Error('Invalid authority history');
  }
  if (revoked) return 'revoked';
  if (end && now >= end) return 'expired';
  return r.decision;
}

// Reuse the register's strict history and clock rules in the isolated fixture profile.
export function approvedFixtureRecord(history: unknown[], owner: string, audit: string, destination: string) {
  const now = Date.now();
  const active = history.map(value => row.parse(value)).filter(item =>
    ['pending','approved'].includes(state(item, now)));
  const item = active[0];
  return active.length === 1 && item.decision === 'approved' && item.owner_id === owner &&
    item.audit_id === audit && item.destination === destination && item.mode === 'url_only' ? item : null;
}

// Installed only on the explicitly migrated local profile. No execution capability.
export const authorityRoutes = Router();
const route = '/audits/:id/authority';
authorityRoutes.all(route, (_req, res, next) => {
  res.set('Cache-Control', 'private, no-store');
  if (!isAuthEnforced()) return res.sendStatus(403);
  next();
}, authenticateRequest, requireRole(['admin','auditor']), requireAuditOwnership, async (req, res) => {
  const actor = req.user!;
  const auditId = req.params.id;
  if (!id.safeParse(actor.id).success || !id.safeParse(auditId).success) return res.sendStatus(403);
  if (!['GET','POST'].includes(req.method)) return res.sendStatus(405);
  const parsed = req.method === 'POST' ? command.safeParse(req.body) : null;
  if (parsed && !parsed.success) return res.sendStatus(400);
  const op = parsed?.data;
  const admin = actor.role === 'admin';
  if (op && op.action !== 'request' && !admin) return res.sendStatus(403);
  const db = getDatabaseAdapter();
  try {
    const result = await db.transaction(async tx => {
      const audit = await tx.get<{ user_id: string; target_url: string; input_mode: string; authorization_confirmed: unknown }>(
        'SELECT user_id,target_url,input_mode,authorization_confirmed FROM audits WHERE id=?' +
        (db.type === 'postgres' ? ' FOR UPDATE' : ''), [auditId]);
      if (!audit || (!admin && actor.id !== audit.user_id)) return 404;
      const owner = audit.user_id;
      const destination = destinationScope(audit.target_url);
      const eligible = destination && id.safeParse(owner).success &&
        [true, 1].includes(audit.authorization_confirmed as boolean | number) &&
        ['url_only','source_and_url'].includes(audit.input_mode);
      const now = Date.now();
      const rows = await tx.all('SELECT * FROM target_authorizations WHERE audit_id=? ORDER BY requested_at DESC, id', [auditId]);
      const invalid = await tx.get(`SELECT 1 FROM target_authorizations a
        LEFT JOIN users u ON u.id=a.requester_id
        LEFT JOIN users d ON d.id=a.decided_by
        LEFT JOIN users v ON v.id=a.revoked_by
        WHERE a.audit_id=? AND (u.id IS NULL OR u.role NOT IN ('admin','auditor')
          OR (a.decided_by IS NOT NULL AND (d.id IS NULL OR d.role<>'admin'))
          OR (a.revoked_by IS NOT NULL AND (v.id IS NULL OR v.role<>'admin'))) LIMIT 1`, [auditId]);
      if (invalid) throw new Error('Invalid decision identities');
      const records = rows.map(raw => {
        const item = row.parse(raw);
        if (item.audit_id !== auditId || (!admin && item.owner_id !== actor.id)) throw new Error('Binding mismatch');
        const status = state(item, now);
        const current = eligible && item.destination === destination && item.owner_id === owner && item.mode === audit.input_mode;
        return { ...item, status: !current && (status === 'pending' || status === 'approved') ? 'invalid' : status };
      });
      const open = records.filter(r => ['pending','approved','invalid'].includes(r.status));
      if (open.length > 1) throw new Error('Conflicting history');
      const canRequest = !!eligible && actor.id === owner && !open.length;
      if (!op) return { records, destination: eligible ? destination : null, canRequest, now };
      if (op.action === 'request') {
        if (actor.id !== owner) return 403;
        if (!canRequest || op.destination !== destination) return 409;
        await tx.run(`INSERT INTO target_authorizations
          (id,audit_id,owner_id,requester_id,destination,mode,activity,custodian,evidence,days,requested_at)
          VALUES (?,?,?,?,?,?,'http_tls',?,?,?,?)`,
          [randomUUID(), auditId, owner, actor.id, destination, audit.input_mode, op.custodian, op.evidence, op.days, now]);
        return 201;
      }
      const item = records.find(r => r.id === op.id);
      if (!item) return 404;
      if (op.action === 'revoke') {
        if (item.decision !== 'approved' || item.revoked_at || !item.expires_at || now >= item.expires_at) return 409;
        const change = await tx.run(`UPDATE target_authorizations SET revoked_by=?, revoked_at=?
          WHERE id=? AND audit_id=? AND decision='approved' AND revoked_at IS NULL AND expires_at>?`,
          [actor.id, now, item.id, auditId, now]);
        return change.changes === 1 ? 200 : 409;
      }
      if (actor.id === item.requester_id) return 403;
      const approve = op.action === 'approve';
      if (item.decision !== 'pending' || (approve && item.status !== 'pending')) return 409;
      const change = await tx.run(`UPDATE target_authorizations SET decision=?, decided_by=?, decided_at=?, expires_at=?
        WHERE id=? AND audit_id=? AND decision='pending' AND requester_id<>?`,
        [approve ? 'approved' : 'denied', actor.id, now, approve ? now + item.days * day : null,
          item.id, auditId, actor.id]);
      return change.changes === 1 ? 200 : 409;
    });
    if (typeof result === 'number') return res.status(result).json(result < 300 ? { data: true } : { error: 'Decision unavailable.' });
    res.json({ data: { ...result, actorId: actor.id } });
  } catch {
    res.status(503).json({ error: 'Authorization history unavailable.' });
  }
});
