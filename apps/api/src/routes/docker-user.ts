import { project as projectOffline, requestSchema as offlineRequest, scopeSchema } from '../services/offline/gateway.js';
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { Router } from 'express';
import { z } from 'zod';
import { config } from '../config/index.js';
import { getDb } from '../db/index.js';
import { authenticateRequest, extractToken, isAuthEnforced, requireAuditOwnership, requireRole } from '../auth/middleware.js';
import { hashSessionToken } from '../auth/crypto.js';
import { binding, evidence, limits, profile, summarize } from '../services/docker-user.js';
import { inspectDockerfiles } from '../services/docker-workspace.js';
import { reportService } from '../services/report.js';

const snapshot = z.object({
  version:z.literal(profile.version), attempt:z.string().uuid(),
  state:z.enum(['running','completed','cancelled','invalidated','failed','timeout']),
  data:z.object({files:evidence.array().max(limits.files),otherNames:z.number().int().nonnegative()}).strict().optional(),
}).strict();
type Snapshot = z.infer<typeof snapshot>;
export type DockerReport = Omit<Snapshot,'data'> & {
  run:string; audit:string; started:string; policy?:ReturnType<typeof summarize>;
};
export type DockerScope = {
  currentAttempt?:string;
  availability:'unavailable'|'unassessed'|'current';
  latest?:DockerReport;
  historical?:DockerReport;
};
const command = z.union([z.object({action:z.literal('expand'),run:z.string().uuid(),attempt:z.string().uuid()}).strict(),z.object({action:z.literal('start')}).strict(),
  z.object({action:z.literal('cancel'),run:z.string().uuid()}).strict()]);

// Explicitly mounted only by the disposable authenticated local source profile.
export function dockerRoutes() {
  if (!isAuthEnforced() || !config.auth.enabled || config.db.type!=='sqlite' ||
      config.storage.type!=='local' || !/^D:\\SentinelAudit-DF-disposable\\live-[a-zA-Z0-9]{6}\\isolated\.db$/.test(config.db.path) ||
      config.uploads.workspacesDir!==join(config.db.path,'..','workspaces')) throw Error('Isolated source profile required');
  const db=getDb();
  const routes=Router();
  const kind='docker_user_v1';
  const current=db.prepare(`SELECT i.authoritative_attempt_id AS attempt FROM audits a
    JOIN audit_inspections i ON i.audit_id=a.id
    JOIN inspection_attempts t ON t.audit_id=a.id AND t.inspection_id=i.id
      AND t.attempt_id=i.authoritative_attempt_id AND t.run_id=i.active_run_id
    JOIN sessions s ON s.user_id=a.user_id JOIN users u ON u.id=s.user_id
    WHERE a.id=? AND a.user_id=? AND a.authorization_confirmed=1 AND a.input_mode IN ('source_code','source_and_url')
      AND u.role IN ('auditor','admin') AND s.token_hash=? AND s.expires_at>?
      AND i.inspection_status='completed' AND t.status='completed'
    ORDER BY i.created_at DESC LIMIT 1`);
  // Resolve authority at read time, independently of the newest policy event.
  const authority = `SELECT i.id,t.attempt_id FROM audits a
    JOIN audit_inspections i ON i.audit_id=a.id
    JOIN inspection_attempts t ON t.audit_id=a.id AND t.inspection_id=i.id
      AND t.attempt_id=i.authoritative_attempt_id AND t.run_id=i.active_run_id
    WHERE a.id=? AND a.user_id IS NOT NULL AND a.authorization_confirmed=1
      AND a.input_mode IN ('source_code','source_and_url')
      AND i.inspection_status='completed' AND t.status='completed'`;
  const belongs = `SELECT 1 FROM inspection_attempts t JOIN audit_inspections i
    ON i.id=t.inspection_id AND i.audit_id=t.audit_id
    WHERE t.audit_id=? AND t.attempt_id=? AND t.status='completed'`;
  const eventSql = `SELECT e.id,e.created_at,e.details,e.user_id FROM security_audit_events e
      JOIN audits a ON a.id=e.resource_id AND a.user_id=e.user_id
      WHERE e.event_type=? AND e.resource_id=? ORDER BY e.rowid DESC LIMIT 1`;
  type Row = Record<string, unknown>;
  function project(audit:string, rows:Row[], row:Row|null|undefined,
    inspection?:{id:string; audit_id:string; authoritative_attempt_id?:string|null; inspection_status:string}|null):DockerScope {
    const source=rows.length===1?rows[0]:undefined;
    const verified=source && (inspection===undefined || (inspection?.audit_id===audit &&
      inspection.id===source.id && inspection.inspection_status==='completed' &&
      inspection.authoritative_attempt_id===source.attempt_id));
    const currentAttempt=verified ? z.string().uuid().safeParse(source.attempt_id).data : undefined;
    const unavailable:DockerScope={availability:'unavailable',currentAttempt};
    if (!row) return currentAttempt ? {currentAttempt,availability:'unassessed'} : unavailable;
    try {
    const {data,...status}=snapshot.parse(JSON.parse(String(row.details)));
    const key=binding.parse({audit,owner:row.user_id,attempt:status.attempt,run:row.id});
    if ((status.state==='completed')!==!!data) throw Error('Invalid publication');
    if (!row.member) return unavailable;
    const record={...status,audit,run:key.run,started:z.string().datetime().parse(row.created_at),
      policy:data ? summarize(key,data.files,data.otherNames) : undefined};
    if (!currentAttempt) return unavailable;
    return currentAttempt===record.attempt
      ? {currentAttempt,availability:'current',latest:record}
      : {currentAttempt,availability:'unassessed',historical:record};
    } catch { return unavailable; }
  }
  // Bind membership to the event's parsed attempt before projecting any decisions.
  function attemptOf(row:Row) {
    try { return snapshot.parse(JSON.parse(String(row.details))).attempt; }
    catch { return null; }
  }
  function read(audit:string) {
    const row=db.prepare(eventSql).get(kind,audit);
    return project(audit,db.prepare(authority).all(audit),
      row && {...row,member:db.prepare(belongs).get(audit,attemptOf(row))});
  }
  reportService.dockerReader=async (audit,inspection,tx)=>{
    const rows=await tx.all<Row>(authority,[audit]);
    const row=await tx.get<Row>(eventSql,[kind,audit]);
    return project(audit,rows,row && {...row,member:await tx.get(belongs,[audit,attemptOf(row)])},inspection);
  };
  let active: {audit:string; owner:string; run:string; cancel:()=>void} | undefined;
  let expanding=false;
  function start(audit:string,owner:string,attempt:string,valid:()=>boolean){
    const run=randomUUID();
    const key=binding.parse({audit,owner,attempt,run});
    const deadline=performance.now()+limits.ms;
    const initial=JSON.stringify(snapshot.parse({version:profile.version,attempt,state:'running'}));
    db.prepare('INSERT INTO security_audit_events(id,event_type,user_id,resource_id,details,created_at) VALUES (?,?,?,?,?,?)')
      .run(run,kind,owner,audit,initial,new Date().toISOString());
    function finish(state:Snapshot['state'],data?:Snapshot['data']){
      if(active?.run!==run)return;
      db.exec('BEGIN IMMEDIATE');
      try {
        if (data) summarize(key,data.files,data.otherNames);
        if(state==='completed' && !valid()) state='invalidated';
        if(state==='completed' && performance.now()>=deadline) state='timeout';
        const payload=snapshot.parse({version:profile.version,attempt,state,data:state==='completed'?data:undefined});
        const serialized=JSON.stringify(payload);
        if(Buffer.byteLength(serialized)>8192) throw Error('Evidence budget');
        if(db.prepare('UPDATE security_audit_events SET details=? WHERE id=? AND event_type=? AND details=?')
          .run(serialized,run,kind,initial).changes!==1) throw Error('Stale execution');
        db.exec('COMMIT');
        active=undefined;
      } catch {
        db.exec('ROLLBACK');
        throw Error('Publication unavailable');
      }
    }
    active={audit,owner,run,cancel:()=>finish('cancelled')};
    const guard=()=>{
      if(active?.run!==run || performance.now()>=deadline) throw Error('Stopped');
    };
    // Yield before discovery and between entries. Cancellation only targets the bound run.
    setImmediate(async()=>{
      try {
        guard();
        if(!valid()) return finish('invalidated');
        const root=config.uploads.workspacesDir;
        const data=await inspectDockerfiles(root,join(root,audit,'attempts',attempt,'source'),guard);
        finish('completed',data);
      } catch {
        try { finish(performance.now()>=deadline?'timeout':'failed'); }
        catch { if(active?.run===run) active=undefined; }
      }
    });
  }

  routes.all('/audits/:id/docker-user',authenticateRequest,requireRole(['admin','auditor']),requireAuditOwnership,async (req,res)=>{
    res.set('Cache-Control','private, no-store');
    const audit=String(req.params.id), owner=req.user!.id;
    if(!isAuthEnforced() || !z.string().uuid().safeParse(audit).success || req.originalUrl.includes('?')) return res.sendStatus(403);
    const token=hashSessionToken(extractToken(req)??'');
    try {
      if(!db.prepare('SELECT 1 FROM audits WHERE id=? AND user_id=?').get(audit,owner))return res.sendStatus(404);
      const attemptId=()=>current.get(audit,owner,token,new Date().toISOString())?.attempt;
      const attempt=attemptId();
      if(req.method==='POST'){
        if(req.headers.origin!=='http://127.0.0.1:5273')return res.sendStatus(403);
        const op=command.safeParse(req.body);
        if(!op.success)return res.sendStatus(400);
        if(op.data.action==='expand'){
          // Explicit, ephemeral analysis of a completed current policy run only.
          const expected=op.data;
          if(active || expanding || !attempt || attempt!==expected.attempt)return res.sendStatus(409);
          expanding=true;
          const startedAt=performance.now();
          const controller=new AbortController();
          const cancel=()=>controller.abort();
          res.once('close',cancel);
          try {
            const guard=()=>{
              if(controller.signal.aborted || res.destroyed || performance.now()-startedAt>=limits.ms)
                throw Error('Expansion stopped');
            };
            const resolveSnapshot=()=>{
              guard();
              if(!isAuthEnforced() || attemptId()!==expected.attempt)throw Error('Authority lost');
              const rows=db.prepare(authority).all(audit);
              const row=rows.length===1 ? rows[0] : undefined;
              const inspection=z.string().uuid().parse(row?.id);
              const scope=read(audit);
              const latest=scope.latest;
              if(row?.attempt_id!==expected.attempt || scope.availability!=='current' ||
                 scope.currentAttempt!==expected.attempt || latest?.state!=='completed' ||
                 latest.run!==expected.run || latest.attempt!==expected.attempt || !latest.policy)
                throw Error('Current result required');
              return {inspection,scope,policy:latest.policy};
            };
            const resolveCurrent=()=>{
              // No await or file access inside this SQLite read transaction.
              db.exec('BEGIN');
              try {
                const result=resolveSnapshot();
                db.exec('COMMIT');
                return result;
              } catch {
                db.exec('ROLLBACK');
                throw Error('Current assessment unavailable');
              }
            };
            const before=resolveCurrent();
            const checkAccess=()=>{
              guard();
              if(!isAuthEnforced() || attemptId()!==expected.attempt)throw Error('Access lost');
              guard();
            };
            const key=binding.parse({owner,audit,attempt:expected.attempt,run:expected.run});
            const files:{path:string;text:string}[]=[];
            const root=config.uploads.workspacesDir;
            const observed=await inspectDockerfiles(root,join(root,audit,'attempts',key.attempt,'source'),
              checkAccess,(path,bytes)=>files.push({path,text:bytes.toString('latin1')}));
            // Latin-1 preserves high bytes for ASCII rejection. Compare the full original
            // USER projection (including evidence-bound fingerprints) before publishing.
            const policy=summarize(key,observed.files,observed.otherNames);
            if(observed.entries===undefined || JSON.stringify(policy)!==JSON.stringify(before.policy))
              throw Error('Source mismatch');
            guard();
            const {prepare}=await import('../services/docker-expansion/preparation.mjs');
            const now=resolveCurrent();
            const result=prepare({context:{...key,inspection:before.inspection},files,
              entries:observed.entries,startedAt,signal:controller.signal},{...key,inspection:now.inspection});
            // Both policies use the same ascending ASCII path order. Reconcile against
            // the exact input order independently of the panel's priority sort.
            const ordered=files.map(f=>f.path).sort();
            const linked='records' in result ? {...result,records:result.records.map((record,index)=>{
              const accepted=policy.files[index];
              if(!accepted || accepted.path!==ordered[index])throw Error('Artifact mismatch');
              return {...record,userFingerprint:accepted.fingerprint};
            })} : result;
            if('records' in linked && (linked.records.length!==policy.files.length ||
                Buffer.byteLength(JSON.stringify(linked))>65536))throw Error('Expansion budget');
            const after=resolveCurrent();
            if(after.inspection!==before.inspection || JSON.stringify(after.policy)!==JSON.stringify(policy))
              throw Error('Assessment changed');
            guard();
            return res.json({data:{...after.scope,ready:true,expansion:{
              audit,attempt:key.attempt,policyRun:key.run,review:randomUUID(),result:linked}}});
          } finally {
            res.off('close',cancel);
            expanding=false;
          }
        }
        if(op.data.action==='cancel'){
          if(!active || active.run!==op.data.run || active.owner!==owner || active.audit!==audit)return res.sendStatus(409);
          active.cancel();
        }else{
          if(active || expanding || !attempt)return res.sendStatus(409);
          start(audit,owner,String(attempt),()=>isAuthEnforced() && attemptId()===attempt);
        }
      }else if(req.method!=='GET') return res.sendStatus(405);
      // Revalidate even on a recovery GET. Never expose a stale record with only
      // a disabled button when the caller no longer owns a current session.
      let scope:DockerScope={availability:'unavailable'};
      db.exec('BEGIN');
      try {
        if(attempt && isAuthEnforced() && attemptId()===attempt){
          const fresh=read(audit);
          if(fresh.currentAttempt===attempt)scope=fresh;
        }
        db.exec('COMMIT');
      } catch {
        db.exec('ROLLBACK');
        throw Error('Policy unavailable');
      }
      res.json({data:{ready:!!scope.currentAttempt && scope.availability!=='unavailable' && !active && !expanding,...scope}});
    } catch { res.sendStatus(503); }
  });
  // This router is mounted only in the existing disposable authenticated profile.
  // Never accept a URL, paths, report contents or native observations from a client.
  routes.post('/audits/:id/offline-review',authenticateRequest,requireRole(['admin','auditor']),requireAuditOwnership,async(req,res)=>{
    res.set('Cache-Control','private, no-store');
    const audit=String(req.params.id),owner=req.user!.id;
    if(!isAuthEnforced()||!z.string().uuid().safeParse(audit).success||req.originalUrl.includes('?')||
       req.headers.origin!=='http://127.0.0.1:5273'||!req.is('application/json'))return res.sendStatus(403);
    const command=offlineRequest.safeParse(req.body);
    if(!command.success)return res.sendStatus(400);
    if(active||expanding)return res.sendStatus(409);
    const abort=new AbortController();
    const stop=()=>abort.abort();
    const timer=setTimeout(stop,limits.ms);
    const deadline=performance.now()+limits.ms;
    res.once('close',stop);
    try {
      const token=hashSessionToken(extractToken(req)??'');
      const live=()=>{
        if(!isAuthEnforced()||abort.signal.aborted||res.destroyed||performance.now()>=deadline||active||expanding)
          throw Error('Unavailable');
        db.exec('BEGIN');
        try {
          const attempt=current.get(audit,owner,token,new Date().toISOString())?.attempt;
          const matches=db.prepare(authority).all(audit);
          const at=matches.length===1?matches[0]:undefined;
          if(!at||at.id!==command.data.inspection||at.attempt_id!==attempt||attempt!==command.data.attempt)
            throw Error('Stale inspection');
          const run=db.prepare('SELECT active_run_id FROM audit_inspections WHERE audit_id=? AND id=? AND authoritative_attempt_id=?')
            .get(audit,at.id,attempt)?.active_run_id;
          const binding=scopeSchema.parse({owner,audit,attempt,inspection:at.id,activeRun:run});
          db.exec('COMMIT');
          return binding;
        }catch{
          db.exec('ROLLBACK');
          throw Error('Unavailable');
        }
      };
      const original=live();
      const bound=()=>{
        const snapshot=live();
        if(snapshot.activeRun!==original.activeRun)throw Error('Superseded');
        return snapshot;
      };
      const result=await projectOffline(bound,command.data.selection,randomUUID(),abort.signal);
      if(abort.signal.aborted||res.destroyed||performance.now()>=deadline)throw Error('Expired');
      if(result.status==='reviewed')bound();
      return res.json({data:result});
    } catch {
      if(!res.destroyed)return res.status(409).json({data:{status:'unavailable'}});
    } finally {
      clearTimeout(timer);
      res.off('close',stop);
    }
  });
  return routes;
}
