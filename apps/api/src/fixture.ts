import { execFileSync } from 'node:child_process';
import { createHash, randomBytes, randomUUID, X509Certificate } from 'node:crypto';
import { readFileSync, realpathSync, statSync } from 'node:fs';
import { once } from 'node:events';
import { request, createServer } from 'node:https';
import { checkServerIdentity, TLSSocket } from 'node:tls';
import type { Socket } from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import { Router } from 'express';
import { z } from 'zod';
import { authenticateRequest, extractToken, isAuthEnforced, requireAuditOwnership, requireRole } from './auth/middleware.js';
import { hashSessionToken } from './auth/crypto.js';
import { config } from './config/index.js';
import { approvedFixtureRecord } from './routes/authority.js';
import { reportService } from './services/report.js';

const name = 'fixture.sentinelaudit.invalid';
const host = '127.0.0.1';
const executable = String.raw`D:\SentinelAudit-runtime\v26.15.0-win-x64\node.exe`;
const pin = '833569f1bb586ea2e7547383f02b5f1fc3fb70fd9204399c40625603c3794588';
function requireProfile() {
  if (process.execPath !== executable || process.version !== 'v26.15.0' ||
      realpathSync.native(executable) !== executable || statSync(executable).nlink !== 1 ||
      createHash('sha256').update(readFileSync(executable)).digest('hex') !== pin ||
      process.env.NODE_TLS_REJECT_UNAUTHORIZED || process.env.NODE_USE_ENV_PROXY ||
      !isAuthEnforced() || !config.auth.enabled || config.db.type !== 'sqlite' ||
      !/^D:\\SentinelAudit-C1-disposable\\live-[a-zA-Z0-9]{6}\\isolated\.db$/.test(config.db.path) ||
      realpathSync.native(config.db.path) !== config.db.path) throw Error('Fixture profile required');
}

const prepare = String.raw`$ErrorActionPreference='Stop'
$key=[Security.Cryptography.RSACng]::new(2048)
$req=[Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=fixture.sentinelaudit.invalid',$key,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
$san=[Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
$san.AddDnsName('fixture.sentinelaudit.invalid')
$req.CertificateExtensions.Add($san.Build())
$req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false,$false,0,$true))
$cert=$req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-1),[DateTimeOffset]::UtcNow.AddHours(1))
try {
[Console]::WriteLine([Convert]::ToBase64String($cert.RawData))
[Console]::Write([Convert]::ToBase64String($cert.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx)))
} finally {$cert.Dispose();$key.Dispose()}`;
type Scenario = 'normal' | 'redirect' | 'timeout' | 'disconnect' | 'wrongTrust' | 'missing';
import { event, evaluate, readObservation, result, source, type FixtureEvent } from './fixture-policy.js';
export type { FixtureEvent } from './fixture-policy.js';
const command = z.union([z.object({action:z.literal('start')}).strict(),
  z.object({action:z.literal('cancel'),run:z.string().uuid()}).strict()]);

// Only the disposable launcher imports this module. The client never accepts an address.
export async function createFixture() {
  requireProfile();
  const [der, secret] = execFileSync(String.raw`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
    ['-NoProfile','-NonInteractive','-Command',prepare], {encoding:'utf8',windowsHide:true,timeout:15000,
      stdio:['ignore','pipe','ignore']}).trim().split(/\r?\n/);
  const cert = new X509Certificate(Buffer.from(der,'base64'));
  const canary = randomBytes(20).toString('hex');
  let scenario: Scenario = 'normal';
  const sockets = new Set<Socket>();
  const counts = { attempts: 0, connections: 0, heads: 0, invalid: 0 };
  const server = createServer({pfx:Buffer.from(secret,'base64'),maxHeaderSize:4096,
    handshakeTimeout:3000,requestTimeout:4000,headersTimeout:3000}, (req,res) => {
    if (req.method !== 'HEAD' || req.url !== '/' || req.headers.host !== authority ||
        req.headers.authorization || req.headers.cookie || req.socket.remoteAddress !== host) {
      counts.invalid++;
      res.destroy();
      return;
    }
    counts.heads++;
    if (scenario === 'disconnect') return res.destroy();
    const mode = scenario;
    const timer = setTimeout(() => {
      if (mode === 'redirect') res.setHeader('Location','/ignored?' + canary);
      if (mode !== 'missing') {
        res.setHeader('Content-Security-Policy',"default-src 'none'");
        res.setHeader('Strict-Transport-Security','max-age=60');
        res.setHeader('Set-Cookie','sample=' + canary + '; Secure; HttpOnly; SameSite=Strict');
      }
      res.writeHead(mode === 'redirect' ? 302 : 200);
      res.end();
    }, mode === 'timeout' ? 6000 : 1500);
    res.once('close',()=>clearTimeout(timer));
  });
  server.maxConnections = 4;
  server.maxRequestsPerSocket = 1;
  server.setTimeout(5000);
  server.on('connection', socket => {
    counts.connections++;
    sockets.add(socket);
    socket.once('close',()=>sockets.delete(socket));
  });
  server.listen({host,port:0,exclusive:true});
  await once(server,'listening');
  const address = server.address();
  if (!address || typeof address === 'string' || address.address !== host) {
    server.close();
    throw Error('Unexpected binding');
  }
  const port = address.port;
  const authority = name + ':' + port;
  const destination = 'https://' + authority + '/';
  function observe(signal: AbortSignal) {
    return new Promise<z.infer<typeof result>>((resolve,reject) => {
      if (!server.listening || counts.attempts >= 10 || signal.aborted) return reject();
      counts.attempts++;
      const client = request({host,port,method:'HEAD',path:'/',agent:false,signal,
        headers:{Host:authority,Connection:'close'},maxHeaderSize:4096,
        servername:name,ca:scenario === 'wrongTrust' ? [] : [cert.toString()],rejectUnauthorized:true,
        checkServerIdentity:(_,peer)=>checkServerIdentity(name,peer) ||
          (peer.fingerprint256 !== cert.fingerprint256 ? Error('Identity mismatch') : undefined)
      }, response => {
        try {
          const socket = response.socket;
          if (!(socket instanceof TLSSocket) || !socket.authorized || socket.remoteAddress !== host ||
              socket.remotePort !== port || socket.getPeerCertificate().fingerprint256 !== cert.fingerprint256) throw Error();
          const headers = response.headers;
          const cookie = headers['set-cookie']?.[0]?.split(';').slice(1).map(s=>s.trim().toLowerCase());
          const attr = (key:string)=>!cookie ? 'not_applicable' : cookie.includes(key) ? 'present' : 'absent';
          resolve(result.parse({ HTTP:response.statusCode, HTTPS:'observed',
            TLS:(scenario === 'missing' ? null : socket.getProtocol()) ?? 'unavailable',
            Certificate:'verified',Valid_from:new Date(cert.validFrom).toISOString(),Valid_until:new Date(cert.validTo).toISOString(),
            CSP:headers['content-security-policy'] === undefined ? 'absent':'present',
            HSTS:headers['strict-transport-security'] === undefined ? 'absent':'present',
            Cookie_Secure:attr('secure'),Cookie_HttpOnly:attr('httponly'),Cookie_SameSite_Strict:attr('samesite=strict')
          }));
        } catch { reject(); } finally { response.destroy(); }
      });
      client.once('error', (error:NodeJS.ErrnoException) => {
        const verification = /CERT|SELF_SIGNED|ISSUER|VERIFY_LEAF/.test(error.code ?? '') || error.message === 'Identity mismatch';
        resolve({HTTP:'unavailable',HTTPS:verification?'unverified':'unavailable',
          TLS:verification?'verification failed':'unavailable'});
      });
      client.end();
    });
  }

  const db = new DatabaseSync(config.db.path);
  let stop = () => {};
  function mount(audit: string, owner: string) {
    const routes = Router();
    const latest = () => {
      const row = db.prepare("SELECT id, user_id, details, created_at FROM security_audit_events WHERE event_type='fixture_head' AND resource_id=? ORDER BY rowid DESC LIMIT 1").get(audit);
      if (!row) return undefined;
      const raw = JSON.parse(String(row.details));
      if (row.user_id !== owner || (raw.state === 'completed' &&
          !db.prepare('SELECT 1 FROM audits WHERE id=? AND user_id=? AND target_url=?').get(audit,owner,destination))) {
        throw Error('Fixture context changed');
      }
      // One disposable fixture and one active run. The binding is written at start.
      const run = raw.policy === undefined ? raw.run : db.prepare(
        "SELECT resource_id FROM security_audit_events WHERE event_type='fixture_binding' AND user_id=? ORDER BY rowid DESC LIMIT 1"
      ).get(owner)?.resource_id;
      return readObservation(raw,{audit,owner,destination,run:String(run),at:String(row.created_at),observation:String(row.id)});
    };
    function record(run:string, state:FixtureEvent['state'], grant:string|null, result?:FixtureEvent['result'],
      finalCheck?: () => 'denied' | 'failed' | undefined): void {
      const at = new Date().toISOString();
      const data = event.parse({source,run,at,state,result});
      const observation = randomUUID();
      const policy = state === 'completed' ? evaluate(data,{audit,owner,destination,run,at,observation}) : undefined;
      const invalid = finalCheck?.();
      if (invalid) return record(run,invalid,null);
      db.prepare("INSERT INTO security_audit_events(id,event_type,user_id,resource_id,details,created_at) VALUES (?,'fixture_head',?,?,?,?)")
        .run(observation,owner,audit,JSON.stringify({...data,policy}),at);
      if (grant && state === 'running') {
        db.prepare("INSERT INTO security_audit_events(id,event_type,user_id,resource_id,details,created_at) VALUES (?,'fixture_binding',?,?,?,?)")
          .run(randomUUID(),owner,run,JSON.stringify({grant}),at);
      }
    }
    function grantFor(hash:string) {
      if (!isAuthEnforced() || !server.listening || !db.prepare(`SELECT 1 FROM audits a JOIN users u ON u.id=a.user_id
        JOIN sessions s ON s.user_id=u.id WHERE a.id=? AND a.user_id=? AND u.role='auditor'
        AND s.token_hash=? AND s.expires_at>? AND a.input_mode='url_only' AND a.authorization_confirmed=1 AND a.target_url=?`)
        .get(audit,owner,hash,new Date().toISOString(),destination)) return null;
      const item = approvedFixtureRecord(db.prepare('SELECT * FROM target_authorizations WHERE audit_id=?').all(audit),owner,audit,destination);
      return item && db.prepare("SELECT 1 FROM users WHERE id=? AND role='admin'").get(item.decided_by)
        ? item.id : null;
    }
    function locked<T>(action:()=>T) {
      db.exec('BEGIN IMMEDIATE');
      try {
        const value = action();
        db.exec('COMMIT');
        return value;
      } catch {
        db.exec('ROLLBACK');
        throw Error('Fixture state unavailable');
      }
    }
    let active: {run:string, finish:(state:FixtureEvent['state'],data?:FixtureEvent['result'])=>void} | undefined;
    let broken = false;
    const previous = latest();
    if (previous?.state === 'running') record(previous.run,'failed',null);
    reportService.fixtureReader = async (id, tx) => {
      if (id !== audit) return;
      if (broken) throw Error('Observation unavailable');
      const row = await tx.get<Record<string, unknown>>("SELECT id, user_id, details, created_at FROM security_audit_events WHERE event_type='fixture_head' AND resource_id=? ORDER BY rowid DESC LIMIT 1", [audit]);
      if (!row) return undefined;
      const raw = JSON.parse(String(row.details));
      if (row.user_id !== owner || (raw.state === 'completed' &&
          !await tx.get('SELECT 1 FROM audits WHERE id=? AND user_id=? AND target_url=?', [audit, owner, destination]))) {
        throw Error('Fixture context changed');
      }
      // One disposable fixture and one active run. The binding is written at start.
      const run = raw.policy === undefined ? raw.run : (await tx.get<{ resource_id: string }>(
        "SELECT resource_id FROM security_audit_events WHERE event_type='fixture_binding' AND user_id=? ORDER BY rowid DESC LIMIT 1",
        [owner]))?.resource_id;
      return readObservation(raw,{audit,owner,destination,run:String(run),at:String(row.created_at),observation:String(row.id)});
    };
    function start(hash:string) {
      requireProfile();
      const run = randomUUID();
      const grant = locked(()=>{
        const id = grantFor(hash);
        record(run,id?'running':'denied',id);
        return id;
      });
      if (!grant) return;
      const abort = new AbortController();
      const deadline = performance.now() + 3500;
      const watch = setInterval(()=>{
        try { if (grantFor(hash) !== grant) finish('denied'); }
        catch { finish('failed'); }
      },150);
      const timer = setTimeout(()=>finish('failed'),3500);
      function finish(state:FixtureEvent['state'],data?:FixtureEvent['result']) {
        if (active?.run !== run) return;
        active = undefined;
        clearInterval(watch);
        clearTimeout(timer);
        abort.abort();
        try {
          locked(()=>{
            const current = latest();
            if (current?.run !== run || current.state !== 'running') throw Error();
            if (state === 'completed' || data) {
              if (grantFor(hash) !== grant) return record(run,'denied',null);
              if (performance.now() >= deadline) return record(run,'failed',null);
            }
            record(run,state,null,data,state === 'completed' ? () =>
              grantFor(hash) !== grant ? 'denied' : performance.now() >= deadline ? 'failed' : undefined : undefined);
          });
        } catch { broken = true; }
      }
      active = {run,finish};
      try {
        locked(()=>{
          if (grantFor(hash) !== grant) throw Error();
          void observe(abort.signal).then(data=>finish(data.HTTPS === 'observed'?'completed':'failed',data),
            ()=>finish('failed'));
        });
      } catch { finish('failed'); }
    }
    stop = ()=>active?.finish('cancelled');
    routes.all('/audits/:id/observation',authenticateRequest,requireRole(['admin','auditor']),requireAuditOwnership,(req,res)=>{
      res.set('Cache-Control','private, no-store');
      if (req.params.id !== audit || !isAuthEnforced() || req.originalUrl.includes('?')) return res.sendStatus(403);
      const actor = req.user!;
      const hash = hashSessionToken(extractToken(req) ?? '');
      try {
        if (broken) return res.sendStatus(503);
        if (req.method === 'POST') {
          if (actor.id !== owner || actor.role !== 'auditor' || req.headers.origin !== 'http://127.0.0.1:5273') return res.sendStatus(403);
          const op = command.safeParse(req.body);
          if (!op.success) return res.sendStatus(400);
          if (op.data.action === 'start') {
            if (active || counts.attempts >= 10) return res.sendStatus(409);
            start(hash);
          } else {
            if (active?.run !== op.data.run) return res.sendStatus(409);
            stop();
          }
        } else if (req.method !== 'GET') return res.sendStatus(405);
        if (broken) return res.sendStatus(503);
        res.json({data:{ready:!active && counts.attempts < 10 && !!grantFor(hash),latest:latest()}});
      } catch { res.sendStatus(503); }
    });
    return routes;
  }
  return { destination, mount, counts, containsCanary:(text:string)=>text.includes(canary),
    // In-process fault controls only. No HTTP route selects a scenario.
    simulate:(mode:Scenario)=>{scenario=mode;},
    async close() {
      stop();
      reportService.fixtureReader = undefined;
      db.close();
      const closed = once(server,'close');
      server.close();
      for (const socket of sockets) socket.destroy();
      await closed;
      return !server.listening && [...sockets].every(socket=>socket.destroyed);
    }
  };
}
