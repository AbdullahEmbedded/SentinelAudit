import {universityAuthorization} from './release/apps/api/dist/authz.js';
import {createHmac,randomUUID,randomBytes} from 'node:crypto';
import {googleIdentity} from './google.mjs';
import {isIP} from 'node:net';
import {z} from 'zod';
import {generateSessionToken,hashSessionToken} from './release/apps/api/dist/auth/crypto.js';
const email=z.string().trim().toLowerCase().email().max(254);
const uuid=z.string().uuid();
const version=z.number().int().positive();
const subject=z.string().regex(/^[A-Za-z0-9_-]{1,255}$/);
const action=z.discriminatedUnion('op',[
 z.object({op:z.literal('mode'),mode:z.enum(['public','restricted']),minutes:z.number().int().min(0).max(10080),version}).strict(),
 z.object({op:z.enum(['allow','remove','suspend','restore']),subject,version}).strict()
]);
const challenge=z.object({action:action.optional()}).strict();
const proof=challenge.extend({nonce:z.string().regex(/^[a-f0-9]{64}$/),credential:z.string().min(1).max(6144)}).strict();
const headers={secure:true,httpOnly:true,sameSite:'strict',path:'/'};
const SESSION_MAX_AGE_MS=30*24*60*60*1000; // 30 days persistent session (server-enforced + revocable)
const deny=res=>res.status(403).json({error:'Access unavailable'});
export function isPublic(p){
 return p?.mode==='public' && (p.expires===null||p.live===true);
}
export function eligible(p,member,owner){
 return owner || (!member?.suspended && (member?.allowed===true||isPublic(p)));
}
export function installAccess(app,db,env){
 const owner=uuid.parse(env.OWNER_ID),mailbox=email.parse(env.OWNER_EMAIL),ownerSub=subject.parse(env.OWNER_GOOGLE_SUB);
 const audience=env.GOOGLE_CLIENT_ID;
 if(!/^[0-9]+-[a-z0-9_-]+\.apps\.googleusercontent\.com$/.test(audience||'')||
   !/^[a-f0-9]{64}$/.test(env.CHALLENGE_KEY||'')||env.CHALLENGE_KEY===env.EDGE_KEY||db.type!=='postgres')throw Error('Access configuration');
 const mac=(...args)=>createHmac('sha256',env.CHALLENGE_KEY).update(JSON.stringify(args)).digest('hex');
 ensureLive();
 function ensureLive(){if(env.SA_HOSTING_ENABLED!=='1')throw Error('Hosting disabled');}
 const lock=async tx=>{
   await tx.get("SELECT singleton FROM sa_policy WHERE singleton FOR UPDATE");
   ensureLive();
   const p=await tx.get("SELECT *,expires>clock_timestamp() AS live FROM sa_policy WHERE singleton FOR UPDATE");
   if(!p||p.owner_id!==owner||p.owner_email!==mailbox||p.owner_sub!==ownerSub)throw Error('Owner pin mismatch');
   if(p.mode==='public'&&!isPublic(p)){
     const row=await tx.get("UPDATE sa_policy SET mode='restricted',expires=NULL,changed=clock_timestamp(),version=version+1 WHERE singleton RETURNING *");
     await revoke(tx);
     await log(tx,'expired','restricted',row.version);
     return row;
   }
   return p;
 };
 async function log(tx,op,subject,v){
   await tx.run('INSERT INTO sa_history(actor,action,subject,version) VALUES(?,?,?,?)',[owner,op,subject,v]);
 }
 async function revoke(tx){
   await tx.run('DELETE FROM sessions WHERE user_id<>? AND NOT EXISTS(SELECT 1 FROM sa_members m WHERE m.uid=sessions.user_id AND m.allowed AND NOT m.suspended)',[owner]);
 }
 async function account(tx,p,token){
   if(!token)return null;
   const u=await tx.get('SELECT u.id,u.email,u.role,m.google_sub,m.suspended,m.allowed FROM sessions s JOIN users u ON u.id=s.user_id JOIN sa_members m ON m.uid=u.id AND m.email=u.email WHERE s.token_hash=? AND s.expires_at>clock_timestamp() AND m.verified IS NOT NULL',[hashSessionToken(token)]);
   if(!u||u.role!=='auditor')return null;
   const own=u.id===owner&&u.google_sub===ownerSub;
   if((u.id===owner||u.google_sub===ownerSub)&&!own)return null;
   return eligible(p,u,own)?{...u,own}:null;
 }
 async function limit(tx,key,max,seconds){
   const r=await tx.get("INSERT INTO sa_usage(bucket,hits,expires) VALUES(?,1,clock_timestamp()+? * interval '1 second') ON CONFLICT(bucket) DO UPDATE SET hits=sa_usage.hits+1 WHERE sa_usage.hits<? RETURNING hits",[mac('limit',key),seconds,max]);
   return Boolean(r);
 }
 function cookie(req,name){
   const values=(req.headers.cookie||'').split(/;\s*/).filter(v=>v.startsWith(name+'='));
   const value=values[0]?.slice(name.length+1);
   return values.length===1&&/^[a-f0-9]{64}$/.test(value||'')?value:null;
 }
 async function issue(tx,p,token,a,ip){
   await tx.run('DELETE FROM sa_usage WHERE expires<=clock_timestamp()');
   await tx.run('DELETE FROM sa_challenges WHERE expires<=clock_timestamp()');
   if(!await limit(tx,'ip:'+ip,20,900))return null;
   if(a&&(!(await account(tx,p,token))?.own||a.version!==p.version||a.subject===ownerSub))return null;
   const secret=randomBytes(32).toString('hex'),nonce=randomBytes(32).toString('hex');
   const binding=mac('gis',secret,a?hashSessionToken(token):'login',a||null,p.version);
   await tx.run("INSERT INTO sa_challenges(binding,nonce,expires) VALUES(?,?,clock_timestamp()+interval '3 minutes')",[binding,nonce]);
   return {secret,nonce};
 }
 async function login(tx,p,identity){
   const own=identity.sub===ownerSub;
   const m=await tx.get('SELECT * FROM sa_members WHERE google_sub=?',[identity.sub]);
   if(!eligible(p,m,own))return {denied:true};
   let id=m?.uid;
   if(!id){
     if((own&&identity.email!==mailbox)||(!own&&identity.email===mailbox))return null;
     if(!own&&Number((await tx.get('SELECT count(*) AS n FROM sa_members WHERE uid IS NOT NULL')).n)>=100)return null;
     // Never adopt a previous user's data by email. Unique collisions fail closed.
     id=own?owner:randomUUID();
     await tx.run("INSERT INTO users(id,email,password_hash,role) VALUES(?,?,'disabled','auditor')",[id,identity.email]);
     if(m)await tx.run('UPDATE sa_members SET uid=?,email=?,verified=clock_timestamp() WHERE google_sub=? AND uid IS NULL',[id,identity.email,identity.sub]);
     else await tx.run('INSERT INTO sa_members(google_sub,email,uid,verified) VALUES(?,?,?,clock_timestamp())',[identity.sub,identity.email,id]);
   }
   if(own!==(id===owner))return null;
   const user=await tx.get("SELECT id,email,role,created_at,updated_at FROM users WHERE id=? AND role='auditor'",[id]);
   if(!user)return null;
   const fresh=generateSessionToken();
   await tx.run('DELETE FROM sessions WHERE expires_at<=clock_timestamp() OR user_id=?',[id]);
   await tx.run("INSERT INTO sessions(id,user_id,token_hash,expires_at) VALUES(?,?,?,clock_timestamp()+interval '30 days')",[randomUUID(),id,hashSessionToken(fresh)]);
   return {fresh,user};
 }
 app.use(async(req,res,next)=>{
   const path=req.path, ip=req.get('x-sa-client');
   if(!isIP(ip||''))return deny(res);
   const token=cookie(req,'__Host-sa'),secret=cookie(req,'__Host-gis-'+req.body?.nonce);
   delete req.headers.cookie;
   const post=req.method==='POST',get=req.method==='GET';
   if(post&&path==='/api/auth/logout'){
     if(token)await db.transaction(async tx=>{await lock(tx);await tx.run('DELETE FROM sessions WHERE token_hash=?',[hashSessionToken(token)]);});
     res.clearCookie('__Host-sa',headers);
     return res.json({data:{message:'Signed out'}});
   }
   if(post&&path==='/api/access/challenge'){
     const {action:a}=challenge.parse(req.body);
     const r=await db.transaction(async tx=>issue(tx,await lock(tx),token,a,ip));
     if(!r)return deny(res);
     res.cookie('__Host-gis-'+r.nonce,r.secret,{...headers,maxAge:180000});
     return res.json({nonce:r.nonce,clientId:audience});
   }
   let approved=null;
   if(post&&path==='/api/access/google'){
     const {action:a,credential}=proof.parse(req.body);
     if(!secret||(a&&!token))return deny(res);
     // Burn the challenge even on verification failure. No database lock during network I/O.
     const record=await db.transaction(async tx=>{
       const p=await lock(tx);
       const binding=mac('gis',secret,a?hashSessionToken(token):'login',a||null,p.version);
       const row=await tx.get('DELETE FROM sa_challenges WHERE binding=? AND expires>clock_timestamp() RETURNING nonce',[binding]);
       return row?{nonce:row.nonce,version:p.version}:null;
     });
     if(!record||record.nonce!==req.body.nonce)return deny(res);
     let identity;
     try{identity=await googleIdentity(credential,audience,record.nonce);}
     catch{return deny(res);}
     if(!a){
       const result=await db.transaction(async tx=>{
         const p=await lock(tx);
         return p.version===record.version?login(tx,p,identity):null;
       });
       ensureLive();
       if(result?.denied)return res.status(403).json({error:'Access unavailable',subject:identity.sub});
       if(!result)return deny(res);
       res.cookie('__Host-sa',result.fresh,{...headers,maxAge:SESSION_MAX_AGE_MS});
       return res.json({user:result.user});
     }
     if(identity.sub!==ownerSub||a.version!==record.version)return deny(res);
     approved=a;
   }
   if(!token)return res.status(401).json({error:'Sign in required'});
   const outcome=await db.transaction(async tx=>{
     const p=await lock(tx);
     const u=await account(tx,p,token);
     if(!u)return {status:401};
     if(!path.startsWith('/api/access/'))return {forward:true,uid:u.id};
     if(!u.own)return {status:403};
     if(get&&path==='/api/access/panel'){
       const members=await tx.all('SELECT google_sub AS subject,email,allowed,suspended,verified FROM sa_members WHERE google_sub<>? ORDER BY email',[ownerSub]);
       const history=await tx.all('SELECT id,action,subject,happened FROM sa_history ORDER BY id DESC LIMIT 30');
       return {panel:{mode:isPublic(p)?'public':'restricted',version:p.version,changed:p.changed,expires:p.expires,members,history}};
     }
     if(!approved)return {status:403};
     const a=approved;
     if(a.version!==p.version||a.subject===ownerSub)return {status:409};
     if(a.op==='mode'){
       await tx.run("UPDATE sa_policy SET mode=?,expires=CASE WHEN ?::integer>0 THEN clock_timestamp()+? * interval '1 minute' ELSE NULL END,changed=clock_timestamp(),version=version+1 WHERE singleton",[a.mode,a.mode==='public'?a.minutes:0,a.minutes]);
       if(a.mode==='restricted')await revoke(tx);
     }else{
       if(a.op==='allow'){
         await tx.run('INSERT INTO sa_members(google_sub,allowed) VALUES(?,true) ON CONFLICT(google_sub) DO UPDATE SET allowed=true',[a.subject]);
       }else{
         const result=a.op==='remove'?await tx.run('UPDATE sa_members SET allowed=false WHERE google_sub=?',[a.subject]):
           await tx.run('UPDATE sa_members SET suspended=? WHERE google_sub=?',[a.op==='suspend',a.subject]);
         if(!result.changes)return {status:409};
         if(a.op==='suspend'||(a.op==='remove'&&!isPublic(p)))await tx.run('DELETE FROM sessions WHERE user_id=(SELECT uid FROM sa_members WHERE google_sub=?)',[a.subject]);
       }
       await tx.run('UPDATE sa_policy SET version=version+1 WHERE singleton');
     }
     await log(tx,a.op,a.op==='mode'?a.mode:a.subject,p.version+1);
     return {ok:true};
   });
   ensureLive();
   if(outcome.forward){
     req.headers.cookie='sentinel_session='+token;
     const check=async tx=>{
       const u=await account(tx,await lock(tx),token);
       if(!u||u.id!==outcome.uid)throw Error('Session revoked');
       ensureLive();
     };
     // Recheck at actual dispatch under the same lock as mode changes.
     const send=res.send?.bind(res);
     if(send)res.send=body=>{
       if(res.statusCode>=400)return send(body);
       void db.transaction(async tx=>{
         await check(tx);
         if(!res.destroyed&&!res.headersSent)send(body);
       }).catch(()=>{
         if(res.headersSent)return res.destroy();
         res.removeHeader("Content-Disposition");
         res.removeHeader("Content-Length");
         res.status(401).type("application/json");
         send(JSON.stringify({error:"Session unavailable"}));
       });
       return res;
     };
     return universityAuthorization.run(check,next);
   }
   if(outcome.status)return res.status(outcome.status).json({error:'Access unavailable'});
   return res.json(outcome.panel||{ok:true});
 });
}
