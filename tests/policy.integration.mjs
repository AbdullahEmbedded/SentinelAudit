import {generateKeyPairSync,sign} from 'node:crypto';
// Future isolated PostgreSQL test. No service startup or external mail.
// Harness receives a disposable adapter AFTER schema and policy bootstrap.
import assert from 'node:assert/strict';
import {installAccess} from '../access.mjs';
import {randomUUID} from 'node:crypto';
export async function exercise(db,env){
 const p=await db.get('SELECT * FROM sa_policy');
 assert.equal(p.owner_email,'owner@example.invalid');
 assert.equal(p.mode,'restricted');
 assert.equal(Number((await db.get('SELECT count(*) n FROM users')).n),0);
 const original=globalThis.fetch;
 const {publicKey,privateKey}=generateKeyPairSync('rsa',{modulusLength:2048});
 globalThis.fetch=async url=>{
   assert.equal(url,'https://www.googleapis.com/oauth2/v3/certs');
   return Response.json({keys:[{...publicKey.export({format:'jwk'}),kid:'fixture',alg:'RS256',use:'sig'}]},
     {headers:{'cache-control':'public, max-age=300'}});
 };
 const encode=x=>Buffer.from(JSON.stringify(x)).toString('base64url');
 function credential(sub,nonce,mail){
   const now=Math.floor(Date.now()/1000);
   const data=encode({kid:'fixture',alg:'RS256'})+'.'+encode({iss:'https://accounts.google.com',
     email:mail||sub+'@example.invalid',email_verified:true,sub,nonce,iat:now,exp:now+300,aud:env.GOOGLE_CLIENT_ID});
   return data+'.'+sign('RSA-SHA256',Buffer.from(data),privateKey).toString('base64url');
 }
 try{
  function instance(){
   let handler;
   installAccess({use:fn=>{handler=fn;}},db,env);
   return async (path,body,token,secret,ip='192.0.2.10')=>{
    const cookie=[token&&'__Host-sa='+token,secret&&'__Host-gis-'+body.nonce+'='+secret].filter(Boolean).join('; ');
    const r={path:'/api/'+path,method:body?'POST':'GET',body,get:()=>ip,headers:{cookie}};
    const result={status:200};
    const res={status(n){result.status=n;return this;},json(data){result.data=data;},cookie(name,value,options){
      assert.ok(options.httpOnly&&options.secure&&options.sameSite==='strict');
      if(name.startsWith('__Host-gis-'))result.secret=value;
      else{assert.equal(name,'__Host-sa');result.token=value;}
    },clearCookie(){result.clear=true;}};
    await handler(r,res,()=>{result.forward=true;});
    return result;
   };
  }
  const call=instance(),other=instance();
  async function request(sub,ip,mail){
   const c=await call('access/challenge',{},null,null,ip);
   assert.equal(c.status,200);
   const body={nonce:c.data.nonce,credential:credential(sub,c.data.nonce,mail)};
   return ()=>other('access/google',body,null,c.secret,ip);
  }
  async function login(sub,ip){
   const complete=await request(sub,ip);
   const ok=await complete();
   assert.equal(ok.status,200);assert.equal(ok.data.user.role,'auditor');
   assert.equal((await complete()).status,403);
   return ok;
  }
  const guest='student',invited='staff';
  assert.equal((await (await request(guest))()).status,403);
  const a=await call('access/challenge',{}),b=await call('access/challenge',{});
  assert.notEqual(a.data.nonce,b.data.nonce);
  const input={nonce:a.data.nonce,credential:credential('owner',a.data.nonce)};
  assert.equal((await call('access/google',input,null,b.secret)).status,403);
  assert.equal((await call('access/google',input,null,a.secret)).status,200);
  const owner=await login('owner');
  assert.equal(owner.data.user.id,env.OWNER_ID);
  const panel=async()=>(await other('access/panel',null,owner.token)).data;
  async function change(values){
   const action={...values,version:(await panel()).version};
   const c=await call('access/challenge',{action},owner.token);
   assert.equal(c.status,200);
   const body={action,nonce:c.data.nonce,credential:credential('owner',c.data.nonce)};
   assert.equal((await other('access/google',body,owner.token,c.secret)).status,200);
   assert.equal((await call('access/google',body,owner.token,c.secret)).status,403);
  }
  await change({op:'allow',subject:invited});
  const account=await login(invited,'192.0.2.11');
  await change({op:'mode',mode:'public',minutes:60});
  const first=await login(guest,'192.0.2.12'),second=await login(guest,'192.0.2.12');
  assert.equal(first.data.user.id,second.data.user.id);
  assert.equal((await call('access/panel',null,second.token)).status,403);
  assert.equal((await call('access/challenge',{action:{op:'suspend',subject:guest,version:3}},second.token)).status,403);
  assert.equal((await call('access/challenge',{action:{op:'suspend',subject:'owner',version:3}},owner.token)).status,403);
  assert.equal((await (await request('other',undefined,p.owner_email))()).status,403);
  const expired=await request(guest,'192.0.2.12');
  await db.run("UPDATE sa_challenges SET expires=clock_timestamp()-interval '1 minute'");
  assert.equal((await expired()).status,403);
  // Exercise actual tenant routes without the public Render listener.
  const {default:express}=await import('express');
  const {default:httpTest}=await import('supertest');
  const {default:api}=await import('../release/apps/api/dist/app.js');
  const {ensureDatabaseReady}=await import('../release/apps/api/dist/db/index.js');
  await ensureDatabaseReady();
  const web=express();
  installAccess(web,db,env);
  web.use(api);
  const client=httpTest(web);
  const as=(req,token)=>req.set('X-SA-Client','192.0.2.12').set('Cookie','__Host-sa='+token);
  const created=await as(client.post('/api/audits'),second.token).send({
    project_name:'DEMO - No real scan - Library',input_mode:'url_only',target_url:'https://campus.example.invalid',
    authorization_confirmed:true,scope_description:'Synthetic exercise only. No real scan.'
  });
  assert.equal(created.status,201);
  const path='/api/audits/'+created.body.data.id;
  assert.equal((await as(client.get(path),account.token)).status,404);
  const record=await as(client.post(path+'/reports'),second.token).send({format:'json'});
  assert.equal(record.status,201);
  const download=path+'/reports/'+record.body.data.id+'/download';
  assert.equal((await as(client.get(download),account.token)).status,404);
  const saved=await as(client.get(download),second.token);
  assert.equal(saved.status,200);
  assert.match(JSON.stringify(saved.body),/No real scan/);
  const count=async()=>Number((await db.get('SELECT count(*) AS n FROM sa_files')).n);
  assert.equal(await count(),1);
  await db.exec("ALTER TABLE reports ADD CONSTRAINT sa_fail_fixture CHECK (format <> 'markdown')");
  try{
    const failed=await as(client.post(path+'/reports'),second.token).send({format:'markdown'});
    assert.ok(failed.status>=400);
    assert.equal(await count(),1);
  }finally{await db.exec('ALTER TABLE reports DROP CONSTRAINT sa_fail_fixture');}
  // Pause an authenticated response until restriction commits on another instance.
  let release,notify;
  const ready=new Promise(resolve=>{notify=resolve;});
  const wait=new Promise(resolve=>{release=resolve;});
  const delayed=express();
  installAccess(delayed,db,env);
  delayed.get('/api/audits',async(_req,res)=>{notify();await wait;res.json({private:true});});
  const pending=as(httpTest(delayed).get('/api/audits'),second.token).timeout(8000).then(x=>x);
  await Promise.race([ready,pending.then(()=>{throw Error('Unexpected early release');})]);
  try{await change({op:'mode',mode:'restricted',minutes:0});}finally{release();}
  const result=await pending;
  assert.equal(result.status,401);
  assert.equal(result.body.private,undefined);
  assert.equal((await as(client.get(download),second.token)).status,401);
  assert.equal((await instance()('audits',null,second.token)).status,401);
  assert.equal((await other('audits',null,account.token)).forward,true);
  await change({op:'suspend',subject:invited});
  assert.equal((await other('audits',null,account.token)).status,401);
  await change({op:'mode',mode:'public',minutes:30});
  assert.equal((await (await request(invited))()).status,403);
  await change({op:'restore',subject:invited});
  assert.equal((await login(invited)).data.user.id,account.data.user.id);
  assert.equal((await other('audits',null,second.token)).status,401);
  await db.run("UPDATE sa_policy SET expires=clock_timestamp()-interval '1 minute'");
  assert.equal((await panel()).mode,'restricted');
  assert.equal((await call('auth/logout',{},owner.token)).clear,true);
  assert.equal((await other('access/panel',null,owner.token)).status,401);
 }finally{globalThis.fetch=original;}
}
