// Inactive future isolated test. Copy pinned Pages function verbatim as edge.mjs.
// No actual transport. Use a dedicated offline process with no other tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import {onRequest} from './edge.mjs';
const env={SITE:'https://fixture.pages.dev',API_ORIGIN:'https://fixture.onrender.com',EDGE_KEY:'a'.repeat(64)};
const cookie='__Host-sa='+'b'.repeat(64);
test('synthetic edge contract',async t=>{
 const calls=[];
 let reply;
 const original=globalThis.fetch;
 globalThis.fetch=async(url,opts)=>{calls.push({url,opts});return reply()};
 const send=(path,method='GET',extra={})=>onRequest({env,request:new Request(env.SITE+path,{method,
  headers:{'cf-connecting-ip':'192.0.2.9',origin:env.SITE,'content-type':'application/json',...extra}})});
 try{
  await t.test('deny unauthorized inputs before dispatch',async()=>{
   for(const args of [['/api/auth/me','GET',{authorization:'invalid'}],['/api/audits','POST',{origin:'https://other.invalid'}],
     ['/api/access/start','POST',{'content-type':'text/plain'}],['/api/health','GET',{'cf-connecting-ip':''}],['/api/audits','PUT']])
    assert.equal((await send(...args)).status,403);
   for(const name of ['start','finish','confirm','apply'])assert.equal((await send('/api/access/'+name,'POST')).status,403);
   assert.equal(calls.length,0);
  });
  await t.test('only trusted headers and a single session',async()=>{
   reply=()=>new Response('ok',{headers:{'set-cookie':cookie,'x-unexpected':'omit'}});
   const res=await send('/api/auth/me','GET',{cookie:'other=x; '+cookie,'x-sa-edge':'ignore','x-forwarded-for':'ignore'});
   const {url,opts}=calls.at(-1);
   assert.equal(url,env.API_ORIGIN+'/api/auth/me');
   assert.equal(opts.headers.get('cookie'),cookie);
   assert.equal(opts.headers.get('x-sa-edge'),env.EDGE_KEY);
   assert.equal(opts.headers.get('x-sa-client'),'192.0.2.9');
   assert.equal(opts.headers.has('x-forwarded-for'),false);
   assert.equal(res.headers.has('set-cookie'),false);
   assert.equal(res.headers.has('x-unexpected'),false);
   assert.equal(res.headers.get('cache-control'),'private, no-store');
   const prior=calls.length;assert.equal((await send('/api/auth/me','GET',{cookie:cookie+'; '+cookie})).status,403);
   assert.equal(calls.length,prior);
  });
  await t.test('overlapping Google confirmations forward only the selected binding',async()=>{
   const first='1'.repeat(64),second='2'.repeat(64);
   const a='__Host-gis-'+first+'='+'a'.repeat(64);
   const b='__Host-gis-'+second+'='+'b'.repeat(64);
   reply=()=>new Response(null,{headers:{'set-cookie':b+'; Secure; HttpOnly; SameSite=Strict; Path=/'}});
   const start=await send('/api/access/challenge','POST');
   assert.equal(start.headers.get('set-cookie'),b+'; Secure; HttpOnly; SameSite=Strict; Path=/');
   const end=await send('/api/access/google','POST',{'x-sa-challenge':second,cookie:[a,b,cookie].join('; ')});
   assert.equal(calls.at(-1).opts.headers.get('cookie'),b+'; '+cookie);
   assert.equal(end.headers.has('set-cookie'),false);
  });

  await t.test('login and logout cookie return paths',async()=>{
   for(const name of ['access/google','auth/logout']){
    const value=(name==='auth/logout'?'__Host-sa=; Max-Age=0':cookie)+'; Secure; HttpOnly; SameSite=Strict; Path=/';
    reply=()=>new Response(null,{headers:{'set-cookie':value}});
    assert.equal((await send('/api/'+name,'POST')).headers.get('set-cookie'),value);
   }
  });
  await t.test('redirect refusal and outage without mutation replay',async()=>{
   reply=()=>new Response(null,{status:302,headers:{location:'https://other.invalid'}});
   const blocked=await send('/api/health');
   assert.equal(blocked.status,403);
   assert.equal(blocked.headers.has('location'),false);
   assert.equal(calls.at(-1).opts.redirect,'manual');
   const before=calls.length;
   reply=()=>{throw Error('offline')};
   assert.equal((await send('/api/audits','POST')).status,503);
   assert.equal(calls.length,before+1);
  });
 }finally{globalThis.fetch=original}
});