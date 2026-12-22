import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {claims,googleIdentity} from '../google.mjs';
const now=1700000000,nonce='f'.repeat(64),aud='123-test.apps.googleusercontent.com';
const valid={iss:'https://accounts.google.com',
 sub:'fixture-user', email:'external@example.invalid',
 email_verified:true,iat:now-1,exp:now+60,aud,nonce};
for(const [name,patch] of Object.entries({
 'wrong issuer':{iss:'https://example.invalid'},'wrong audience':{aud:'different'},'foreign presenter':{azp:'different'},
 'missing verification':{email_verified:false},'string verification':{email_verified:'true'},
 'expired':{exp:now},'stale':{iat:now-181},'future':{iat:now+31},'not yet valid':{nbf:now+10},
 'missing subject':{sub:''},'invalid subject':{sub:123},'wrong nonce':{nonce:'e'.repeat(64)}
}))test(name,()=>assert.throws(()=>claims({...valid,...patch},aud,nonce,now)));
test('third-party email never replaces the Google subject',()=>{
 const other=claims({...valid,sub:'another-user'},aud,nonce,now);
 assert.notEqual(claims(valid,aud,nonce,now).sub,other.sub);
});
test('verify signed ID token with a mocked issuer key and reject altered payload',async()=>{
 const {publicKey,privateKey}=generateKeyPairSync('rsa',{modulusLength:2048});
 const original=globalThis.fetch;
 const encode=x=>Buffer.from(JSON.stringify(x)).toString('base64url');
 const issued=Math.floor(Date.now()/1000);
 const payload={...valid,iat:issued,exp:issued+180};
 const head=encode({alg:'RS256',kid:'test'});
 const data=head+'.'+encode(payload);
 const signature=sign('RSA-SHA256',Buffer.from(data),privateKey).toString('base64url');
 globalThis.fetch=async(url,options)=>{
  assert.equal(url,'https://www.googleapis.com/oauth2/v3/certs');
  assert.equal(options.redirect,'error');
  return Response.json({keys:[{...publicKey.export({format:'jwk'}),alg:'RS256',use:'sig',kid:'test'}]},
    {headers:{'cache-control':'public, max-age=300'}});
 };
 try{
  assert.equal((await googleIdentity(data+'.'+signature,aud,nonce)).sub,payload.sub);
  await assert.rejects(googleIdentity(head+'.'+encode({...payload,sub:'other'})+'.'+signature,aud,nonce));
  await assert.rejects(googleIdentity(data+'.'+signature,aud,'a'.repeat(64)));
  await assert.rejects(googleIdentity(encode({alg:'none',kid:'test'})+'.'+encode(payload)+'.fake',aud,nonce));
 }finally{globalThis.fetch=original;}
});