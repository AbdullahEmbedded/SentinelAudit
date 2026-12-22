// Inactive. Under a future grant stage beside hosted-pg.mjs, with the reviewed pg dependency.
// No client construction, DNS, credentials or connections.
import test from 'node:test';
import assert from 'node:assert/strict';
import {hostedSettings} from './hosted-pg.mjs';
const host='ep-synthetic.ap-southeast-1.aws.neon.tech';
const config=Object.freeze({APPROVED_DB_HOST:host,APPROVED_DB_USER:'demo_role',
  APPROVED_DB_NAME:'demo_db',SA_HOSTING_ENABLED:'1',RENDER:'true',DB_SSL:'true'});
const uri='postgresql://demo_role:synthetic@'+host+'/demo_db';
test('TLS and channel binding required for pinned target',()=>{
  const p=hostedSettings(uri,config);
  assert.equal(p.host,host);
  assert.equal(p.port,5432);
  assert.equal(p.enableChannelBinding,true);
  assert.equal(p.ssl.servername,host);
  assert.equal(p.ssl.rejectUnauthorized,true);
  assert.equal(p.ssl.minVersion,'TLSv1.2');
  assert.equal(typeof p.ssl.checkServerIdentity,'function');
  assert.equal(typeof p.onConnect,'function');
  assert.equal(Object.hasOwn(p,'connectionString'),false);
});
const pooled=host.replace('synthetic','synthetic-pooler');
for(const [name,value,delta] of [
 ['pooled',uri.replace(host,pooled),{APPROVED_DB_HOST:pooled}],
 ['wrong endpoint',uri.replace('synthetic.ap','other.ap')],
 ['wrong role',uri.replace('demo_role','other')],
 ['wrong database',uri.replace('/demo_db','/other_db')],
 ['extra path',uri+'/other'],
 ['wrong port',uri.replace('/demo_db',':5433/demo_db')],
 ['query',uri+'?sslmode=disable'],
 ['fragment',uri+'#extra'],
 ['control',uri.replace(':synthetic@',':%0a@')],
 ['off',uri,{SA_HOSTING_ENABLED:'0'}],
 ['wrong runtime',uri,{RENDER:'false'}],
 ['TLS disabled',uri,{DB_SSL:'false'}],
 ['global bypass',uri,{NODE_TLS_REJECT_UNAUTHORIZED:'0'}]
])test('refuses '+name,()=>assert.throws(()=>hostedSettings(value,{...config,...delta}),
  {message:'Database admission refused'}));
test('rejects unauthenticated pool client before SQL',async()=>{
  let called=false;
  await assert.rejects(hostedSettings(uri,config).onConnect({query(){called=true}}),
    {message:'Database admission refused'});
  assert.equal(called,false);
});