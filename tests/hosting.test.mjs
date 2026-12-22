// Run separately beside the pinned API release and original access suite.
import test from 'node:test';
import assert from 'node:assert/strict';
import {installAccess,eligible,isPublic} from '../access.mjs';
const config=()=>({OWNER_ID:'a1b2c3d4-1234-4123-8123-123456789abc',
 OWNER_EMAIL:'owner@example.invalid',OWNER_GOOGLE_SUB:'owner',
 CHALLENGE_KEY:'1'.repeat(64),EDGE_KEY:'2'.repeat(64),GOOGLE_CLIENT_ID:'123-test.apps.googleusercontent.com'});
const mount=env=>installAccess({use(fn){assert.equal(typeof fn,'function')}},{type:'postgres'},env);
test('no implicit activation',()=>assert.throws(()=>mount(config()),/Hosting disabled/));
test('explicitly disabled',()=>assert.throws(()=>mount({...config(),SA_HOSTING_ENABLED:'0'}),/Hosting disabled/));
test('no calendar deadline required',()=>assert.doesNotThrow(()=>mount({...config(),SA_HOSTING_ENABLED:'1'})));
test('registration expiry leaves authorized accounts and owner eligible',()=>{
 const ended={mode:'public',expires:'past',live:false};
 assert.equal(isPublic(ended),false);
 assert.equal(eligible(ended,null,false),false);
 assert.equal(eligible(ended,{allowed:true},false),true);
 assert.equal(eligible(ended,null,true),true);
 assert.equal(eligible(ended,{allowed:true,suspended:true},false),false);
});
test('no client ID means no Google authentication',()=>assert.throws(()=>mount({...config(),SA_HOSTING_ENABLED:'1',GOOGLE_CLIENT_ID:''})));
test('owner subject cannot be omitted',()=>assert.throws(()=>mount({...config(),SA_HOSTING_ENABLED:'1',OWNER_GOOGLE_SUB:undefined})));
test('edge and challenge secrets must be independent',()=>assert.throws(()=>mount({...config(),SA_HOSTING_ENABLED:'1',CHALLENGE_KEY:config().EDGE_KEY})));