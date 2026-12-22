// Stage alongside the compiled release. No external requests.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {eligible,isPublic} from '../access.mjs';
const restricted={mode:'restricted',expires:null};
const open={mode:'public',expires:null};
for(const [name,policy,member,owner,expected] of [
 ['missing configuration',undefined,null,false,false],
 ['invalid mode',{mode:'unknown'},null,false,false],
 ['missing expiration field',{mode:'public'},null,false,false],
 ['expired window',{mode:'public',expires:'past',live:false},null,false,false],
 ['live window',{mode:'public',expires:'later',live:true},null,false,true],
 ['unlisted restricted',restricted,null,false,false],
 ['listed restricted',restricted,{allowed:true},false,true],
 ['owner recovery',restricted,null,true,true],
 ['public registration',open,null,false,true],
 ['suspended public',open,{suspended:true,allowed:true},false,false],
 ['suspended restricted',restricted,{suspended:true,allowed:true},false,false]
])test(name,()=>assert.equal(eligible(policy,member,owner),expected));
test('mode must match exactly',()=>assert.equal(isPublic({mode:'PUBLIC',expires:null}),false));
