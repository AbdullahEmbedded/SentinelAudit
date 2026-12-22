import test from 'node:test';
import assert from 'node:assert/strict';
import {PostgresDatabaseAdapter} from './postgres-adapter.js';
const scenarios=[
 ['success',[],['BEGIN','COMMIT'],false],
 ['body',['body'],['BEGIN','ROLLBACK'],false],
 ['commit',['COMMIT'],['BEGIN','COMMIT','ROLLBACK'],false],
 ['rollback',['body','ROLLBACK'],['BEGIN','ROLLBACK'],true],
 ['both',['COMMIT','ROLLBACK'],['BEGIN','COMMIT','ROLLBACK'],true],
];
for(const [label,errors,expected,discard] of scenarios){
 test('transaction '+label,async()=>{
  const calls=[],releases=[];
  const original=new Error('synthetic');
  const fake={
   async query(op){
    calls.push(op);
    if(errors.includes(op))throw op==='ROLLBACK'?new Error('rollback'):original;
   },
   release(flag){releases.push(flag)}
  };
  const receiver={pool:{async connect(){return fake}}};
  const result=PostgresDatabaseAdapter.prototype.transaction.call(receiver,async()=>{
    if(errors.includes('body'))throw original;
    return 19;
  });
  if(errors.length)await assert.rejects(result,e=>e===original);
  else assert.equal(await result,19);
  assert.deepEqual(calls,expected);
  assert.deepEqual(releases,[discard]);
 });
}