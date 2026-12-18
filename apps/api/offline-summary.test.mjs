import test from 'node:test';
import assert from 'node:assert/strict';
import {summarize} from './src/services/offline/report.mjs';
import {offlineSummary} from './offline-summary.mjs';

test('AL7 overview separates native flags and repeated imported severity',()=>{
  const mark='PRIVATE_MARKER';
  const issue={VulnerabilityID:mark,Severity:'HIGH'};
  const report=summarize({
    configuration:{profile:'django-json-v1',text:JSON.stringify({SECRET_KEY:mark})},
    trivy:JSON.stringify({SchemaVersion:2,Results:[{Target:mark,Vulnerabilities:[issue,issue]}]}),
    zap:'{'
  });
  const result=offlineSummary(report);
  assert.deepEqual(result.scope,['configuration','trivy','zap']);
  assert.deepEqual(result.rejected,['zap']);
  assert.equal(result.missing.length,8);
  assert.equal(result.importedRecords.high,2);
  assert.equal(Object.values(result.importedRecords).reduce((a,b)=>a+b),2);
  assert.ok(Object.values(result.nativeFlags).reduce((a,b)=>a+b)>0);
  assert.ok(result.guidance.some(g=>g.rule==='SA-CFG-07' && g.remedy.length>0));
  assert.ok(!JSON.stringify(result).includes(mark));
  assert.throws(()=>offlineSummary(JSON.parse(JSON.stringify(report))));
});
test('AL8 overview distinguishes malformed records from cap omissions',()=>{
  const row={File:'synthetic',RuleID:'example'};
  const result=offlineSummary(summarize({gitleaks:JSON.stringify([{},...Array(129).fill(row)])}));
  assert.deepEqual(result.incomplete,['gitleaks']);
  assert.equal(result.importedRecords.unknown,128);
  assert.equal(result.omittedRecords,1);
  assert.equal(result.unclassifiedRecords,1);
  assert.equal(result.guidance.length,1);
});
test('AL9 absent coverage produces no summary claim of safety',()=>{
  const result=offlineSummary(summarize({}));
  assert.equal(result.missing.length,11);
  assert.deepEqual(result.scope,[]);
  assert.deepEqual(result.guidance,[]);
  assert.match(result.notice,/No unique vulnerability total or clean assessment is inferred/);
});