import test from 'node:test';
import assert from 'node:assert/strict';
import {FindingDeduplicator} from './dist-findings/modules/scanners/deduplicator.js';

const at='2026-01-01T00:00:00Z';
const row=(scanner_id,severity,description,cwes,fingerprint='same')=>Object.freeze({
  scanner_id,severity,description,created_at:at,fingerprint,cwe_ids:Object.freeze(cwes)
});
test('AK1 duplicate union keeps immutable evidence and secondary attribution',()=>{
  const low=row('secondary','low','longer description',['CWE-1','CWE-2']);
  const high=row('primary','high','brief',['CWE-2']);
  const input=[low,high];
  const merged=FindingDeduplicator.deduplicate(input);
  assert.equal(merged.length,1);
  assert.equal(merged[0].scanner_id,'primary');
  assert.deepEqual(merged[0].cwe_ids,['CWE-2','CWE-1']);
  assert.deepEqual(merged[0].correlated_findings,[{scanner_id:'secondary',detected_at:at}]);
  assert.deepEqual(high.cwe_ids,['CWE-2']);
  assert.deepEqual(FindingDeduplicator.deduplicate([high,low]),merged);
});
test('AK2 matching CWE alone never collapses distinct fingerprints',()=>{
  const first=row('a','medium','short',['CWE-1']);
  const second=row('b','medium','longer',['CWE-1']);
  const other=row('a','medium','short',['CWE-1'],'other');
  const out=FindingDeduplicator.deduplicate([first,other,second]);
  assert.deepEqual(out.map(r=>r.scanner_id),['b','a']);
  assert.deepEqual(out.map(r=>r.fingerprint),['same','other']);
});