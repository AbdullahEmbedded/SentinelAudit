import test from 'node:test';
import assert from 'node:assert/strict';
import {FindingDeduplicator} from './dist-findings/modules/scanners/deduplicator.js';

test('AM1 exact severity and length ties retain first evidence and prior attribution',()=>{
  const prior=Object.freeze({scanner_id:'prior',detected_at:'2026-01-01T00:00:00Z'});
  const make=(scanner_id,cwe)=>Object.freeze({fingerprint:'same',severity:'high',
    description:'same length',scanner_id,created_at:'2026-01-02T00:00:00Z',
    cwe_ids:Object.freeze([cwe]),correlated_findings:Object.freeze([prior])});
  const a=make('a','CWE-1'), b=make('b','CWE-2');
  for(const [first,second] of [[a,b],[b,a]]){
    const results=FindingDeduplicator.deduplicate([first,second]);
    assert.equal(results.length,1);
    const [out]=results;
    assert.equal(out.scanner_id,first.scanner_id);
    assert.deepEqual(out.cwe_ids,[...first.cwe_ids,...second.cwe_ids]);
    assert.deepEqual(out.correlated_findings,[prior,{scanner_id:second.scanner_id,detected_at:second.created_at}]);
    assert.deepEqual(first.correlated_findings,[prior]);
    assert.equal(first.cwe_ids.length,1);
  }
});