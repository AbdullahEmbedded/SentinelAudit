import test from 'node:test';
import assert from 'node:assert/strict';
import {FindingDeduplicator} from './dist-findings/modules/scanners/deduplicator.js';

test('AN1 repeated merges keep distinct secondary ancestry without repeating shared references',()=>{
  const ref=execution_id=>Object.freeze({scanner_id:'previous',execution_id});
  const make=(scanner_id,severity,refs)=>Object.freeze({
    scanner_id,severity,description:'fixture',fingerprint:'same',
    created_at:'2026-01-01T00:00:00Z',cwe_ids:Object.freeze([]),
    correlated_findings:Object.freeze(refs)
  });
  const first=make('first','high',[ref('A')]);
  const next=make('next','low',[ref('A'),ref('B')]);
  const [merged]=FindingDeduplicator.deduplicate([next,first]);
  const expected=[ref('A'),{scanner_id:'next',detected_at:next.created_at},ref('B')];
  assert.deepEqual(merged.correlated_findings,expected);
  const [again]=FindingDeduplicator.deduplicate([merged,next]);
  assert.deepEqual(again.correlated_findings,expected);
  assert.deepEqual(next.correlated_findings,[ref('A'),ref('B')]);
});