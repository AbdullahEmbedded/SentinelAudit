import {it,expect} from 'vitest';
import {normalizeFindings,readAssessment,retainSnapshot} from './src/services/findings';
import {InvalidScan} from './src/services/scanPresentation';

const row={audit_id:'audit',id:'finding',scan_id:'scan',scanner_id:'engine',rule_id:'rule',
  created_at:'2026-01-01T00:00:00Z',severity:'high',category:'configuration',
  title:'Synthetic',description:'Fixture',recommendation:'Fix',evidence:'AK_PRIVATE_MARKER'};
it('AK3 audit boundary and duplicate rejection preserve only redacted rows',()=>{
  const view=normalizeFindings([row,{...row,audit_id:'other',id:'foreign'},row],'audit');
  expect(view.state).toBe('incomplete');
  expect(view.rows).toHaveLength(1);
  expect(view.rows?.[0]).toMatchObject({id:'finding',evidence:'redacted',recommendation:'Fix'});
  expect(JSON.stringify(view)).not.toContain('AK_PRIVATE_MARKER');
  expect(normalizeFindings([{...row,severity:'unexpected'}],'audit')).toEqual({state:'malformed',rows:null});
});
it('AK4 loss of permission discards the prior snapshot even after transient failure',()=>{
  const prior=normalizeFindings([row],'audit');
  expect(prior.state).toBe('ready');
  const failed=retainSnapshot(prior,{state:'failed',rows:null});
  expect(failed.rows).toEqual(prior.rows);
  expect(retainSnapshot(failed,{state:'denied',rows:null})).toEqual({state:'denied',rows:null});
});
it('AK5 inconsistent snapshot partitions cannot establish clean coverage',()=>{
  const payload={auditId:'audit',scan:null,findings:[row],assessment:{selectedScanId:null,
    counts:{critical:0,high:0,medium:0,low:0,info:0},total:0,complete:true,coverage:'complete',
    outcome:'no_vulnerabilities_found',warnings:[],limitations:[],advisoryWarnings:[],
    findingIndexes:{selected:[],historical:[],uncertain:[0]}}};
  const noScan={...payload,findings:[],assessment:{...payload.assessment,
    findingIndexes:{selected:[],historical:[],uncertain:[]}}};
  expect(readAssessment(noScan,'audit').findings.snapshot).toEqual({selected:null,complete:false,disputed:true});
  const pending={...noScan,assessment:{...noScan.assessment,complete:false,outcome:'unknown'}};
  expect(readAssessment(pending,'audit').findings.snapshot).toEqual({selected:null,complete:false,disputed:false});
  const result=readAssessment(payload,'audit');
  expect(result.findings.snapshot).toEqual({selected:null,complete:false,disputed:true});
  expect(result.findings.rows?.[0]?.uncertain).toBe(true);
  for(const uncertain of [[],[0,0],[1],[-1],[{toString:null,valueOf:null}]]){
    const assessment={...payload.assessment,findingIndexes:{selected:[],historical:[],uncertain}};
    expect(()=>readAssessment({...payload,assessment},'audit')).toThrow(InvalidScan);
  }
  expect(()=>readAssessment(payload,'other')).toThrow(InvalidScan);
});