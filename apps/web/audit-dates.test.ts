import {expect,test} from 'vitest';
import {validatedAudits} from './validated-audits';
import type {Audit} from './src/services/api';

test('AN2 impossible calendar dates reject the entire audit list',()=>{
  const row={id:'a1',project_name:'Fixture',input_mode:'source_code',target_url:null,
    authorization_confirmed:true,status:'legacy',created_at:'2024-02-29T12:00:00Z'} as Audit;
  expect(validatedAudits([row])).toEqual([row]);
  for(const created_at of ['2025-02-29T12:00:00Z','2026-04-31','2026-01-01T24:00:00Z']){
    expect(()=>validatedAudits([row,{...row,id:'a2',created_at}])).toThrow('Audit data unavailable.');
  }
});