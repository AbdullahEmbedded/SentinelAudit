import React from 'react';
import { render, screen, fireEvent } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { vi, test, expect, beforeEach } from 'vitest';
import { AuditHistory } from './src/pages/AuditHistory';
import { Dashboard } from './src/pages/Dashboard';
import { api } from './src/services/api';
import { validatedAudits } from './validated-audits';

vi.mock('./src/services/api', () => ({
  api: { getAudits: vi.fn() }, ApiClientError: class extends Error {}
}));
const get = vi.mocked(api.getAudits);
const sample = {id:'demo-1',project_name:'Synthetic Alpha',status:'completed',input_mode:'source_code',
  target_url:null,created_at:'2026-01-01T12:00:00Z',authorization_confirmed:true};
const asResponse = (rows:unknown) => rows as Awaited<ReturnType<typeof api.getAudits>>;
beforeEach(()=>{get.mockReset();});

test('AL1 reject malformed list fields and duplicate routes without leaking row data',()=>{
  for (const change of [{id:42},{id:'../x'},{project_name:{}},{target_url:[]},{status:true},
    {created_at:'invalid'},{authorization_confirmed:'false'},{input_mode:'unknown'}]){
    expect(()=>validatedAudits(asResponse([{...sample,...change}]))).toThrow(/^Audit data unavailable\.$/);
  }
  for(const rows of [null,{},[null],[sample,sample]]) {
    expect(()=>validatedAudits(asResponse(rows))).toThrow(/^Audit data unavailable\.$/);
  }
  expect(validatedAudits([])).toEqual([]);
  const legacy=asResponse([{...sample,status:'legacy'}]);
  expect(validatedAudits(legacy)).toEqual(legacy);
});

async function verifyRecovery(Page: typeof Dashboard, bad:unknown) {
  get.mockResolvedValueOnce(asResponse([sample,bad])).mockResolvedValueOnce(asResponse([sample]));
  render(<MemoryRouter><Page /></MemoryRouter>);
  expect(await screen.findByRole('alert')).toBeVisible();
  expect(screen.queryByText('Synthetic Alpha')).toBeNull();
  expect(document.body.textContent).not.toContain('PRIVATE_MARKER');
  fireEvent.click(screen.getByRole('button',{name:/retry/i}));
  expect((await screen.findByText('Synthetic Alpha')).closest('a')).toHaveAttribute('href','/audits/demo-1');
  expect(screen.queryByRole('alert')).toBeNull();
  expect(get).toHaveBeenCalledTimes(2);
}
test('AL2 history recovers after malformed project data',async()=>{
  await verifyRecovery(AuditHistory,{...sample,id:'demo-2',project_name:{value:'PRIVATE_MARKER'}});
});
test('AL3 dashboard recovers after malformed route data',async()=>{
  await verifyRecovery(Dashboard,{...sample,id:7,project_name:'PRIVATE_MARKER'});
});