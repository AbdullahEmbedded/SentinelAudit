import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { render, screen, act, fireEvent } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { Layout } from '../../components/Layout';
import { NewAudit } from '../../pages/NewAudit';
import { api } from '../api';
import { beginIdentity, currentSession, sessionTicket, watchExpiry } from '../session';

const user = { id:'user', email:'user@example.invalid', role:'auditor' };
const body = { project_name:'Test', input_mode:'url_only', target_url:'https://example.invalid', authorization_confirmed:true, scope_description:'' };
const response = (status: number, data: unknown = {}) => new Response(JSON.stringify({data}), {status});
beforeEach(() => { beginIdentity(); });
afterEach(() => { vi.unstubAllGlobals(); beginIdentity(); });

test.each([
  ['audit list', () => api.getAudits()], ['detail', () => api.getAudit('a')],
  ['inspection', () => api.getInspection('a')], ['retry', () => api.triggerInspection('a')],
  ['findings', () => api.getFindings('a')], ['scan', () => api.getScan('a')],
  ['initiate', () => api.triggerScan('a')], ['report', () => api.downloadReport('a')],
  ['create', () => api.createAuditUrlOnly(body)], ['archive', () => api.createAuditWithUpload(new FormData())],
  ['intent', () => api.createUploadIntent({ ...body, input_mode:'source_code', original_filename:'test.zip', declared_size_bytes:1 })],
  ['finalize', () => api.finalizeUploadIntent('i')], ['cancel', () => api.cancelUploadIntent('i')],
] as const)('401 from %s invalidates once and prevents subsequent mutations', async (_, operation) => {
  const fetch = vi.fn().mockResolvedValue(response(401));
  vi.stubGlobal('fetch', fetch);
  const listener = vi.fn();
  const stop = watchExpiry(listener);
  try {
    await expect(operation()).rejects.toThrow();
    for (const request of [api.createAuditUrlOnly(body), api.createAuditWithUpload(new FormData()),
      api.triggerInspection('a'), api.triggerScan('a'), api.finalizeUploadIntent('i')]) {
      await expect(request).rejects.toThrow();
    }
    expect(listener).toHaveBeenCalledOnce();
    expect(fetch).toHaveBeenCalledOnce();
  } finally { stop(); }
});

test.each([403,404,409,500,0])('ordinary failure %i retains identity', async status => {
  const ticket = sessionTicket();
  vi.stubGlobal('fetch', status ? vi.fn().mockResolvedValue(response(status)) : vi.fn().mockRejectedValue(new TypeError()));
  await expect(api.getAudits()).rejects.toThrow();
  expect(currentSession(ticket)).toBe(true);
});

test('login rejection and discovery are separate from protected expiry', async () => {
  const ticket = sessionTicket();
  vi.stubGlobal('fetch', vi.fn().mockImplementation(() => response(401)));
  await expect(api.login('user','')).rejects.toMatchObject({status:401});
  expect(await api.getCurrentUser()).toBeNull();
  expect(currentSession(ticket)).toBe(true);
});

function mount() {
  return render(<MemoryRouter><Routes><Route element={<Layout />}><Route path="/" element={<NewAudit />} /></Route></Routes></MemoryRouter>);
}
test('late discovery cannot reopen an expired writer session', async () => {
  let finish!: (value:Response) => void;
  const delayed = new Promise<Response>(resolve => { finish = resolve; });
  const fetch = vi.fn().mockReturnValueOnce(delayed).mockResolvedValue(response(401));
  vi.stubGlobal('fetch',fetch);
  mount();
  await act(async () => { await api.getAudits().catch(()=>{}); });
  await act(async () => { finish(response(200,user)); });
  expect(await screen.findByText(/session has expired/)).toBeVisible();
  expect(document.querySelector('#projectName')).toBeNull();
  expect(fetch).toHaveBeenCalledTimes(2);
});
test('expiry unmounts intake and sign-in restores only the new role', async () => {
  const fetch = vi.fn().mockResolvedValueOnce(response(200,user))
    .mockResolvedValueOnce(new Response(JSON.stringify({maxUploadBytes:100000})))
    .mockResolvedValueOnce(response(401))
    .mockResolvedValueOnce(response(200,{user:{...user,id:'viewer',role:'viewer'}}));
  vi.stubGlobal('fetch',fetch);
  mount();
  await screen.findByText('Create security audit');
  const form = document.querySelector('form')!;
  await act(async () => { await api.getAudits().catch(()=>{}); });
  fireEvent.submit(form);
  expect(await screen.findByText(/session has expired/)).toBeVisible();
  fireEvent.change(screen.getByLabelText('Email address'), {target:{value:user.email}});
  fireEvent.change(screen.getByLabelText('Password'), {target:{value:'synthetic'}});
  fireEvent.click(screen.getByRole('button',{name:'Sign in'}));
  expect(await screen.findByText(/Read-only access/)).toBeVisible();
  expect(fetch.mock.calls.map(call=>call[0])).toEqual(['/api/auth/me','/api/config','/api/audits','/api/auth/login']);
});
test('a stale 401 cannot invalidate a replacement identity', async () => {
  vi.stubGlobal('fetch',vi.fn().mockResolvedValue(response(401)));
  const stale = api.getAudits();
  const ticket = beginIdentity();
  await expect(stale).rejects.toThrow();
  expect(currentSession(ticket)).toBe(true);
});
