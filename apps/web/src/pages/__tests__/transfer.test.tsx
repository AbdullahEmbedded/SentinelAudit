import { afterEach, expect, test, vi } from 'vitest';
import { render, fireEvent, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { AuditRole } from '../../components/AuditAccess';
import { beginIdentity, currentSession } from '../../services/session';
import { NewAudit } from '../NewAudit';

afterEach(() => { vi.unstubAllGlobals(); beginIdentity(); });

async function submit(status: number, intentStatus = 200, expireBeforeReturn = false) {
  const ticket = beginIdentity();
  const requests: string[] = [];
  vi.stubGlobal('fetch', async (url: string) => {
    requests.push(url);
    if (url.endsWith('/config')) return Response.json({ maxUploadBytes: 1024, uploadMode: 'direct_blob' });
    if (url.endsWith('/intents')) return Response.json({ data: {
      intentId: 'example', uploadUrl: '/synthetic', headers: {},
    }, error: 'PRIVATE_DEBUG' }, { status: intentStatus });
    return Response.json({ data: { audit: { id: 'audit' } } });
  });
  vi.stubGlobal('XMLHttpRequest', class {
    status = status;
    onload!: () => void;
    onerror!: () => void;
    open(method: string, url: string) { requests.push(method + ' ' + url); }
    setRequestHeader() {}
    send() {
      if (expireBeforeReturn) beginIdentity();
      if (status) this.onload();
      else this.onerror();
    }
  });
  render(<MemoryRouter><AuditRole.Provider value="auditor"><NewAudit /></AuditRole.Provider></MemoryRouter>);
  await screen.findByText(/Maximum file size/i);
  fireEvent.change(document.querySelector('#projectName')!, { target: { value: 'Example' } });
  fireEvent.change(document.querySelector('#archive')!, { target: { files: [new File(['PK'], 'example.zip')] } });
  fireEvent.click(document.querySelector('#authConfirm')!);
  fireEvent.submit(document.querySelector('form')!);
  await waitFor(() => expect(requests).toContain('/api/uploads/intents'));
  return { ticket, requests };
}

test.each([401, 403, 500, 0])('storage failure %i preserves identity and cancels once', async status => {
  const { ticket, requests } = await submit(status);
  const alert = await screen.findByRole('alert');
  expect(alert).toHaveTextContent(status ? /storage service/ : /interrupted/);
  expect(alert).not.toHaveTextContent(/permission|sign in|PRIVATE_DEBUG|synthetic/i);
  expect(currentSession(ticket)).toBe(true);
  expect(requests.slice(2)).toEqual(['PUT /synthetic', '/api/uploads/intents/example/cancel']);
});
test.each([401, 403])('protected initialization %i never transfers', async status => {
  const { ticket, requests } = await submit(200, status);
  const alert = await screen.findByRole('alert');
  if (status === 403) expect(alert).toHaveTextContent(/permission/);
  expect(alert).not.toHaveTextContent(/storage service|PRIVATE_DEBUG/);
  expect(currentSession(ticket)).toBe(status !== 401);
  expect(requests).toHaveLength(2);
});
test.each([200, 403])('identity replacement during PUT %i prevents further mutations', async status => {
  const { ticket, requests } = await submit(status, 200, true);
  await waitFor(() => expect(currentSession(ticket)).toBe(false));
  expect(requests.slice(2)).toEqual(['PUT /synthetic']);
});
test('authorized success finalizes exactly once', async () => {
  const { requests } = await submit(200);
  expect(await screen.findByText(/Upload verified/)).toBeVisible();
  expect(requests.slice(2)).toEqual(['PUT /synthetic', '/api/uploads/intents/example/finalize']);
});
