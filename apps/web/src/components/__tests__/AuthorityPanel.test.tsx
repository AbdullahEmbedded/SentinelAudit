import { afterEach, expect, it, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { AuthorityPanel } from '../AuthorityPanel';
import { AuditRole } from '../AuditAccess';
import { api, type AuthorityHistory } from '../../services/api';

const history: AuthorityHistory = {
  actorId: 'reviewer', now: 100, destination: 'https://lab.invalid/', canRequest: false,
  records: [{
    id: 'item', requester_id: 'owner', destination: 'https://lab.invalid/', days: 2,
    custodian: 'lab', evidence: 'ref', requested_at: 10, decision: 'pending', status: 'pending',
    decided_by: null, decided_at: null, expires_at: null, revoked_at: null, revoked_by: null,
  }],
};
const show = (role = 'admin') => render(<AuditRole.Provider value={role}>
  <AuthorityPanel auditId="audit" />
</AuditRole.Provider>);
afterEach(() => { vi.restoreAllMocks(); });

it('exposes a decision only to a distinct reviewer', async () => {
  const call = vi.spyOn(api, 'authority').mockResolvedValue(history);
  show();
  const approve = await screen.findByRole('button', { name: 'Approve' });
  expect(screen.getByRole('button', { name: 'Deny' })).toBeEnabled();
  expect(screen.queryByRole('button', { name: 'Revoke' })).toBeNull();
  fireEvent.click(approve);
  expect(call).toHaveBeenCalledWith('audit', { action: 'approve', id: 'item' });
  await screen.findByText(/Pending/);
});

it.each(['admin', 'auditor'])('hides self-review for %s', async role => {
  vi.spyOn(api, 'authority').mockResolvedValue({ ...history, actorId: 'owner' });
  show(role);
  await screen.findByText(/Pending/);
  expect(screen.queryByRole('button', { name: /Approve|Deny/ })).toBeNull();
});

it('fails closed when history cannot be read', async () => {
  vi.spyOn(api, 'authority').mockRejectedValue(new Error());
  show();
  expect(await screen.findByRole('alert')).toHaveTextContent('Could not verify');
  expect(screen.queryByRole('button', { name: 'Approve' })).toBeNull();
});

it('renders an empty eligible request form', async () => {
  vi.spyOn(api, 'authority').mockResolvedValue({ ...history, records: [], canRequest: true });
  show('auditor');
  await screen.findByText('No requests recorded.');
  expect(screen.getByLabelText('Evidence reference')).toBeRequired();
  expect(screen.getByRole('spinbutton')).toHaveAttribute('max', '30');
});
