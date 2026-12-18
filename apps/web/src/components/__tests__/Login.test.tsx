import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, test, vi } from 'vitest';
import App from '../../App';
import { api, ApiClientError } from '../../services/api';

vi.mock('../../pages/Dashboard', () => ({ Dashboard: () => <p>Dashboard fixture</p> }));

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

async function openLogin() {
  history.replaceState(null, '', '/login');
  vi.spyOn(api, 'getCurrentUser').mockResolvedValue(null);
  render(<App />);
  return screen.findByRole('form');
}

test('required fields support password managers, visibility and home navigation', async () => {
  await openLogin();
  const email = screen.getByLabelText('Email address');
  const password = screen.getByLabelText('Password');
  expect(email).toBeRequired();
  expect(password).toBeRequired();
  expect(email).toHaveAttribute('autocomplete', 'username');
  expect(password).toHaveAttribute('autocomplete', 'current-password');
  expect(password).toHaveAttribute('type', 'password');
  fireEvent.change(password, { target: { value: 'fixture' } });
  fireEvent.click(screen.getByLabelText('Show password'));
  expect(password).toHaveAttribute('type', 'text');
  expect(password).toHaveValue('fixture');
  fireEvent.click(screen.getByLabelText('Hide password'));
  expect(password).toHaveAttribute('type', 'password');
  fireEvent.click(screen.getByText('Back to home'));
  expect(location.pathname).toBe('/');
  expect(api.getCurrentUser).toHaveBeenCalledTimes(1);
});

test('one pending request, safe network error and recovery', async () => {
  const form = await openLogin();
  let reject!: (error: Error) => void;
  const login = vi.spyOn(api, 'login').mockImplementation(() => new Promise((_, fail) => { reject = fail; }));
  fireEvent.submit(form);
  fireEvent.submit(form);
  expect(login).toHaveBeenCalledTimes(1);
  expect(screen.getByRole('button', { name: 'Signing in…' })).toBeDisabled();
  reject(new TypeError('private diagnostics'));
  expect(await screen.findByRole('alert')).toHaveTextContent('Unable to connect');
  expect(screen.getByRole('button', { name: 'Sign in' })).toBeEnabled();
});

test.each([429, 500])('suppresses raw HTTP %i diagnostics', async status => {
  const form = await openLogin();
  vi.spyOn(api, 'login').mockRejectedValue(new ApiClientError('private diagnostics', status));
  fireEvent.submit(form);
  expect(await screen.findByRole('alert')).toHaveTextContent(status === 429 ? 'Too many attempts' : 'Unable to sign in');
  expect(screen.queryByText(/private diagnostics/)).toBeNull();
});

test('a current session redirects and a subsequent expired session stays gated', async () => {
  history.replaceState(null, '', '/login');
  vi.spyOn(api, 'getCurrentUser').mockResolvedValueOnce({ id: 'u1', email: 'user@example.com', role: 'user' }).mockResolvedValue(null);
  const view = render(<App />);
  await waitFor(() => expect(location.pathname).toBe('/dashboard'));
  expect(await screen.findByText('Dashboard fixture')).toBeInTheDocument();
  view.unmount();
  render(<App />);
  expect(await screen.findByRole('form')).toBeInTheDocument();
  expect(screen.queryByText('Dashboard fixture')).toBeNull();
});

test.each(['max-width', 'reduced-motion'])('no login video for %s', async preference => {
  vi.stubGlobal('matchMedia', (query: string) => ({
    matches: query.includes(preference), addEventListener: vi.fn(), removeEventListener: vi.fn(),
  }));
  await openLogin();
  expect(document.querySelector('video')).toBeNull();
});
