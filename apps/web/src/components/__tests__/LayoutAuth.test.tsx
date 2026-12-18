import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { vi, describe, beforeEach, test, expect } from 'vitest';
import { Layout } from '../Layout';
import { api, ApiClientError } from '../../services/api';

vi.mock('../../services/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../services/api')>();
  return {
    ...actual,
    api: {
      ...actual.api,
      getCurrentUser: vi.fn(),
      login: vi.fn(),
      logout: vi.fn(),
    },
  };
});

function renderWithLayout() {
  return render(
    <MemoryRouter initialEntries={['/']}>
      <Routes>
        <Route element={<Layout />}>
          <Route path="/" element={<div>Protected Dashboard Content</div>} />
        </Route>
      </Routes>
    </MemoryRouter>
  );
}

describe('Layout authentication gate', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  test('blocks protected routes and shows sign-in form when unauthenticated', async () => {
    vi.mocked(api.getCurrentUser).mockResolvedValueOnce(null);
    vi.mocked(api.login).mockResolvedValueOnce({
      user: { id: 'u1', email: 'analyst@example.com', role: 'user' },
      expiresAt: '2026-12-31T00:00:00Z',
    });

    renderWithLayout();

    expect(await screen.findByText('Welcome back.')).toBeInTheDocument();
    expect(screen.queryByText('Protected Dashboard Content')).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Email address'), { target: { value: 'analyst@example.com' } });
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'supersecure123' } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));

    await waitFor(() => expect(api.login).toHaveBeenCalledWith('analyst@example.com', 'supersecure123'));
    expect(await screen.findByText('Protected Dashboard Content')).toBeInTheDocument();
    expect(screen.getByText('analyst@example.com')).toBeInTheDocument();
  });

  test('displays error on failed login and returns to sign-in on logout', async () => {
    vi.mocked(api.getCurrentUser)
      .mockResolvedValueOnce(null)
      .mockResolvedValueOnce(null);
    vi.mocked(api.login)
      .mockRejectedValueOnce(new ApiClientError('Invalid email or password.', 401))
      .mockResolvedValueOnce({
        user: { id: 'u1', email: 'analyst@example.com', role: 'user' },
        expiresAt: '2026-12-31T00:00:00Z',
      });
    vi.mocked(api.logout).mockResolvedValueOnce({ data: { message: 'Logged out successfully.' } });

    renderWithLayout();

    expect(await screen.findByText('Welcome back.')).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Email address'), { target: { value: 'analyst@example.com' } });
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'wrongpass' } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));

    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid email or password.');

    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'supersecure123' } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));

    expect(await screen.findByText('Protected Dashboard Content')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Sign out' }));
    await waitFor(() => expect(api.logout).toHaveBeenCalledTimes(1));
    expect(await screen.findByText('Welcome back.')).toBeInTheDocument();
  });
});
