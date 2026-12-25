import { fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, expect, test, vi } from 'vitest';
import App from '../../App';
import { api } from '../../services/api';

vi.mock('../../pages/Dashboard', () => ({ Dashboard: () => <p>Private dashboard</p> }));

function visit(path = '/', reduced = false) {
  history.replaceState(null, '', path);
  vi.stubGlobal('matchMedia', () => ({ matches: reduced, addEventListener: vi.fn(), removeEventListener: vi.fn() }));
  vi.stubGlobal('fetch', vi.fn());
  vi.spyOn(api, 'getCurrentUser').mockResolvedValue(null);
  return render(<App />);
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

test('public page requires no session or protected requests and links to real sections', () => {
  visit();
  expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Find vulnerabilities.');
  expect(screen.getByText('One platform. Three powerful assessment modes.')).toBeInTheDocument();
  expect(screen.getByText('Native Secret Detection')).toBeInTheDocument();
  expect(screen.getByText('Privacy-First Source Inspection')).toBeInTheDocument();
  expect(screen.queryByText('Private dashboard')).toBeNull();
  expect(api.getCurrentUser).not.toHaveBeenCalled();
  expect(fetch).not.toHaveBeenCalled();
  for (const link of document.querySelectorAll<HTMLAnchorElement>('a[href^="#"]')) {
    expect(document.querySelector(link.hash)).toBeInTheDocument();
  }
  expect(screen.getByText('Explore platform')).toHaveAttribute('href', '#platform');
});

test('sign in uses the existing gate and reaches the protected dashboard', async () => {
  visit();
  vi.spyOn(api, 'login').mockResolvedValue({
    user: { id: 'u1', email: 'user@example.com', role: 'user' }, expiresAt: '2027-01-01',
  });
  fireEvent.click(screen.getAllByRole('link', { name: 'Sign in' })[0]);
  expect(location.pathname).toBe('/login');
  fireEvent.change(await screen.findByLabelText('Email address'), { target: { value: 'user@example.com' } });
  fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'test-password' } });
  fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
  expect(await screen.findByText('Private dashboard')).toBeInTheDocument();
  expect(location.pathname).toBe('/dashboard');
  expect(screen.getByRole('link', { name: 'Dashboard' })).toHaveAttribute('href', '/dashboard');
});

test.each(['/dashboard', '/new-audit', '/audits', '/audits/a', '/tools', '/settings'])(
  'signed-out route %s remains gated', async path => {
    visit(path);
    expect(await screen.findByText('Welcome back.')).toBeInTheDocument();
    expect(location.pathname).toBe(path);
  },
);

test('menu closes on Escape or selection', () => {
  visit();
  const nav = within(screen.getByRole('navigation', { name: 'Main' }));
  const button = nav.getByLabelText('Navigation menu');
  fireEvent.click(button);
  expect(button).toHaveAttribute('aria-expanded', 'true');
  fireEvent.keyDown(nav.getByText('Platform'), { key: 'Escape' });
  expect(button).toHaveFocus();
  expect(button).toHaveAttribute('aria-expanded', 'false');
  fireEvent.click(button);
  fireEvent.click(nav.getByText('About'));
  expect(button).toHaveAttribute('aria-expanded', 'false');
});

test('reduced motion keeps only the poster background', () => {
  expect(visit('/', true).container.querySelector('video')).toBeNull();
  expect(screen.queryByLabelText(/cloud motion/)).toBeNull();
});

test('video supports playback control and falls back on load failure', () => {
  const video = visit().container.querySelector('video')!;
  expect(video.poster).toContain('cloud-poster.webp');
  expect(Array.from(video.children, source => source.getAttribute('type'))).toEqual(['video/webm', 'video/mp4']);
  expect(video.loop && video.autoplay && video.playsInline).toBe(true);
  fireEvent.error(video.children[0]);
  expect(video).toBeInTheDocument();
  const pause = vi.spyOn(video, 'pause').mockImplementation(() => fireEvent.pause(video));
  fireEvent.playing(video);
  fireEvent.click(screen.getByLabelText('Pause cloud motion'));
  expect(pause).toHaveBeenCalled();
  const play = vi.spyOn(video, 'play').mockResolvedValue();
  fireEvent.click(screen.getByLabelText('Play cloud motion'));
  expect(play).toHaveBeenCalled();
  fireEvent.error(video);
  expect(video).not.toBeInTheDocument();
  expect(screen.getByText('Explore platform')).toBeInTheDocument();
});
