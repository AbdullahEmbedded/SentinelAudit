import { render, screen } from '@testing-library/react';
import { test, expect } from 'vitest';
import { SecurityTools } from '../SecurityTools';
import { Settings } from '../Settings';

test('directory lists limitations without execution controls', () => {
  render(<SecurityTools />);
  expect(screen.getByText('Semgrep').parentElement).toHaveTextContent('Blocked pending qualification');
  expect(screen.getByText('Gitleaks').parentElement).toHaveTextContent('Integrated with limitations');
  expect(screen.queryByRole('button')).toBeNull();
});

test('environment reference stays read only', () => {
  const { container } = render(<Settings />);
  expect(screen.getByText('SQLite (local)')).toBeVisible();
  expect(screen.getByText('Not configured')).toBeVisible();
  expect(container.querySelector('form,input,button,select')).toBeNull();
});
