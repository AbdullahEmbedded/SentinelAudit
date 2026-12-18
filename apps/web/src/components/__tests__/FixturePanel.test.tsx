import { afterEach, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { FixturePanel, PolicyResults } from '../FixturePanel';
import { api, type FixturePolicy } from '../../services/api';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

it('shows partial policy coverage and only assigns priority to an actual policy finding', () => {
  const rules = ['unavailable','not_applicable','noncompliant','compliant'].map((outcome,i) => ({
    title:['Protocol','Secure','HSTS','CSP'][i], outcome, id:'test-'+i, category:'test',
    requirement:'Synthetic requirement', evidence:'Synthetic evidence', limitation:'One response',
    reference:'https://cheatsheetseries.owasp.org/',
  }));
  const policy:FixturePolicy = {version:'test-profile', rules,
    counts:{unavailable:1,not_applicable:1,noncompliant:1,compliant:1},
    findings:[{rule:'test-2',severity:'Low',fingerprint:'policy:test',remediation:'Check header scope'}]};
  render(<PolicyResults policy={policy} />);
  expect(screen.getByText(/Partial evidence.*2 of 4/)).toBeTruthy();
  expect(screen.getByText(/1 compliant.*1 noncompliant.*1 unavailable.*1 not applicable/)).toBeTruthy();
  expect(screen.getAllByText(/Low policy priority/)).toHaveLength(1);
  expect(screen.getByText(/Low policy priority/).closest('summary')?.textContent).toContain('HSTS');
  expect(screen.getByText(/Check header scope/).closest('details')?.open).toBe(true);
  expect(screen.queryByRole('button')).toBeNull();
});

it('does not imply a successful evaluation for an older observation', async () => {
  vi.spyOn(api,'fixture').mockResolvedValue({ready:false,latest:{run:'historical',at:'2026-01-01T00:00:00Z',state:'completed'}});
  render(<FixturePanel id="synthetic" />);
  expect(await screen.findByText(/no policy recorded/)).toBeTruthy();
  expect(screen.queryByText(/Policy findings/)).toBeNull();
});
