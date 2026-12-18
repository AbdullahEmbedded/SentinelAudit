import { afterEach, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { DockerPanel } from '../DockerPanel';
import { api } from '../../services/api';
afterEach(()=>{cleanup();vi.restoreAllMocks();});
it('requires inspected source before retrieving policy state',()=>{
  const read=vi.spyOn(api,'dockerUser');
  render(<DockerPanel id="demo" inspected={false}/>);
  expect(read).not.toHaveBeenCalled();
  expect(screen.getByText('Completed inspection required')).toBeTruthy();
});
it('shows an unassessed source without inferring compliance',async()=>{
  vi.spyOn(api,'dockerUser').mockResolvedValue({ready:true});
  render(<DockerPanel id="demo" inspected/>);
  expect(await screen.findByText('Ready · no result recorded')).toBeTruthy();
});
it('does not turn retrieval failure into success',async()=>{
  vi.spyOn(api,'dockerUser').mockRejectedValue(Error('offline'));
  render(<DockerPanel id="demo" inspected/>);
  expect(await screen.findByText('Policy unavailable')).toBeTruthy();
});
