import { afterEach, expect, it, vi } from 'vitest';
import { act, cleanup, render, screen } from '@testing-library/react';
import { DockerPanel } from '../DockerPanel';
import { api, type DockerAssessment } from '../../services/api';

afterEach(()=>{cleanup();vi.restoreAllMocks();});

const completed = {attempt:'A',audit:'demo',state:'completed',started:'start',run:'one',version:'v'};
const current:DockerAssessment = {ready:true,currentAttempt:'A',availability:'current',latest:completed};
const historical:DockerAssessment = {ready:true,currentAttempt:'B',availability:'unassessed',historical:completed};

it('ignores an old response after a newer focus refresh',async()=>{
  let finish!:(value:DockerAssessment)=>void;
  vi.spyOn(api,'dockerUser').mockReturnValueOnce(new Promise(resolve=>{finish=resolve;})).mockResolvedValue(historical);
  render(<DockerPanel id="demo" inspected/>);
  act(()=>{window.dispatchEvent(new Event('focus'));});
  await screen.findByText('Historical only · completed');
  await act(async()=>{finish(current);});
  expect(screen.queryByText('Assessment · completed')).toBeNull();
  expect(screen.getByText('Current inspection unassessed')).toBeTruthy();
});

it('drops a cached completion on audit navigation or unavailable inspection',async()=>{
  vi.spyOn(api,'dockerUser').mockResolvedValue(current);
  const view=render(<DockerPanel id="demo" inspected/>);
  await screen.findByText('Assessment · completed');
  view.rerender(<DockerPanel id="other" inspected/>);
  await screen.findByText('Policy unavailable');
  view.rerender(<DockerPanel id="demo" inspected={false}/>);
  expect(screen.queryByText('Assessment · completed')).toBeNull();
});

it('rejects contradictory or missing current attempts',async()=>{
  vi.spyOn(api,'dockerUser').mockResolvedValueOnce({...current,currentAttempt:'B'}).mockResolvedValue({...current,currentAttempt:undefined});
  const view=render(<DockerPanel id="demo" inspected/>);
  await screen.findByText('Policy unavailable');
  view.unmount();
  render(<DockerPanel id="demo" inspected/>);
  await screen.findByText('Policy unavailable');
});

it('clears results on authentication failure during refresh',async()=>{
  vi.spyOn(api,'dockerUser').mockResolvedValueOnce(current).mockRejectedValue(Error('unauthorized'));
  render(<DockerPanel id="demo" inspected/>);
  await screen.findByText('Assessment · completed');
  act(()=>{window.dispatchEvent(new Event('focus'));});
  await screen.findByText('Policy unavailable');
  expect(screen.queryByText('Assessment · completed')).toBeNull();
});

it('shows failure without findings or clean status',async()=>{
  vi.spyOn(api,'dockerUser').mockResolvedValue({...current,latest:{...completed,state:'failed'}});
  render(<DockerPanel id="demo" inspected/>);
  await screen.findByText('Assessment · failed');
  expect(screen.getByText(/No decisions available/)).toBeTruthy();
});
