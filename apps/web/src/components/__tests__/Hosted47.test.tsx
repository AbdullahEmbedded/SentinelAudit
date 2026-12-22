import {afterEach,beforeEach,expect,test,vi} from 'vitest';
import {fireEvent,render,screen,within} from '@testing-library/react';
import {MemoryRouter,Route,Routes} from 'react-router-dom';
import {AccessControl} from '../Access';
import {Layout} from '../Layout';
import {api} from '../../services/api';
import {beginIdentity} from '../../services/session';

const reply=(status:number,data:unknown)=>new Response(JSON.stringify(data),{status});
const user={id:'demo',role:'auditor',email:'member@example.invalid'};
const panel={mode:'public',version:3,changed:'2026-01-01',members:[],history:[],expires:null};
beforeEach(()=>{beginIdentity()});
afterEach(()=>{vi.restoreAllMocks();vi.unstubAllGlobals();vi.unstubAllEnvs();});
function shell(){
 return render(<MemoryRouter initialEntries={['/dashboard']}><Routes>
  <Route element={<Layout/>}><Route path="/dashboard" element={<p>Private dashboard</p>}/></Route>
 </Routes></MemoryRouter>);
}
test.each([403,429,503])('session check %i cannot prove logout',async status=>{
 vi.stubGlobal('fetch',vi.fn().mockResolvedValue(reply(status,{})));
 await expect(api.getCurrentUser()).rejects.toMatchObject({status});
});
test('reject malformed session success',async()=>{
 vi.stubGlobal('fetch',vi.fn().mockResolvedValue(reply(200,{data:{}})));
 await expect(api.getCurrentUser()).rejects.toThrow();
});
test('session discovery can recover without exposing content early',async()=>{
 vi.spyOn(api,'getCurrentUser').mockRejectedValueOnce(new Error()).mockResolvedValueOnce(user);
 shell();
 fireEvent.click(await screen.findByRole('button',{name:'Retry session check'}));
 expect(await screen.findByText('Private dashboard')).toBeInTheDocument();
});
test('logout with no confirmation hides private pages and permits retry',async()=>{
 vi.spyOn(api,'getCurrentUser').mockResolvedValueOnce(user).mockRejectedValueOnce(new Error()).mockResolvedValueOnce(null);
 vi.spyOn(api,'logout').mockRejectedValue(new Error());
 shell();
 fireEvent.click(await screen.findByRole('button',{name:'Sign out'}));
 expect(await screen.findByRole('alert')).toHaveTextContent('Sign-out not confirmed');
 expect(screen.queryByText('Private dashboard')).toBeNull();
 fireEvent.click(screen.getByText('Retry sign-out'));
 expect(await screen.findByText('Welcome back.')).toBeInTheDocument();
});
test('active session after logout stays fenced',async()=>{
 vi.spyOn(api,'getCurrentUser').mockResolvedValue(user);
 vi.spyOn(api,'logout').mockResolvedValue({data:{}});
 shell();
 fireEvent.click(await screen.findByRole('button',{name:'Sign out'}));
 expect(await screen.findByRole('alert')).toHaveTextContent('Sign-out not confirmed');
 expect(screen.queryByText('Private dashboard')).toBeNull();
});
test('indefinite public mode does not silently select one hour',async()=>{
 vi.stubGlobal('fetch',vi.fn().mockResolvedValue(reply(200,panel)));
 render(<AccessControl/>);
 expect(await screen.findByRole('combobox')).toHaveValue('0');
});
test('active deadline needs an explicit replacement duration',async()=>{
 vi.stubGlobal('fetch',vi.fn().mockResolvedValue(reply(200,{...panel,expires:new Date(Date.now()+120000).toISOString()})));
 render(<AccessControl/>);
 const select=await screen.findByRole('combobox');
 expect(screen.getByText('Apply Changes')).toBeDisabled();
 fireEvent.change(select,{target:{value:'30'}});
 expect(screen.getByText('Apply Changes')).toBeEnabled();
});
test('access settings require explicit Google confirmation',async()=>{
 const mock=vi.fn().mockResolvedValueOnce(reply(200,panel));
 vi.stubGlobal('fetch',mock);
 const {container}=render(<AccessControl/>);
 await screen.findByText('Apply Changes');
 const dialog=container.querySelector('dialog')!;
 dialog.showModal=()=>{dialog.open=true};
 fireEvent.click(screen.getByRole('radio',{name:/Restricted Access/}));
 fireEvent.click(screen.getByText('Apply Changes'));
 expect(await within(dialog).findByText(/designated Google owner/)).toBeInTheDocument();
 expect(mock.mock.calls.some(c=>c[0]==='/api/access/google')).toBe(false);
});
test('university tool list reports disabled uploads and scanners',async()=>{
 vi.stubEnv('VITE_UNIVERSITY','1');
 vi.stubGlobal('fetch',vi.fn().mockRejectedValue(new Error()));
 const {SecurityTools}=await import('../../pages/SecurityTools');
 render(<MemoryRouter><SecurityTools/></MemoryRouter>);
 expect(await screen.findByText('Disabled · synthetic findings only')).toBeInTheDocument();
 expect(screen.queryByText('Gitleaks only (server-gated)')).toBeNull();
});
test('university logout requires confirmed absence before showing Google entry',async()=>{
 vi.stubEnv('VITE_UNIVERSITY','1');
 vi.spyOn(api,'getCurrentUser').mockResolvedValueOnce(user).mockResolvedValueOnce(null);
 vi.spyOn(api,'logout').mockResolvedValue({data:{}});
 shell();
 fireEvent.click(await screen.findByRole('button',{name:'Sign out'}));
 expect(await screen.findByText('Sign in or register')).toBeInTheDocument();
 expect(screen.queryByLabelText('Password')).toBeNull();
});
test('university settings disable scan counters',async()=>{
 vi.stubEnv('VITE_UNIVERSITY','1');
 vi.stubGlobal('fetch',vi.fn().mockResolvedValue(reply(403,{})));
 const {Settings}=await import('../../pages/Settings');
 render(<MemoryRouter><Settings/></MemoryRouter>);
 for(const label of ['Active Scans','Daily Scans']){
  expect(screen.getByText(label).nextElementSibling).toHaveTextContent('Disabled');
 }
});