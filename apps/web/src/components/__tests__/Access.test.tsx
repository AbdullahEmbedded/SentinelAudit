import {afterEach,beforeEach,expect,test,vi} from 'vitest';
import {fireEvent,render,screen,waitFor} from '@testing-library/react';
import {MemoryRouter} from 'react-router-dom';
import {AccessControl,GoogleLogin} from '../Access';
import {beginIdentity} from '../../services/session';
const reply=(body:unknown,status=200)=>({ok:status<300,status,json:async()=>body});
beforeEach(()=>{beginIdentity();});
afterEach(()=>{vi.restoreAllMocks();vi.unstubAllGlobals();});
test('regular users receive no owner controls',async()=>{
 const f=vi.fn().mockResolvedValue(reply({},403));
 vi.stubGlobal('fetch',f);
 const {container}=render(<AccessControl/>);
 await waitFor(()=>expect(f).toHaveBeenCalledOnce());
 expect(container).toBeEmptyDOMElement();
});
test('login has no email, code or password fallback',()=>{
 const {container}=render(<MemoryRouter><GoogleLogin onAuthenticated={vi.fn()}/></MemoryRouter>);
 expect(screen.getByText('Sign in or register')).toBeInTheDocument();
 expect(container.querySelector('input')).toBeNull();
});
test('owner must request a fresh challenge before a change',async()=>{
 const f=vi.fn().mockResolvedValueOnce(reply({mode:'restricted',version:1,changed:'2026-01-01',members:[],history:[]}))
  .mockResolvedValueOnce(reply({clientId:'client',nonce:'1'.repeat(64)}));
 vi.stubGlobal('fetch',f);
 const initialize=vi.fn();
 vi.stubGlobal('google',{accounts:{id:{initialize,renderButton:vi.fn()}}});
 const {container}=render(<AccessControl/>);
 const option=await screen.findByRole('radio',{name:/Public Access/});
 const dialog=container.querySelector('dialog')!;
 dialog.showModal=()=>{dialog.open=true};
 fireEvent.click(option);
 fireEvent.click(screen.getByText('Apply Changes'));
 await waitFor(()=>expect(document.querySelector('script[src="https://accounts.google.com/gsi/client"]')).toBeTruthy());
 document.querySelector('script[src="https://accounts.google.com/gsi/client"]')!.dispatchEvent(new Event('load'));
 await waitFor(()=>expect(initialize).toHaveBeenCalledOnce());
 expect(f.mock.calls.map(c=>c[0])).toEqual(['/api/access/panel','/api/access/challenge']);
 expect(JSON.parse(f.mock.calls[1][1].body).action.mode).toBe('public');
 expect(initialize.mock.calls[0][0].nonce).toBe('1'.repeat(64));
});
