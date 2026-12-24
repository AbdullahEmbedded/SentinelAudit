import {useEffect,useRef,useState} from 'react';
import {Link} from 'react-router-dom';
import {ShieldCheck,ArrowLeft,LockKeyhole,Globe} from 'lucide-react';
import {Brand,Sky} from './Brand';
import type {AuthUser} from '../services/api';
import {sessionTicket,checkSession} from '../services/session';
import '../styles/login.css';
import './access.css';

async function call<T>(path:string,data?:unknown):Promise<T>{
 const ticket=sessionTicket();
 const ctrl=new AbortController();
 const timer=setTimeout(()=>ctrl.abort(),15000);
 try{
  const res=await fetch('/api/access/'+path,{credentials:'same-origin',cache:'no-store',redirect:'error',signal:ctrl.signal,
   ...(data===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)})});
  if(path==='panel')checkSession(ticket,res.status);
  if(!res.ok)throw Error(String(res.status));
  const body=await res.json();
  if(path==='panel')checkSession(ticket);
  return body;
 }finally{clearTimeout(timer);}
}
type IdentityApi={
 initialize(config:{client_id:string;nonce:string;auto_select:boolean;ux_mode:'popup';callback:(r:{credential:string})=>void}):void;
 renderButton(el:HTMLElement,opts:Record<string,string|number>):void;
};
let sdk:Promise<IdentityApi>|undefined;
function google(){
 if(!sdk)sdk=new Promise((resolve,reject)=>{
  const s=document.createElement('script');
  s.src='https://accounts.google.com/gsi/client';s.async=true;
  s.onload=()=>{
   const api=(window as Window & {google?:{accounts?:{id?:IdentityApi}}}).google?.accounts?.id;
   if(api)resolve(api);else reject();
  };
  s.onerror=()=>reject(); document.head.append(s);
 });
 return sdk;
}
function GoogleButton({action}:{action?:Action}){
 const node=useRef<HTMLDivElement>(null);
 const [status,setStatus]=useState('Connecting to Google…');
 const [failed,setFailed]=useState(false);
 useEffect(()=>{
  let live=true,used=false,binding='';
  const fail=(message:string)=>{
   if(!live)return;
   used=true;node.current?.replaceChildren();setFailed(true);setStatus(message);
  };
  const timer=setTimeout(()=>{if(!used)fail('Sign-in request expired. Please try again.');},175000);
  async function submit({credential}:{credential:string}){
   if(!live||used)return;
   used=true;setStatus('Checking your account…');
   try{
    const res=await fetch('/api/access/google',{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',
     headers:{'Content-Type':'application/json','X-SA-Challenge':binding},body:JSON.stringify({credential,action,nonce:binding})});
    const result=await res.json();
    if(!live)return;
    if(!res.ok){
     if(!action&&typeof result.subject==='string'&&/^[A-Za-z0-9_-]{1,255}$/.test(result.subject))
      return fail('Access restricted. Share your Google account ID privately with the owner to request access: '+result.subject);
     throw Error();
    }
    if(action?result.ok!==true:!result.user?.id)throw Error();
    window.location.replace(action?'/settings':'/dashboard');
   }catch{fail('Unable to confirm access. Please try again.');}
  }
  // Defer one turn so a discarded StrictMode effect cannot set a competing cookie.
  void Promise.resolve().then(async()=>{
   if(!live)return;
   const api=await google();
   if(!live||used)return;
   const {clientId,nonce}=await call<{clientId:string;nonce:string}>('challenge',{action});
   if(!live||used||!node.current)return;
   binding=nonce;
   api.initialize({client_id:clientId,nonce,auto_select:false,ux_mode:'popup',callback:submit});
   api.renderButton(node.current,{type:'standard',theme:'outline',size:'large',shape:'pill',text:'continue_with',width:Math.max(200,Math.min(340,node.current.clientWidth))});
   setStatus('');
  }).catch(()=>fail('Google sign-in is unavailable. Please reload to retry.'));
  return ()=>{live=false;clearTimeout(timer);};
 },[action]);
 return <div style={{overflowWrap:'anywhere'}}><div ref={node}/><p role={failed?'alert':'status'}>{status}</p>
  {failed&&<button type="button" onClick={()=>location.reload()}>Try again</button>}</div>;
}
export function GoogleLogin({expired}:{onAuthenticated:(u:AuthUser)=>void;expired?:boolean}){
 return <main className="sa-brand login"><div className="login-workspace">
  <nav><Brand home/><Link to="/" className="brand-text"><ArrowLeft size={16}/>Back to home</Link></nav>
  <form onSubmit={e=>e.preventDefault()}><h1>Sign in or register</h1>
   <p>Continue to your private audit workspace. Restricted access requires owner approval.</p>
   {expired&&<p role="alert">Please sign in again.</p>}
   <GoogleButton/>
   <small>University demonstration · Synthetic examples only. We use your Google account ID and email for sign-in. Never enter sensitive audit data.</small>
  </form></div><aside aria-label="Cloud panorama"><Sky hideOnMobile/><div><h2>Security starts<br/>with awareness.</h2><p>Inspect. Understand. Protect.</p></div></aside></main>;
}
type Mode='public'|'restricted';
type Op='allow'|'remove'|'suspend'|'restore';
type Action={op:'mode';mode:Mode;minutes:number;version:number}|{op:Op;subject:string;version:number};
type Panel={mode:Mode;version:number;changed:string;expires:string|null;
 members:{subject:string;email:string|null;allowed:boolean;suspended:boolean;verified:string|null}[];
 history:{id:string;action:string;subject:string;happened:string}[]};
function time(value:string){return new Date(value).toLocaleString();}
function summary(a:Action){
 if(a.op==='mode')return a.mode==='public'?'Open registration to Google accounts '+(a.minutes?'for '+a.minutes+' minutes':'until you close it')+'?':
 'Restrict access and sign out everyone outside the authorized list?';
 return ({allow:'Authorize',remove:'Remove restricted access for',suspend:'Suspend and sign out',restore:'Restore eligibility for'})[a.op]+' '+a.subject+'?';
}
export function AccessControl(){
 const [panel,setPanel]=useState<Panel|null>(null),[mode,setMode]=useState<Mode>('restricted');
 const [minutes,setMinutes]=useState(60),[pending,setPending]=useState<Action|null>(null);
 const [msg,setMsg]=useState('');
 const dialog=useRef<HTMLDialogElement>(null);
 function display(p:Panel){setPanel(p);setMode(p.mode);setMinutes(p.mode==='public'?(p.expires===null?0:-1):60);}
 const loadPanel=useRef<()=>void>(()=>{});
 useEffect(()=>{
   let live=true;
   const run=()=>{
     setMsg('');
     call<Panel>('panel').then(p=>{if(live)display(p);}).catch(e=>{
       if(!live)return;
       if(e?.message==='403')return;
       if(e?.message==='429')setMsg('Access settings temporarily rate limited (429). Wait briefly and retry.');
       else if(e?.message==='401')setMsg('Session expired (401). Please sign in again.');
       else if(e?.message==='503')setMsg('Access settings temporarily unavailable (503). Please retry.');
       else if(e?.name==='AbortError')setMsg('Access settings request timed out. Please retry.');
       else setMsg('Unable to load access settings. Please retry.');
     });
   };
   loadPanel.current=run;
   run();
   return ()=>{live=false;};
 },[]);
 useEffect(()=>{if(pending)dialog.current?.showModal();},[pending]);
 useEffect(()=>{
  if(!panel?.expires)return;
  const timer=setTimeout(()=>location.reload(),Math.max(1000,Date.parse(panel.expires)-Date.now()+1000));
  return ()=>clearTimeout(timer);
 },[panel]);
 if(!panel)return msg?<div className="flow-card"><p role="status">{msg}</p><button type="button" onClick={()=>loadPanel.current()}>Retry</button></div>:null;
 function ask(a:Action){setMsg('');setPending(a);}
 function target(op:Op,subject:string){if(panel)ask({op,subject,version:panel.version});}
 return <section className="flow-card sa-control" aria-labelledby="control-title">
  <div className="flow-top"><h2 id="control-title"><ShieldCheck size={22}/> Access Control</h2>
   <strong className="ac-state">{panel.mode==='public'?'Public Access':'Restricted Access'}</strong></div>
  <p>Last mode change · {time(panel.changed)}{panel.expires?' · Closes '+time(panel.expires):panel.mode==='public'?' · No automatic expiry':''}</p>
  <fieldset><legend>Who can sign in?</legend><div className="ac-grid">
   {(['restricted','public'] as const).map(value=><label className="ac-choice" key={value}>
    <input type="radio" name="access-mode" checked={mode===value} onChange={()=>setMode(value)}/>
    {value==='public'?<Globe size={18}/>:<LockKeyhole size={18}/>}
    <b>{value==='public'?'Public Access':'Restricted Access'}</b>
    <span>{value==='public'?'Anyone with an eligible Google account can join.':'Only you and authorized Google accounts can sign in.'}</span></label>)}
  </div></fieldset>
  {mode==='public'&&<label>Automatically restrict access after <select value={minutes} onChange={e=>setMinutes(Number(e.target.value))}>
   {minutes===-1&&<option value={-1} disabled>Select a new duration</option>}<option value={30}>30 minutes</option><option value={60}>1 hour</option><option value={240}>4 hours</option><option value={1440}>1 day</option><option value={0}>No automatic expiry</option>
  </select></label>}
  <button type="button" disabled={mode==='public'&&minutes<0} onClick={()=>ask({op:'mode',mode,minutes:mode==='public'?minutes:0,version:panel.version})}>Apply Changes</button>
  {!pending&&msg&&<p role="status">{msg}</p>}
  <h3>Authorized Google accounts</h3>
  <p>Removing authorization affects restricted access. Suspend an account to block it in both modes.</p>
  <form className="ac-row" onSubmit={e=>{e.preventDefault();target('allow',String(new FormData(e.currentTarget).get('address')).trim());}}>
   <input aria-label="Google account ID" type="text" name="address" placeholder="Google account ID" maxLength={255} required/><button>Authorize ID</button>
  </form>
  {panel.members.map(m=><div key={m.subject} className="ac-row">
   <div><b>{m.email||"Pending account"}</b> · {m.subject}<br/>{m.suspended?'Suspended':m.verified?'Verified':'Awaiting verification'} · {m.allowed?'Authorized':'Public only'}</div>
   <button onClick={()=>target(m.allowed?'remove':'allow',m.subject)}>{m.allowed?'Remove':'Authorize'}</button>
   <button className={m.suspended?'':'flow-danger'} onClick={()=>target(m.suspended?'restore':'suspend',m.subject)}>{m.suspended?'Restore':'Suspend'}</button>
  </div>)}
  <details><summary>Access-control history</summary>
   {!panel.history.length&&<p>No changes recorded.</p>}
   {panel.history.map(h=><p key={h.id}>{time(h.happened)} · {h.action} · {h.subject}</p>)}
  </details>
  <dialog ref={dialog} aria-labelledby="ac-confirm" onCancel={()=>location.reload()}>
   {pending&&<div><h3 id="ac-confirm">Confirm access change</h3><p>{summary(pending)}</p>
    <p>Confirm with your designated Google owner account.</p>
    <GoogleButton action={pending}/>
    <button type="button" onClick={()=>location.reload()}>Cancel</button>
   </div>}
  </dialog>
 </section>;
}
