import {useEffect,useRef,useState} from 'react';
import {api,type ProjectInspection} from '../services/api';
import {currentSession,sessionTicket} from '../services/session';
import {panel} from './panel.mjs';

const options=[
 ['docker','Dockerfile expansion'],['http','HTTP/TLS observation policy'],
 ['dependencies','Dependency manifest'],['openapi','OpenAPI JSON'],
 ['configuration','Application configuration'],['sarif','SARIF'],['trivy','Trivy JSON'],
 ['opengrep','Opengrep JSON'],['zap','ZAP JSON'],['gitleaks','Gitleaks JSON import'],
 ['cyclonedx','CycloneDX JSON']
] as const;
type PickName=typeof options[number][0];
// These switches express intent only. No credentials, payloads or grants in navigation state.
export function initialPicks(value:unknown):PickName[]{
 return options.map(([key])=>key).filter(key=>Array.isArray(value)&&value.length<=11&&value.includes(key));
}
export function Selection({picks,change,disabled}:{picks:PickName[];change:(v:PickName[])=>void;disabled:boolean}){
 return <fieldset disabled={disabled} style={{minWidth:0}}>
   <legend>Additional review plan · execution unavailable</legend>
   <p>Optional for source audits. These choices carry to the next page only. They do not authorize a scan or change the submitted audit.</p>
   <div style={{display:'grid',gridTemplateColumns:'repeat(auto-fit,minmax(min(100%,14rem),1fr))',gap:'0.6rem'}}>
    {options.map(([k,label])=><label key={k}><input type="checkbox" checked={picks.includes(k)}
      onChange={e=>change(e.currentTarget.checked?[...picks,k]:picks.filter(v=>v!==k))}/> {label}</label>)}
   </div>
 </fieldset>;
}
export function ReviewAvailability(){
 return <section className="flow-card" aria-label="Supplemental review availability">
  <h2>Additional offline reviews</h2>
  <p>Source integration only. Execution is unavailable pending qualification. No requests to external targets, package installation or new file collection.</p>
  <ul>{options.map(([key,label])=><li key={key}>{label}</li>)}</ul>
  <p>Report imports are distinct from native scanner findings. Temporary review details are excluded from saved reports, print and history.</p>
 </section>;
}
type Props={id:string;inspection:ProjectInspection|null;busy:boolean;
 picks:PickName[];setPicks:(v:PickName[])=>void};
export function OfflineReview({id,inspection,picks,setPicks,busy}:Props){
 const [state,setState]=useState<'idle'|'pending'|'reviewed'|'unavailable'>('idle');
 const active=useRef<AbortController|null>(null);
 const host=useRef<HTMLDivElement>(null);
 const ticket=sessionTicket();
 const ready=inspection?.audit_id===id&&inspection.inspection_status==='completed'&&
   !!inspection.authoritative_attempt_id&&!busy;
 // A separate release must admit both this surface and the server supervisor.
 const qualified=false;
 function clear(){
   active.current?.abort();active.current=null;
   host.current?.replaceChildren();
 }
 useEffect(()=>{
   const mountedHost=host.current;
   const reset=()=>{clear();setState('idle');};
   reset();
   window.addEventListener('beforeprint',reset);
   window.addEventListener('pagehide',reset);
   window.addEventListener('focus',reset);
   document.addEventListener('visibilitychange',reset);
   return ()=>{clear();mountedHost?.replaceChildren();window.removeEventListener('beforeprint',reset);window.removeEventListener('pagehide',reset);window.removeEventListener('focus',reset);
     document.removeEventListener('visibilitychange',reset);};
 },[id,inspection?.id,inspection?.authoritative_attempt_id,ready,busy]);
 async function request(){
   if(!qualified||!ready||!inspection?.authoritative_attempt_id||!picks.length||!currentSession(ticket))return;
   clear();
   const c=new AbortController(); active.current=c;setState('pending');
   try{
    const result=await api.offlineReview(id,inspection.id,inspection.authoritative_attempt_id,picks,c.signal);
    if(c.signal.aborted||active.current!==c)return;
    if(!currentSession(ticket)||result.status!=='reviewed'||result.audit!==id||
       result.attempt!==inspection.authoritative_attempt_id||result.inspection!==inspection.id||!host.current)
        throw Error('Unavailable');
    const body=panel(result.report);
    const attribution=document.createElement('p');
    attribution.textContent='Temporary review '+result.review+' · Bundle '+result.revision;
    host.current.replaceChildren(attribution,body);
    setState('reviewed');
   }catch{if(active.current===c){clear();setState('unavailable');}}
   finally{if(active.current===c)active.current=null;}
 }
 const manifests=ready && Array.isArray(inspection?.dependency_manifests)?inspection.dependency_manifests.length:undefined;
 return <section id="offline-review" aria-label="Additional review" className="flow-card" style={{overflowWrap:'anywhere',minWidth:0}}>
   <h2>Additional review</h2>
   <p>{ready?'Inspection complete.':'A completed source inspection is required.'}
    {manifests!==undefined?' Manifest entries recorded: '+manifests+'. This count does not establish support.':''}</p>
   <Selection picks={picks} disabled={busy||state==='pending'} change={v=>{clear();setPicks(v);setState('idle');}}/>
   <p role="status">{!qualified?'Execution unavailable. Selection is a plan only.':state==='pending'?'Review in progress':state==='reviewed'?'Temporary results available':state==='unavailable'?'Review unavailable':'No review requested'}</p>
   <p>Supplemental findings and remediation are separate from vulnerability totals. No saved report or audit history is changed.</p>
   <button type="button" disabled={!qualified||!ready||!picks.length||state==='pending'} onClick={()=>void request()}>Review selection</button>
   <div ref={host} style={{overflowX:'auto',maxWidth:'100%'}}/>
 </section>;
}
