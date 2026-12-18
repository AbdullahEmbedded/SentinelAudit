import { useCallback, useEffect, useRef, useState } from 'react';
import { api, type DockerAssessment } from '../services/api';

export function DockerPanel({id,inspected}:{id:string;inspected:boolean}) {
  const [value,setValue]=useState<DockerAssessment>();
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState(false);
  const sequence=useRef(0);
  const pending=useRef<AbortController|null>(null);
  const [reviewFailed,setReviewFailed]=useState(false);
  const load=useCallback(async(command?:Parameters<typeof api.dockerUser>[1])=>{
    const token=++sequence.current;
    pending.current?.abort();
    const controller=command?.action==='expand' ? new AbortController() : null;
    pending.current=controller;
    setBusy(true);
    setReviewFailed(false);
    if(command) setValue(undefined);
    try {
      let next:DockerAssessment;
      if(controller){
        try {
          next=await api.dockerUser(id,command,controller.signal);
        } catch {
          if(token!==sequence.current || controller.signal.aborted)return;
          // Re-fetch the authoritative USER state instead of restoring cached evidence.
          setReviewFailed(true);
          next=await api.dockerUser(id);
        }
      }else next=await api.dockerUser(id,command);
      if(token===sequence.current){setValue(next);setError(false);}
    } catch {
      if(token===sequence.current){setValue(undefined);setError(true);}
    } finally { if(token===sequence.current){pending.current=null;setBusy(false);} }
  },[id]);
  const run=inspected && value?.availability==='current' && value.currentAttempt &&
    value.latest?.audit===id && value.latest.attempt===value.currentAttempt ? value.latest : undefined;
  const history=inspected && value?.availability==='unassessed' && value.currentAttempt &&
    value.historical?.audit===id && value.historical.attempt!==value.currentAttempt ? value.historical : undefined;
  const running=run?.state==='running';
  const p=run?.policy;
  const c=p?.counts;
  const review=value?.expansion;
  const extra=!busy && run?.state==='completed' && p && review?.audit===id &&
    review.attempt===run.attempt && review.policyRun===run.run ? review.result : undefined;
  useEffect(()=>{
    const refresh=()=>{setValue(undefined);void load();};
    if(inspected) {
      refresh();
      window.addEventListener('focus',refresh);
    }
    return ()=>{sequence.current++;pending.current?.abort();window.removeEventListener('focus',refresh);};
  },[load,inspected]);
  useEffect(()=>{
    if(!busy && running){
      const timer=setTimeout(()=>void load(),350);
      return ()=>clearTimeout(timer);
    }
  },[busy,running,load]);
  return <section className="flow-card authority docker-policy" aria-label="Dockerfile user policy" style={{overflowWrap:'anywhere'}}>
    <div className="flow-top">
      <h2>Dockerfile · Final-stage user</h2>
      {running && run ? <button disabled={busy} onClick={()=>void load({action:'cancel',run:run.run})}>Cancel check</button> :
       error || (inspected && value && !value.ready) ? <button disabled={busy} onClick={()=>void load()}>Refresh</button> :
       <button disabled={busy || !inspected || !value?.ready} onClick={()=>void load({action:'start'})}>Check Dockerfiles</button>}
    </div>
    <p>SentinelAudit · Offline text policy for synthetic source. Only files named Dockerfile in supported paths. No builds or image checks.</p>
    <p role="status">{error?'Policy unavailable':!inspected?'Completed inspection required':run ?
      'Assessment · '+run.state : value?.availability==='unavailable' || value?.availability==='current'?'Policy unavailable':
      history?'Current inspection unassessed':value?.ready?'Ready · no result recorded':'Checking availability'}</p>
    {inspected && value?.currentAttempt && <p>Current inspection attempt · {value.currentAttempt}</p>}
    {history && <aside aria-label="Historical assessment">
      <strong>Historical only · {history.state}</strong>
      <p>Superseded attempt · {history.attempt} · Run {history.run} · {history.version}</p>
      <p>Excluded from current results. No current coverage or findings available.</p>
    </aside>}
    {inspected && !busy && value?.ready && <button onClick={()=>void load()}>Refresh policy status</button>}
    {run && <small>{run.version} · {run.run} · Started {run.started}</small>}
    {run && !running && !p && <p>No decisions available. Review input limits and inspection status.</p>}
    {p && c && <>
      <h3>{p.rule} · {p.coverage}</h3>
      <p>{p.requirement} {p.limitation}</p>
      <p>{c.evaluated} evaluated of {c.eligible} eligible · {c.compliant} compliant · {c.noncompliant} noncompliant · {c.indeterminate} indeterminate · {c.unsupported} unsupported · {c.otherNames} excluded names</p>
      {!c.eligible && <p>No eligible Dockerfile found.</p>}
      <h3>Policy findings · {p.findings.length}</h3>
      <p>Separate from secret detections. No confirmed vulnerability or runtime identity.</p>
      {[...p.files].sort((a,b)=>Number(b.outcome==='noncompliant')-Number(a.outcome==='noncompliant')).map(f=>{
        const finding=p.findings.find(row=>row.fingerprint===f.fingerprint);
        return <article key={f.fingerprint} style={{paddingBlock:12,borderTop:'1px solid currentColor'}}>
          <strong>{f.path}{f.line ? ':'+f.line : ''}</strong> · {f.outcome}
          <p>{f.summary}</p>
          {finding && <p><strong>{finding.priority} policy priority</strong> · {p.remediation}</p>}
        </article>;
      })}
      <p>Docker guidance · {p.reference}</p>
    </>}
    {run?.state==='completed' && p && value?.ready && <button disabled={busy}
      onClick={()=>void load({action:'expand',run:run.run,attempt:run.attempt})}>
      Review build configuration
    </button>}
    {reviewFailed && !busy && inspected && run && <p role="status">Additional checks unavailable. USER status refreshed.</p>}
    {extra && <section aria-label="Additional Dockerfile checks">
      <h3>Build configuration · {extra.status}</h3>
      <p>Provisional checks of individual file snapshots matching the recorded USER evidence. Files may change after reading. Refresh clears the review.
        Excluded from saved reports and USER totals.</p>
      {extra.status==='unavailable' ? <p>No additional results available.</p> : <>
        <small>{extra.profile} · Review {review?.review} · Policy run {review?.policyRun}</small>
        {extra.records.map(file=>{
          const match=p?.files.filter(row=>row.fingerprint===file.userFingerprint);
          if(!match || match.length!==1)return <p key={file.artifact}>File linkage unavailable. Findings withheld.</p>;
          return <article key={file.artifact}>
          <h4>{match[0].path} · {file.artifact.slice(0,12)} · {file.status}</h4>
          <ul>{file.coverage.map(c=><li key={c.ruleId}>{c.ruleId} · {c.status}</li>)}</ul>
          {(file.omittedFindings>0 || file.omittedDiagnostics>0) &&
            <p>Omitted {file.omittedFindings} findings and {file.omittedDiagnostics} diagnostics.</p>}
          {file.findings.map(f=><div key={f.fingerprint}>
            <strong>{f.ruleId} · {f.title}</strong>
            <p>Line {f.line} · Stage {f.stage} · {f.severity} severity · {f.confidence} confidence</p>
            <p>{f.remediation}</p><small>{f.provenance}</small>
          </div>)}
          {!!file.diagnostics.length && <details>
            <summary>Analysis limitations ({file.diagnostics.length})</summary>
            <ul>{file.diagnostics.map((d,i)=><li key={i}>{d.code}{d.line ? ' · Line '+d.line : ''}</li>)}</ul>
          </details>}
        </article>;})}
      </>}
    </section>}
  </section>;
}
