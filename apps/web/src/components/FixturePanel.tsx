import { useCallback, useContext, useEffect, useRef, useState } from 'react';
import { api, type FixturePolicy } from '../services/api';
import { AuditRole } from './AuditAccess';

export function FixturePanel({ id }: { id: string }) {
  const ownerRole = useContext(AuditRole) === 'auditor';
  const [data, setData] = useState<Awaited<ReturnType<typeof api.fixture>>>();
  const [error, setError] = useState(false);
  const sequence = useRef(0);
  const [busy, setBusy] = useState(false);
  const refresh = useCallback(async (command?: Parameters<typeof api.fixture>[1]) => {
    const current = ++sequence.current;
    if (command) setBusy(true);
    try {
      const next = await api.fixture(id, command);
      if (sequence.current === current) {
        setData(next);
        setError(false);
      }
    } catch {
      if (sequence.current === current) {
        setError(true);
        setData(undefined);
      }
    } finally {
      if (command) setBusy(false);
    }
  }, [id]);
  const latest = data?.latest;
  const running = latest?.state === 'running';
  useEffect(() => { void refresh(); }, [refresh]);
  useEffect(() => {
    if (busy || !ownerRole || error || !data) return;
    const timer = setTimeout(() => void refresh(), running ? 350 : 5000);
    return () => clearTimeout(timer);
  }, [busy, ownerRole, error, data, running, refresh]);

  return <><section className="flow-card authority observation" aria-label="Local fixture">
    <div className="flow-top">
      <h2>HTTP/TLS · Local fixture only</h2>
      {error ? <button onClick={() => void refresh()}>Refresh</button> :
        ownerRole && (running && latest ?
          <button disabled={busy} onClick={() => void refresh({ action: 'cancel', run: latest.run })}>Cancel observation</button> :
          <button disabled={busy || !data?.ready} onClick={() => void refresh({ action: 'start' })}>Observe fixture</button>)}
    </div>
    <p>One HEAD request to the synthetic service. No redirects. These observations cannot establish safety or vulnerabilities.</p>
    <p role="status">{error ? 'Status unavailable' : !data ? 'Checking access' : !ownerRole ? 'Only the audit owner can run this check' :
      running ? 'Observation in progress' : data.ready ? 'Ready for owner action' : 'Unavailable · requires current approval and remaining budget'}</p>
    {latest && <>
      <h3>Assessment · {latest.state}</h3>
      <small style={{ overflowWrap: 'anywhere' }}>{latest.at} · {latest.run}</small>
      {latest.result && <dl>{Object.entries(latest.result).map(([name, value]) =>
        <div key={name} className="flow-top"><dt>{name.replaceAll('_', ' ')}</dt><dd>{value}</dd></div>)}</dl>}
    </>}
    {latest?.state==='completed' && latest.policy?.version==='SA-HEAD-1.0.0' &&
      <p className="flow-note">Additional checks unavailable. This record lacks the header values needed to review MIME sniffing, framing, referrer policy, permissions and sensitive caching. No additional request was made.</p>}
    {!latest?.policy && <p>Policy unavailable · {latest?.state === 'completed' ? 'no policy recorded' : latest?.state ?? 'no observation'}</p>}
  </section>
  {latest?.policy && <PolicyResults policy={latest.policy} />}</>;
}

export function PolicyResults({ policy }: { policy: FixturePolicy }) {
  const c = policy.counts;
  return <section className="flow-card fixture-policy" style={{ overflowWrap: 'anywhere' }} aria-label="HTTP/TLS policy">
    <h3>Policy findings · {policy.version}</h3>
    <p>{c.unavailable ? 'Partial evidence' : 'Evaluation recorded'} · {c.compliant + c.noncompliant} of {policy.rules.length} checks decided</p>
    <p>{c.compliant} compliant · {c.noncompliant} noncompliant · {c.unavailable} unavailable · {c.not_applicable} not applicable</p>
    <p>Local expectations for one synthetic response. Policy findings are separate from secret detections and do not establish vulnerabilities or overall security.</p>
    {[...policy.rules].sort((a,b) => Number(b.outcome === 'noncompliant') - Number(a.outcome === 'noncompliant')).map(rule => {
      const finding = policy.findings.find(f => f.rule === rule.id);
      return <details key={rule.id} open={!!finding} style={{ paddingBlock: '0.65rem', borderTop: '1px solid currentColor' }}>
        <summary style={{ cursor: 'pointer' }}><strong>{rule.title}</strong> · {rule.outcome.replace('_',' ')}
          {finding && <strong> · {finding.severity} policy priority</strong>}</summary>
        <small>{rule.id} · {rule.category}</small>
        <p>{rule.requirement}</p>
        <p><strong>Evidence</strong> · {rule.evidence}</p>
        {finding && <p><strong>Review</strong> · {finding.remediation}</p>}
        <p>{rule.limitation}</p>
        <small>Reference · {rule.reference}</small>
      </details>;
    })}
  </section>;
}
