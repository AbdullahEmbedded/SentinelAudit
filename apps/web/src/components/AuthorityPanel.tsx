import { useCallback, useContext, useEffect, useRef, useState } from 'react';
import { api, type AuthorityHistory } from '../services/api';
import { AuditRole } from './AuditAccess';

const labels = { pending: 'Pending', approved: 'Approved', denied: 'Denied', expired: 'Expired',
  revoked: 'Revoked', invalid: 'Invalid scope' };
const date = (ms: number) => new Date(ms).toLocaleString();

export function AuthorityPanel({ auditId }: { auditId: string }) {
  const admin = useContext(AuditRole) === 'admin';
  const [history, setHistory] = useState<AuthorityHistory>();
  const [failed, setFailed] = useState(false);
  const busy = useRef(false);
  const load = useCallback(async (change?: Record<string, unknown>) => {
    if (busy.current) return;
    busy.current = true;
    setFailed(false);
    setHistory(undefined);
    try { setHistory(await api.authority(auditId, change)); }
    catch { setFailed(true); }
    finally { busy.current = false; }
  }, [auditId]);

  useEffect(() => { void load(); }, [load]);
  useEffect(() => {
    if (!history) return;
    const active = history.records.find(r => r.status === 'approved');
    const refresh = () => { void load(); };
    const timer = active?.expires_at ? window.setTimeout(refresh,
      Math.min(2_147_483_647, Math.max(0, active.expires_at - history.now))) : undefined;
    if (!history.canRequest) window.addEventListener('focus', refresh);
    return () => { window.clearTimeout(timer); window.removeEventListener('focus', refresh); };
  }, [history, load]);

  return <section className="flow-card authority" aria-labelledby="authority-title">
    <div className="flow-top">
      <h2 id="authority-title">Target authorization</h2>
      <button disabled={!history && !failed} onClick={() => void load()}>Refresh status</button>
    </div>
    <p>{import.meta.env.VITE_FIXTURE_AUDIT === auditId
      ? 'Approval permits a separate owner action for this synthetic fixture only.'
      : 'HTTP/TLS review only. Approval does not enable scanning.'}</p>
    {failed ? <p role="alert">Could not verify authorization. Refresh before retrying.</p> :
      !history ? <p role="status">Checking authorization…</p> : <>
        <p>{history.destination || 'This audit is ineligible for a new request.'}</p>
        <small>Status as of {date(history.now)}</small>
        {!history.records.length && <p>No requests recorded.</p>}
        {history.canRequest && <>
          <p>Use private reference codes only. Never enter names, documents, passwords or links.</p>
          <form onSubmit={event => {
            event.preventDefault();
            const data = new FormData(event.currentTarget);
            void load({ action: 'request', destination: history.destination, days: Number(data.get('days')),
              custodian: data.get('custodian'), evidence: data.get('evidence') });
          }}>
            <label>Custodian reference<input name="custodian" required maxLength={48} pattern="[A-Za-z0-9][A-Za-z0-9_\-]{2,47}" /></label>
            <label>Evidence reference<input name="evidence" required maxLength={48} pattern="[A-Za-z0-9][A-Za-z0-9_\-]{2,47}" /></label>
            <label>Days (1–30)<input type="number" name="days" required min={1} max={30} defaultValue={1} /></label>
            <button type="submit">Request authorization</button>
          </form>
        </>}
        {history.records.map(r => {
          const decide = (action: string) => void load({ action, id: r.id });
          const review = admin && history.actorId !== r.requester_id && r.decision === 'pending';
          return <article key={r.id}>
            <h3>{labels[r.status]} · {r.days} {r.days === 1 ? 'day' : 'days'}</h3>
            <p>{r.destination} · Requested {date(r.requested_at)}</p>
            {r.decided_at && <p>{labels[r.decision]} {date(r.decided_at)}
              {r.expires_at && ' · Scheduled expiry ' + date(r.expires_at)}</p>}
            {r.revoked_at && <p>Revoked {date(r.revoked_at)}</p>}
            <details><summary>Decision history and private references</summary>
              <p>Requester {r.requester_id}</p><p>Custodian {r.custodian} · Evidence {r.evidence}</p>
              {r.decided_by && <p>Reviewer {r.decided_by}</p>}
              {r.revoked_by && <p>Revoked by {r.revoked_by}</p>}
            </details>
            {review && r.status === 'pending' && <p>Before approval, verify the custodian’s written permission covers this scope and duration.</p>}
            <div className="decisions">
              {review && r.status === 'pending' && <button onClick={() => decide('approve')}>Approve</button>}
              {review && <button onClick={() => decide('deny')}>Deny</button>}
              {admin && r.decision === 'approved' && ['approved','invalid'].includes(r.status) &&
                <button onClick={() => decide('revoke')}>Revoke</button>}
            </div>
          </article>;
        })}
      </>}
  </section>;
}
