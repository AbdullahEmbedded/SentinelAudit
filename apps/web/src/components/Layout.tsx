import { beginIdentity, currentSession, sessionTicket, watchExpiry } from '../services/session';
import { setReportStoreScope } from '../services/report-store';
import { AuditRole, canWriteAudits } from './AuditAccess';
// ============================================================
// SentinelAudit — Layout Component
// ============================================================

import { useEffect, useRef, useState } from 'react';
import { Outlet, NavLink, Link, useLocation } from 'react-router-dom';
import {
  LayoutDashboard,
  PlusCircle,
  ClipboardList,
  FileText,
  Wrench,
  Settings,
  ShieldCheck,
  Plus,
  LogOut,
  Menu,
  X,
} from 'lucide-react';
import { api, type AuthUser } from '../services/api.ts';

import { Login as PasswordLogin } from './Login';
import { GoogleLogin } from './Access';


import { Brand } from './Brand';
import '../styles/shell.css';

const navItems = [
  { to: '/dashboard', icon: LayoutDashboard, label: 'Dashboard' },
  { to: '/new-audit', icon: PlusCircle, label: 'New Audit' },
  { to: '/audits', icon: ClipboardList, label: 'Audit History' },
  { to: '/reports', icon: FileText, label: 'Reports' },
  { to: '/tools', icon: Wrench, label: 'Security Tools' },
  { to: '/settings', icon: Settings, label: 'Settings' },
];

export function Layout() {
  const Login = import.meta.env.VITE_UNIVERSITY === '1' ? GoogleLogin : PasswordLogin;
  const [drawerActive, setDrawerActive] = useState(false);
  const drawer = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    if (drawerActive) drawer.current?.showModal();
  }, [drawerActive]);
  const { pathname } = useLocation();
  useEffect(() => {
    drawer.current?.close?.();
    if (document.scrollingElement) document.scrollingElement.scrollTop = 0;
  }, [pathname]);
  useEffect(() => {
    const wide = window.matchMedia?.('(min-width: 1001px)');
    const close = () => drawer.current?.close?.();
    wide?.addEventListener('change', close);
    return () => wide?.removeEventListener('change', close);
  }, []);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [failure, setFailure] = useState<'check' | 'logout' | null>(null);
  const [authLoading, setAuthLoading] = useState(true);
  const [expired, setExpired] = useState(false);
  // Set per-account report-store scope synchronously before any child route renders or mounts effects
  setReportStoreScope(user?.id ?? null);
  useEffect(() => {
    const ticket = beginIdentity();
    const unsubscribe = watchExpiry(() => {
      setUser(null);
      setExpired(true);
      setAuthLoading(false);
      setDrawerActive(false);
    });
    void discover(ticket);
    return () => { unsubscribe(); beginIdentity(); };
  }, []);

  async function discover(ticket: number, signingOut = false) {
    setAuthLoading(true);
    setFailure(null);
    try {
      const identity = await api.getCurrentUser();
      if (!currentSession(ticket)) return;
      if (signingOut && identity) setFailure('logout');
      else setUser(identity);
    } catch {
      if (currentSession(ticket)) setFailure(signingOut ? 'logout' : 'check');
    } finally {
      if (currentSession(ticket)) setAuthLoading(false);
    }
  }

  async function handleLogout() {
    const ticket = beginIdentity();
    setAuthLoading(true);
    setUser(null);
    setDrawerActive(false);
    try { await api.logout(); } catch { /* A lost reply still requires independent confirmation. */ }
    if (currentSession(ticket)) await discover(ticket, true);
  }

  if (authLoading) {
    return (
      <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', minHeight: '100vh' }}>
        <div className="sa-spinner" role="status" aria-label="Checking session" />
      </div>
    );
  }

  if (failure) return <main className="sa-brand workflow">
    <section className="flow-card" role="alert">
      <h1>{failure === 'logout' ? 'Sign-out not confirmed' : 'Session check unavailable'}</h1>
      <p>{failure === 'logout' ? 'Your session may still be active. Retry before leaving this device.' : 'Check your connection and try again.'}</p>
      <button onClick={() => void (failure === 'logout' ? handleLogout() : discover(beginIdentity()))}>
        {failure === 'logout' ? 'Retry sign-out' : 'Retry session check'}
      </button>
    </section>
  </main>;
  const loginTicket = sessionTicket();
  if (!user) return <Login expired={expired} onAuthenticated={identity => {
    if (loginTicket !== sessionTicket()) return;
    beginIdentity();
    setExpired(false);
    setUser(identity);
  }} />;


  const canAudit = canWriteAudits(user.role);
  const title = navItems.find(item => item.to === pathname)?.label ?? 'Audit Detail';
  function navigation(mobile: boolean) {
    const close = () => drawer.current?.close?.();
    return (
      <div className="workspace-nav">
        <div className="workspace-logo" onClick={close}>
          <Brand dashboard />
          {mobile && <button aria-label="Close menu" onClick={close}><X /></button>}
        </div>
        <nav aria-label="Workspace">
          {navItems.filter(item => canAudit || item.to !== '/new-audit').map(({ to, label, icon: Icon }) => (
            <NavLink key={to} to={to} end={to === '/dashboard'} onClick={close}>
              <Icon size={19} aria-hidden="true" />{label}
            </NavLink>
          ))}
        </nav>
        <footer>
          <span title={user?.email}>{user?.email}</span>
          <button onClick={() => { close(); void handleLogout(); }}><LogOut size={17} aria-hidden="true" />Sign out</button>
          <small>SentinelAudit v1.0.0</small>
        </footer>
      </div>
    );
  }

  return (
    <div className="workspace">
      <a className="workspace-skip" href="#workspace-content">Skip to content</a>
      <aside className="sa-brand workspace-rail">{navigation(false)}</aside>
      <dialog className="sa-brand workspace-drawer" aria-label="Navigation" ref={drawer} onClose={() => setDrawerActive(false)}
        onClick={event => { if (event.target === event.currentTarget) drawer.current?.close(); }}>
        {drawerActive && navigation(true)}
      </dialog>
      <div className="workspace-body">
        <header className="sa-brand workspace-top">
          <button aria-label="Open menu" aria-haspopup="dialog" aria-expanded={drawerActive} onClick={() => setDrawerActive(true)}><Menu /></button>
          <Link className="workspace-home" to="/dashboard" aria-label="SentinelAudit dashboard"><ShieldCheck size={23} /></Link>
          <strong>{title}</strong>
          {canAudit ? <Link className="workspace-create" to="/new-audit"><Plus size={17} aria-hidden="true" />New Audit</Link> : <span className="workspace-readonly">Read only</span>}
        </header>
        <main id="workspace-content" tabIndex={-1} className={pathname === '/dashboard' ? 'workspace-overview' : 'workspace-existing'}>
          <AuditRole.Provider value={user.role}><Outlet key={user.id + ':' + user.role} /></AuditRole.Provider>
        </main>
      </div>
    </div>
  );
}
