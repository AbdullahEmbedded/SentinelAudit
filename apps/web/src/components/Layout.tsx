import { beginIdentity, currentSession, sessionTicket, watchExpiry } from '../services/session';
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
  Wrench,
  Settings,
  ShieldCheck,
  Plus,
  LogOut,
  Menu,
  X,
  ArrowLeft,
  LockKeyhole,
} from 'lucide-react';
import { IS_FRONTEND_DEMO } from '../config/demo';
import { api, type AuthUser } from '../services/api.ts';

import { Login } from './Login';

import { Brand } from './Brand';
import '../styles/shell.css';

const navItems = [
  { to: '/dashboard', icon: LayoutDashboard, label: 'Dashboard' },
  { to: '/new-audit', icon: PlusCircle, label: 'New Audit' },
  { to: '/audits', icon: ClipboardList, label: 'Audit History' },
  { to: '/tools', icon: Wrench, label: 'Security Tools' },
  { to: '/settings', icon: Settings, label: 'Settings' },
];

export function Layout() {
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
  const [authLoading, setAuthLoading] = useState(!IS_FRONTEND_DEMO);
  const [expired, setExpired] = useState(false);
  useEffect(() => {
    if (IS_FRONTEND_DEMO) return;
    const ticket = beginIdentity();
    const unsubscribe = watchExpiry(() => {
      setUser(null);
      setExpired(true);
      setAuthLoading(false);
      setDrawerActive(false);
    });
    void api.getCurrentUser().then(identity => {
      if (!currentSession(ticket)) return;
      setUser(identity);
      setAuthLoading(false);
    });
    return () => { unsubscribe(); beginIdentity(); };
  }, []);

  async function handleLogout() {
    const ticket = beginIdentity();
    setAuthLoading(true);
    setUser(null);
    await api.logout().catch(() => {});
    if (!currentSession(ticket)) return;
    const current = await api.getCurrentUser();
    if (!currentSession(ticket)) return;
    setUser(current);
    setAuthLoading(false);
  }

  if (authLoading) {
    return (
      <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', minHeight: '100vh' }}>
        <div className="sa-spinner" role="status" aria-label="Checking session" />
      </div>
    );
  }

  const loginTicket = sessionTicket();
  if (!IS_FRONTEND_DEMO && !user) return <Login expired={expired} onAuthenticated={identity => {
    if (loginTicket !== sessionTicket()) return;
    beginIdentity();
    setExpired(false);
    setUser(identity);
  }} />;


  const canAudit = !IS_FRONTEND_DEMO && canWriteAudits(user?.role);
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
          {IS_FRONTEND_DEMO ? (
            <>
              <span>Static Frontend Preview</span>
              <span>Backend API offline</span>
              <Link to="/" onClick={close}><ArrowLeft size={17} aria-hidden="true" />Back to home</Link>
              <Link to="/login" onClick={close}><LockKeyhole size={17} aria-hidden="true" />Sign-in status</Link>
            </>
          ) : (
            <>
              <span title={user?.email}>{user?.email}</span>
              <button onClick={() => { close(); void handleLogout(); }}><LogOut size={17} aria-hidden="true" />Sign out</button>
            </>
          )}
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
          {canAudit ? <Link className="workspace-create" to="/new-audit"><Plus size={17} aria-hidden="true" />New Audit</Link> : <span className="workspace-readonly">{IS_FRONTEND_DEMO ? 'Read-only preview' : 'Read only'}</span>}
        </header>
        {IS_FRONTEND_DEMO && (
          <div className="sa-brand workspace-demo-banner" role="status">
            Static frontend preview — Backend API is not connected. Authentication, audit creation, uploads, and security scans are unavailable.
          </div>
        )}
        <main id="workspace-content" tabIndex={-1} className={pathname === '/dashboard' ? 'workspace-overview' : 'workspace-existing'}>
          <AuditRole.Provider value={user?.role}><Outlet key={(user?.id ?? 'demo') + ':' + (user?.role ?? 'preview')} /></AuditRole.Provider>
        </main>
      </div>
    </div>
  );
}
