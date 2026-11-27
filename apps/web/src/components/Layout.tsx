// ============================================================
// SentinelAudit — Layout Component
// ============================================================

import { useState } from 'react';
import { Outlet, NavLink, Link } from 'react-router-dom';
import {
  LayoutDashboard,
  PlusCircle,
  ClipboardList,
  Wrench,
  Settings,
  ShieldCheck,
  Menu,
  X,
} from 'lucide-react';

const navItems = [
  { to: '/', icon: LayoutDashboard, label: 'Dashboard' },
  { to: '/new-audit', icon: PlusCircle, label: 'New Audit' },
  { to: '/audits', icon: ClipboardList, label: 'Audit History' },
  { to: '/tools', icon: Wrench, label: 'Security Tools' },
  { to: '/settings', icon: Settings, label: 'Settings' },
];

export function Layout() {
  const [sidebarOpen, setSidebarOpen] = useState(false);

  return (
    <>
      {/* Light ribbon accent */}
      <div className="sa-ribbon" />

      <div className="sa-layout">
        {/* Mobile header */}
        <div className="sa-mobile-header">
          <button
            className="sa-mobile-toggle"
            onClick={() => setSidebarOpen(true)}
            aria-label="Open menu"
          >
            <Menu size={22} />
          </button>
          <Link to="/" className="sa-sidebar-logo">
            <div className="sa-sidebar-logo-icon">
              <ShieldCheck size={20} />
            </div>
            <span className="sa-sidebar-logo-text">SentinelAudit</span>
          </Link>
        </div>

        {/* Sidebar overlay (mobile) */}
        <div
          className={`sa-sidebar-overlay ${sidebarOpen ? 'visible' : ''}`}
          onClick={() => setSidebarOpen(false)}
        />

        {/* Sidebar */}
        <aside className={`sa-sidebar ${sidebarOpen ? 'open' : ''}`}>
          <div className="sa-sidebar-header">
            <Link to="/" className="sa-sidebar-logo" onClick={() => setSidebarOpen(false)}>
              <div className="sa-sidebar-logo-icon">
                <ShieldCheck size={20} />
              </div>
              <span className="sa-sidebar-logo-text">SentinelAudit</span>
            </Link>
            {sidebarOpen && (
              <button
                className="sa-mobile-toggle"
                onClick={() => setSidebarOpen(false)}
                aria-label="Close menu"
                style={{ marginLeft: 'auto' }}
              >
                <X size={18} />
              </button>
            )}
          </div>

          <nav className="sa-sidebar-nav">
            {navItems.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === '/'}
                className={({ isActive }) =>
                  `sa-nav-item ${isActive ? 'active' : ''}`
                }
                onClick={() => setSidebarOpen(false)}
              >
                <item.icon size={18} />
                {item.label}
              </NavLink>
            ))}
          </nav>

          <div className="sa-sidebar-footer">
            SentinelAudit v1.0.0
          </div>
        </aside>

        {/* Main content */}
        <main className="sa-main">
          <Outlet />
        </main>
      </div>
    </>
  );
}
