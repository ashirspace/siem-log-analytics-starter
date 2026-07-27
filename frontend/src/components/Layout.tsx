import { useEffect, useState, type ReactNode } from 'react';
import { NavLink, Outlet, useLocation } from 'react-router';
import { useAuth } from '../lib/auth';
import type { LiveConnectionStatus } from '../lib/socket';

type IconName = 'overview' | 'logs' | 'alerts' | 'rules' | 'sources' | 'connectors' | 'health';

const NAV_GROUPS: Array<{
  label: string;
  items: Array<{ to: string; label: string; icon: IconName; end?: boolean }>;
}> = [
  {
    label: 'Monitor',
    items: [
      { to: '/', label: 'Overview', icon: 'overview', end: true },
      { to: '/live-logs', label: 'Live Logs', icon: 'logs' },
      { to: '/alerts', label: 'Alerts', icon: 'alerts' },
      { to: '/rules', label: 'Detection Rules', icon: 'rules' },
      { to: '/sources', label: 'Sources', icon: 'sources' },
      { to: '/connectors', label: 'Connectors', icon: 'connectors' },
      { to: '/system-health', label: 'System Health', icon: 'health' }
    ]
  }
];

const ICON_PATHS: Record<IconName, ReactNode> = {
  overview: <><rect x="3" y="3" width="7" height="7" rx="2" /><rect x="14" y="3" width="7" height="7" rx="2" /><rect x="3" y="14" width="7" height="7" rx="2" /><rect x="14" y="14" width="7" height="7" rx="2" /></>,
  logs: <><path d="M4 5h16M4 12h16M4 19h10" /><circle cx="18" cy="19" r="2" /></>,
  alerts: <><path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9" /><path d="M10 21h4" /></>,
  rules: <><path d="m4 7 3 3 5-6M14 7h6M4 17l3-3 3 3M4 14l6 6M14 17h6" /></>,
  sources: <><ellipse cx="12" cy="5" rx="8" ry="3" /><path d="M4 5v7c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12v7c0 1.7 3.6 3 8 3s8-1.3 8-3v-7" /></>,
  connectors: <><path d="M8 12h8M5 9v6M19 9v6" /><rect x="2" y="6" width="6" height="12" rx="2" /><rect x="16" y="6" width="6" height="12" rx="2" /></>,
  health: <><path d="M3 12h4l2-7 4 14 2-7h6" /><circle cx="12" cy="12" r="10" /></>
};

function NavIcon({ name }: { name: IconName }) {
  return <svg className="nav-icon" viewBox="0 0 24 24" aria-hidden="true">{ICON_PATHS[name]}</svg>;
}

export function Layout({ connectionStatus }: { connectionStatus: LiveConnectionStatus }) {
  const { user, logout } = useAuth();
  const location = useLocation();
  const [sidebarOpen, setSidebarOpen] = useState(false);

  useEffect(() => setSidebarOpen(false), [location.pathname]);

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main-content">Skip to main content</a>
      {sidebarOpen && (
        <button
          className="sidebar-backdrop"
          aria-label="Close navigation"
          onClick={() => setSidebarOpen(false)}
        />
      )}
      <aside className={`sidebar ${sidebarOpen ? 'is-open' : ''}`} aria-label="Primary navigation">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true"><span>S</span></div>
          <div>
            <strong>ABP SIEM</strong>
            <small>Production pilot</small>
          </div>
        </div>
        <nav aria-label="Workspace">
          {NAV_GROUPS.map((group) => (
            <div className="nav-group" key={group.label}>
              <p className="nav-group-label">{group.label}</p>
              {group.items.map((item) => (
                <NavLink key={item.to} to={item.to} end={item.end}>
                  <NavIcon name={item.icon} />
                  <span>{item.label}</span>
                </NavLink>
              ))}
            </div>
          ))}
        </nav>
        <div className="sidebar-footer">
          <div className="account-avatar" aria-hidden="true">{user?.email?.slice(0, 1).toUpperCase() ?? 'A'}</div>
          <div className="account-copy">
            <strong>{user?.email}</strong>
            <span><i className={`status-dot ${connectionStatus === 'connected' ? 'online' : ''}`} />Live connection: {connectionStatus}</span>
          </div>
          <button className="icon-button account-logout" aria-label="Log out" title="Log out" onClick={() => void logout()}>
            <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M10 17l5-5-5-5M15 12H3M15 3h5v18h-5" /></svg>
          </button>
        </div>
      </aside>
      <div className="workspace">
        <header className="mobile-header">
          <button className="icon-button menu-button" aria-label="Open navigation" aria-expanded={sidebarOpen} onClick={() => setSidebarOpen(true)}>
            <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16" /></svg>
          </button>
          <div className="mobile-brand"><span className="brand-mark">A</span><strong>ABP SIEM</strong></div>
          <span className={`connection-chip ${connectionStatus === 'connected' ? 'online' : ''}`}><i />{connectionStatus}</span>
        </header>
        <main id="main-content" className="main-content" tabIndex={-1}>
          <Outlet />
        </main>
      </div>
    </div>
  );
}
