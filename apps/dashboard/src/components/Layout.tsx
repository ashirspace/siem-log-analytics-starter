import { NavLink, Outlet } from 'react-router-dom';
import { useAuth } from '../lib/auth';

const NAV_ITEMS = [
  { to: '/', label: 'Overview', end: true },
  { to: '/live-logs', label: 'Live Logs' },
  { to: '/alerts', label: 'Alerts' },
  { to: '/incidents', label: 'Incidents' },
  { to: '/rules', label: 'Rules' },
  { to: '/feedback', label: 'Feedback' },
  { to: '/sources', label: 'Sources' },
  { to: '/audit', label: 'Audit Trail' },
  { to: '/reports', label: 'Reports' },
  { to: '/settings', label: 'Settings' }
];

export function Layout({ connected }: { connected: boolean }) {
  const { user, logout } = useAuth();

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">S</div>
          <div>
            <strong>SentinelFlow</strong>
            <small>Low-cost SIEM</small>
          </div>
        </div>
        <nav>
          {NAV_ITEMS.map((item) => (
            <NavLink key={item.to} to={item.to} end={item.end}>
              {item.label}
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-footer">
          <span className={`status-dot ${connected ? 'online' : ''}`} />
          <div>
            <small>{connected ? 'Live' : 'Disconnected'}</small>
            <small>{user?.email}</small>
          </div>
          <button className="secondary" onClick={() => void logout()} style={{ marginLeft: 'auto' }}>
            Log out
          </button>
        </div>
      </aside>
      <main>
        <Outlet />
      </main>
    </div>
  );
}
