import { useState } from 'react';
import { Outlet, NavLink } from 'react-router-dom';
import { useAuth } from '../auth/useAuth';
import { useStatus } from '../api/hooks';
import ThemeToggle from './ThemeToggle';
import Icon, { type IconName } from './Icon';
import TrafficLight from './TrafficLight';
import './Layout.css';

/**
 * Sentinel app shell. The sidebar wires the three altitudes as navigation —
 * Overview (traffic light) → Profiles (list/page) → item config drawers live
 * inside the profile page. The header always shows the live aggregate light
 * and the OIDC auth state, so both are visible on every screen.
 */
const NAV: { path: string; label: string; icon: IconName; end?: boolean }[] = [
  { path: '/', label: 'Overview', icon: 'pulse', end: true },
  { path: '/profiles', label: 'Profiles', icon: 'layers' },
  { path: '/account', label: 'Account', icon: 'user' },
];

export default function Layout() {
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const { phase, me, signIn, signOut } = useAuth();
  const authenticated = phase === 'authenticated';
  const { data: status } = useStatus(authenticated);

  return (
    <div className="app-layout">
      <aside className={`sidebar ${sidebarOpen ? 'open' : 'closed'}`}>
        <div className="sidebar-header">
          <h2>Sentinel</h2>
          <button
            className="sidebar-toggle"
            onClick={() => setSidebarOpen(!sidebarOpen)}
            aria-label="Toggle sidebar"
          >
            {sidebarOpen ? '◀' : '▶'}
          </button>
        </div>
        <nav className="sidebar-nav">
          {NAV.map((item) => (
            <NavLink
              key={item.path}
              to={item.path}
              end={item.end}
              className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}
              onClick={() => {
                if (window.matchMedia('(max-width: 768px)').matches) setSidebarOpen(false);
              }}
            >
              <span className="nav-icon" aria-hidden="true">
                <Icon name={item.icon} size={20} />
              </span>
              {sidebarOpen && <span className="nav-label">{item.label}</span>}
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-foot">
          {sidebarOpen && <span className="sidebar-foot-label">Status</span>}
          {status ? (
            <TrafficLight light={status.light} size="sm" />
          ) : (
            <span className="tl-placeholder" aria-hidden="true" />
          )}
        </div>
      </aside>

      {sidebarOpen && (
        <div className="sidebar-overlay" onClick={() => setSidebarOpen(false)} aria-hidden="true" />
      )}

      <div className="main-content">
        <header className="app-header">
          <button
            className="mobile-menu-toggle"
            type="button"
            onClick={() => setSidebarOpen(!sidebarOpen)}
            aria-label={sidebarOpen ? 'Close menu' : 'Open menu'}
            aria-expanded={sidebarOpen}
          >
            {sidebarOpen ? '✕' : '☰'}
          </button>
          <div>
            <h1>Sentinel</h1>
            <p className="header-subtitle">OIDC-integrated uptime monitor</p>
          </div>
          <div className="auth-pill" role="status" aria-live="polite">
            {phase === 'loading' && <span className="pill pill-muted">Checking session…</span>}
            {phase === 'anonymous' && (
              <>
                <span className="pill pill-anon">Not signed in</span>
                <button className="btn btn-primary" onClick={signIn}>
                  Sign in with Moses
                </button>
              </>
            )}
            {phase === 'authenticated' && me && (
              <>
                <span className="pill pill-auth">{me.name || me.username || me.email || me.subject}</span>
                <button className="btn btn-ghost" onClick={signOut}>
                  Sign out
                </button>
              </>
            )}
            <ThemeToggle />
          </div>
        </header>

        <main className="content-area">
          <Outlet />
        </main>

        <footer className="app-footer">
          <p>Sentinel · uptime monitoring fronted by Moses OIDC · React + Go + PostgreSQL</p>
        </footer>
      </div>
    </div>
  );
}
