import type { CSSProperties } from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '../auth/useAuth';
import { useProfiles, useStatus } from '../api/hooks';
import TrafficLight, { trafficLightLabel } from '../components/TrafficLight';
import Icon from '../components/Icon';
import './pages.css';

/**
 * Overview — altitude 1. ONE traffic light aggregates the health of every
 * endpoint in the user's SELECTED profiles. Green = all up, amber = an active
 * outage under 5 minutes, red = an active outage 5 minutes or longer. The
 * empty state (nothing selected) is intentional, not a blank.
 */
export default function OverviewPage() {
  const { phase, signIn } = useAuth();
  const authenticated = phase === 'authenticated';
  const { data: status } = useStatus(authenticated);
  const { data: profiles } = useProfiles(authenticated);

  if (phase === 'loading') {
    return (
      <div className="page">
        <p className="empty-note">Checking your session…</p>
      </div>
    );
  }

  if (!authenticated) {
    return (
      <div className="page">
        <section className="hero hero-center">
          <TrafficLight light="green" size="lg" live={false} />
          <h2>Watch every endpoint from one light</h2>
          <p>
            Sentinel groups your endpoints into notification profiles and rolls
            their health into a single traffic light. Sign in with Moses to set
            up your first profile.
          </p>
          <button className="btn btn-primary" onClick={signIn}>
            Sign in with Moses
          </button>
        </section>
      </div>
    );
  }

  const selected = (profiles ?? []).filter((p) => p.is_selected);
  const light = status?.light ?? 'green';

  return (
    <div className="page">
      <section className={`overview-hero tl-banner-${light}`}>
        <TrafficLight light={light} size="lg" live />
        <div className="overview-hero-copy">
          <p className="eyebrow">System status</p>
          <h2>{trafficLightLabel[light]}</h2>
          <p className="overview-sub">
            Aggregated across {status?.selected_profiles ?? selected.length} selected{' '}
            {pluralize(status?.selected_profiles ?? selected.length, 'profile')} ·{' '}
            {status?.total_endpoints ?? 0} {pluralize(status?.total_endpoints ?? 0, 'endpoint')} watched
          </p>
        </div>
      </section>

      <section className="stat-grid">
        <Stat icon="layers" label="Selected profiles" value={status?.selected_profiles ?? selected.length} />
        <Stat icon="globe" label="Endpoints watched" value={status?.total_endpoints ?? 0} />
        <Stat icon="signal" label="Open outages" value={status?.open_outages ?? 0} tone={(status?.open_outages ?? 0) > 0 ? 'down' : 'up'} />
      </section>

      <section className="card">
        <div className="card-head">
          <h3>Selected profiles</h3>
          <Link className="btn btn-secondary btn-sm" to="/profiles">
            Manage profiles <Icon name="chevron" size={16} />
          </Link>
        </div>
        {selected.length === 0 ? (
          <div className="empty-state">
            <Icon name="layers" size={28} />
            <p className="empty-title">No profiles selected</p>
            <p className="empty-note">
              Select a profile to include it in the light above. Nothing selected
              means nothing to watch — Sentinel reports green.
            </p>
            <Link className="btn btn-primary btn-sm" to="/profiles">
              Go to profiles
            </Link>
          </div>
        ) : (
          <ul className="profile-chips">
            {selected.map((p) => (
              <li key={p.id}>
                <Link to={`/profiles/${p.id}`} className="profile-chip" style={{ '--chip': p.color } as CSSProperties}>
                  <span className="profile-chip-dot" />
                  {p.name}
                </Link>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}

function Stat({
  icon,
  label,
  value,
  tone,
}: {
  icon: 'layers' | 'globe' | 'signal';
  label: string;
  value: number;
  tone?: 'up' | 'down';
}) {
  return (
    <div className={`stat ${tone ? `stat-${tone}` : ''}`}>
      <span className="stat-icon">
        <Icon name={icon} size={20} />
      </span>
      <div>
        <p className="stat-value">{value}</p>
        <p className="stat-label">{label}</p>
      </div>
    </div>
  );
}

function pluralize(n: number, word: string): string {
  return n === 1 ? word : `${word}s`;
}
