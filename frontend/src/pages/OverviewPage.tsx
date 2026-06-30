import { useEffect, useMemo, useState, type CSSProperties } from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '../auth/useAuth';
import { useProfiles, useStatus, useSelectProfile } from '../api/hooks';
import type { Light, Profile, ProfileStatus } from '../api/client';
import TrafficLight, { trafficLightLabel } from '../components/TrafficLight';
import Icon from '../components/Icon';
import { formatDuration, timeAgo } from '../lib/status';
import { useNow } from '../lib/useNow';
import './pages.css';

const SEVERITY_LABEL: Record<Light, string> = {
  green: 'Operational',
  yellow: 'Degraded',
  red: 'Major outage',
};

/**
 * Overview — altitude 1. ONE traffic light aggregates the health of every
 * endpoint in the user's SELECTED profiles. Green = all up, amber = an active
 * outage under 5 minutes, red = an active outage 5 minutes or longer. Clicking
 * the light drills into exactly which endpoints are down and for how long. The
 * empty state (nothing selected) is intentional, not a blank.
 */
export default function OverviewPage() {
  const { phase, signIn } = useAuth();
  const authenticated = phase === 'authenticated';
  const { data: status, refetch, isFetching, dataUpdatedAt } = useStatus(authenticated);
  const { data: profiles } = useProfiles(authenticated);

  // A 1s clock so outage durations and the "updated …" stamp tick live between
  // the 15s data refetches.
  const now = useNow(1000, authenticated);

  const light = status?.light ?? 'green';
  const degraded = light !== 'green';
  const statusProfiles = useMemo(() => status?.profiles ?? [], [status?.profiles]);

  // The drill-down auto-opens the moment the system degrades; the viewer can
  // still collapse it.
  const [expanded, setExpanded] = useState(false);
  useEffect(() => {
    if (degraded) setExpanded(true);
  }, [degraded]);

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

  const allProfiles = profiles ?? [];
  const selectedCount = status?.selected_profiles ?? allProfiles.filter((p) => p.is_selected).length;
  const degradedProfiles = statusProfiles.filter((p) => p.severity !== 'green');

  return (
    <div className="page">
      <section className={`overview-hero tl-banner-${light}`}>
        <TrafficLight light={light} size="lg" live onClick={() => setExpanded((v) => !v)} expanded={expanded} />
        <div className="overview-hero-copy">
          <p className="eyebrow">System status</p>
          <h2>{trafficLightLabel[light]}</h2>
          <p className="overview-sub">
            Aggregated across {selectedCount} selected {pluralize(selectedCount, 'profile')} ·{' '}
            {status?.total_endpoints ?? 0} {pluralize(status?.total_endpoints ?? 0, 'endpoint')} watched
          </p>
          <div className="overview-meta">
            <span className="overview-updated">
              <span className={`live-dot ${isFetching ? 'live-dot-busy' : ''}`} aria-hidden="true" />
              {dataUpdatedAt ? `Updated ${timeAgo(new Date(dataUpdatedAt).toISOString(), now)}` : 'Awaiting first check'}
            </span>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => void refetch()}
              disabled={isFetching}
            >
              <Icon name="rotate" size={15} /> {isFetching ? 'Refreshing…' : 'Refresh'}
            </button>
            {selectedCount > 0 && (
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setExpanded((v) => !v)}
                aria-expanded={expanded}
              >
                {expanded ? 'Hide details' : 'Show details'}
                <Icon name="chevron" size={15} className={expanded ? 'chev-open' : ''} />
              </button>
            )}
          </div>
        </div>
      </section>

      {expanded && (
        <DrillDown light={light} degraded={degradedProfiles} now={now} byId={Object.fromEntries(allProfiles.map((p) => [p.id, p]))} />
      )}

      <section className="stat-grid">
        <Stat icon="layers" label="Selected profiles" value={selectedCount} />
        <Stat icon="globe" label="Endpoints watched" value={status?.total_endpoints ?? 0} />
        <Stat
          icon="signal"
          label="Open outages"
          value={status?.open_outages ?? 0}
          tone={(status?.open_outages ?? 0) > 0 ? 'down' : 'up'}
        />
      </section>

      <section className="card">
        <div className="card-head">
          <h3>Profiles feeding the light</h3>
          <Link className="btn btn-secondary btn-sm" to="/profiles">
            Manage profiles <Icon name="chevron" size={16} />
          </Link>
        </div>
        {allProfiles.length === 0 ? (
          <div className="empty-state">
            <Icon name="layers" size={28} />
            <p className="empty-title">No profiles yet</p>
            <p className="empty-note">
              Create a profile on the Profiles page, then select it here to feed
              the light.
            </p>
            <Link className="btn btn-primary btn-sm" to="/profiles">
              Go to profiles
            </Link>
          </div>
        ) : (
          <>
            <p className="select-hint">
              Toggle which profiles feed the light. Selected profiles are watched
              live; the choice persists.
            </p>
            <ul className="select-list">
              {allProfiles.map((p) => (
                <SelectableProfileRow key={p.id} profile={p} status={statusProfiles.find((s) => s.profile_id === p.id)} />
              ))}
            </ul>
          </>
        )}
      </section>
    </div>
  );
}

/** Drill-down — which profiles/endpoints are degraded and for how long. */
function DrillDown({
  light,
  degraded,
  now,
  byId,
}: {
  light: Light;
  degraded: ProfileStatus[];
  now: number;
  byId: Record<string, Profile>;
}) {
  return (
    <section className="card drilldown" aria-live="polite">
      <div className="card-head">
        <h3 className="section-title">
          <Icon name="pulse" size={18} /> Outage detail
        </h3>
      </div>
      {light === 'green' || degraded.length === 0 ? (
        <div className="empty-state empty-state-sm">
          <Icon name="check" size={26} />
          <p className="empty-title">Everything is up</p>
          <p className="empty-note">No active outages across your selected profiles.</p>
        </div>
      ) : (
        <ul className="drill-list">
          {degraded.map((p) => {
            const down = p.endpoints.filter((e) => e.status !== 'green');
            const color = byId[p.profile_id]?.color;
            return (
              <li key={p.profile_id} className="drill-profile" style={{ '--chip': color } as CSSProperties}>
                <div className="drill-profile-head">
                  <span className="drill-profile-name">
                    <span className="profile-row-dot" />
                    <Link to={`/profiles/${p.profile_id}`}>{p.name}</Link>
                  </span>
                  <SevDot light={p.severity} />
                </div>
                <ul className="drill-endpoints">
                  {down.map((e) => (
                    <li key={e.endpoint_id} className={`drill-endpoint drill-${e.status}`}>
                      <SevDot light={e.status} />
                      <span className="drill-endpoint-name">{e.name}</span>
                      <span className="drill-duration" title="Time since the outage started">
                        <Icon name="bolt" size={13} />
                        down {formatDuration(e.outage_started_at, now)}
                      </span>
                    </li>
                  ))}
                </ul>
                <Link className="drill-link" to={`/profiles/${p.profile_id}`}>
                  Open profile <Icon name="chevron" size={14} />
                </Link>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

/** A profile row with a select toggle, live severity dot, and degraded count. */
function SelectableProfileRow({ profile, status }: { profile: Profile; status?: ProfileStatus }) {
  const select = useSelectProfile();
  const severity = status?.severity ?? 'green';
  const degradedCount = (status?.endpoints ?? []).filter((e) => e.status !== 'green').length;

  return (
    <li
      className={`select-row ${profile.is_selected ? 'is-selected' : ''}`}
      style={{ '--chip': profile.color } as CSSProperties}
    >
      <button
        type="button"
        className={`select-toggle ${profile.is_selected ? 'on' : ''}`}
        onClick={() => select.mutate(profile.id)}
        disabled={select.isPending}
        aria-pressed={profile.is_selected}
        title={profile.is_selected ? 'Selected — watched by the light' : 'Select to watch'}
      >
        <Icon name="check" size={16} />
      </button>

      <Link to={`/profiles/${profile.id}`} className="select-row-main">
        <span className="profile-row-dot" />
        <span className="select-row-name">{profile.name}</span>
      </Link>

      <div className="select-row-status">
        {profile.is_selected ? (
          <>
            {degradedCount > 0 && (
              <span className="degraded-count">
                {degradedCount} {pluralize(degradedCount, 'endpoint')} down
              </span>
            )}
            <SevDot light={severity} />
          </>
        ) : (
          <span className="badge badge-muted">Not watched</span>
        )}
      </div>
    </li>
  );
}

/** A severity indicator that carries its meaning via title/aria, not color. */
function SevDot({ light }: { light: Light }) {
  return (
    <span
      className={`sev-dot sev-${light}`}
      role="img"
      aria-label={SEVERITY_LABEL[light]}
      title={SEVERITY_LABEL[light]}
    />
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
