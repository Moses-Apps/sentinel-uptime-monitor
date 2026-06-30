import { useState, type CSSProperties } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useAuth } from '../auth/useAuth';
import { useProfile, useSelectProfile, useDeleteProfile } from '../api/hooks';
import { getErrorMessage } from '../api/client';
import Drawer from '../components/Drawer';
import Icon, { type IconName } from '../components/Icon';
import './pages.css';

/**
 * Profile page — altitude 2 detail + altitude-3 entry points. Holds the
 * profile's endpoints, notification designs, and actions. Those lists are
 * Lane B/C/D territory: the foundation renders intentional empty states and
 * the Drawer scaffolding (the "Add" affordances) so the downstream lanes drop
 * their editors in without re-plumbing navigation.
 */
type DrawerKind = 'endpoint' | 'notification' | 'action' | null;

const SECTIONS: {
  kind: Exclude<DrawerKind, null>;
  icon: IconName;
  title: string;
  blurb: string;
  add: string;
  lane: string;
}[] = [
  {
    kind: 'endpoint',
    icon: 'globe',
    title: 'Endpoints',
    blurb: 'The URLs this profile watches — method, expected status, interval, and (for private endpoints) Keycloak credentials.',
    add: 'Add endpoint',
    lane: 'the monitoring engine',
  },
  {
    kind: 'notification',
    icon: 'bell',
    title: 'Notifications',
    blurb: 'Message designs fired when an endpoint goes down or recovers — email, webhook, or in-app.',
    add: 'Add notification',
    lane: 'the notifications lane',
  },
  {
    kind: 'action',
    icon: 'bolt',
    title: 'Actions',
    blurb: 'Admin-approved Moses Manager prompts triggered on an up/down transition.',
    add: 'Add action',
    lane: 'the actions lane',
  },
];

export default function ProfilePage() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const { phase } = useAuth();
  const authenticated = phase === 'authenticated';
  const { data: profile, isPending, isError, error } = useProfile(id, authenticated);
  const select = useSelectProfile();
  const del = useDeleteProfile();
  const [drawer, setDrawer] = useState<DrawerKind>(null);
  const [confirming, setConfirming] = useState(false);

  if (phase === 'loading' || isPending) {
    return (
      <div className="page">
        <BackLink />
        <p className="empty-note">Loading profile…</p>
      </div>
    );
  }

  if (!authenticated) {
    return (
      <div className="page">
        <BackLink />
        <div className="banner banner-warn">Sign in to view this profile.</div>
      </div>
    );
  }

  if (isError || !profile) {
    return (
      <div className="page">
        <BackLink />
        <div className="banner banner-error">{error ? getErrorMessage(error) : 'Profile not found.'}</div>
      </div>
    );
  }

  const activeSection = SECTIONS.find((s) => s.kind === drawer);

  return (
    <div className="page" style={{ '--chip': profile.color } as CSSProperties}>
      <BackLink />

      <section className="card profile-detail">
        <span className="profile-detail-dot" />
        <div className="profile-detail-main">
          <h2>{profile.name}</h2>
          <p className="page-intro">{profile.description || 'No description'}</p>
        </div>
        <div className="profile-detail-actions">
          <button
            type="button"
            className={`btn btn-sm ${profile.is_selected ? 'btn-primary' : 'btn-secondary'}`}
            onClick={() => select.mutate(profile.id)}
            disabled={select.isPending}
            aria-pressed={profile.is_selected}
          >
            <Icon name="check" size={16} /> {profile.is_selected ? 'Watching' : 'Watch'}
          </button>
          {confirming ? (
            <span className="confirm-inline">
              <button
                className="btn btn-danger btn-sm"
                onClick={() => del.mutate(profile.id, { onSuccess: () => navigate('/profiles') })}
                disabled={del.isPending}
              >
                {del.isPending ? 'Deleting…' : 'Confirm delete'}
              </button>
              <button className="btn btn-ghost btn-sm" onClick={() => setConfirming(false)}>
                Cancel
              </button>
            </span>
          ) : (
            <button className="btn btn-ghost btn-icon" onClick={() => setConfirming(true)} aria-label="Delete profile">
              <Icon name="trash" size={16} />
            </button>
          )}
        </div>
      </section>

      {SECTIONS.map((s) => (
        <section className="card" key={s.kind}>
          <div className="card-head">
            <h3 className="section-title">
              <Icon name={s.icon} size={18} /> {s.title}
            </h3>
            <button className="btn btn-secondary btn-sm" onClick={() => setDrawer(s.kind)}>
              <Icon name="plus" size={16} /> {s.add}
            </button>
          </div>
          <div className="empty-state empty-state-sm">
            <Icon name={s.icon} size={24} />
            <p className="empty-note">{s.blurb}</p>
            <p className="empty-hint">None yet — add the first one to get started.</p>
          </div>
        </section>
      ))}

      <Drawer
        open={drawer !== null}
        title={activeSection?.add ?? ''}
        eyebrow={profile.name}
        onClose={() => setDrawer(null)}
      >
        {activeSection && (
          <div className="drawer-placeholder">
            <span className="drawer-placeholder-icon">
              <Icon name={activeSection.icon} size={28} />
            </span>
            <p className="empty-title">{activeSection.title} editor</p>
            <p className="empty-note">
              The full {activeSection.title.toLowerCase()} configuration form is
              delivered by {activeSection.lane}. The route, drawer, and data
              contract are wired here so it drops in cleanly.
            </p>
            <button className="btn btn-ghost" onClick={() => setDrawer(null)}>
              Close
            </button>
          </div>
        )}
      </Drawer>
    </div>
  );
}

function BackLink() {
  return (
    <Link to="/profiles" className="back-link">
      <Icon name="chevron" size={16} style={{ transform: 'rotate(180deg)' }} /> All profiles
    </Link>
  );
}
