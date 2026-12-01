import { useState, type CSSProperties } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useAuth } from '../auth/useAuth';
import { useProfile, useSelectProfile, useDeleteProfile } from '../api/hooks';
import { getErrorMessage } from '../api/client';
import Drawer from '../components/Drawer';
import Icon from '../components/Icon';
import ProfileForm from '../components/profile/ProfileForm';
import EndpointsSection from '../components/profile/EndpointsSection';
import NotificationsSection from '../components/profile/NotificationsSection';
import ActionsSection from '../components/profile/ActionsSection';
import './pages.css';

/**
 * Profile page — altitude 2 detail + altitude-3 workspace. One rich page per
 * notification profile: a header (name, color, description, watch toggle,
 * edit/delete) over three live sections — Endpoints, Notifications, and the
 * admin-gated Actions — each owning its own CRUD against the documented API.
 */
export default function ProfilePage() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const { phase, me, signIn } = useAuth();
  const authenticated = phase === 'authenticated';
  const { data: profile, isPending, isError, error } = useProfile(id, authenticated);
  const select = useSelectProfile();
  const del = useDeleteProfile();
  const [editing, setEditing] = useState(false);
  const [confirming, setConfirming] = useState(false);

  if (phase === 'loading' || (authenticated && isPending)) {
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
        <div className="card">
          <div className="banner banner-warn" style={{ marginBottom: 'var(--spacing-4)' }}>
            Sign in to view this profile.
          </div>
          <button className="btn btn-primary" onClick={signIn}>Sign in with Moses</button>
        </div>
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

  const isAdmin = !!me?.is_app_admin;

  return (
    <div className="page" style={{ '--chip': profile.color } as CSSProperties}>
      <BackLink />
      {me && me.can_write === false && (
        <div className="banner banner-warn" role="note" style={{ marginBottom: 'var(--spacing-4)' }}>
          You can view monitors but not change them: adding or editing monitors, sign-in credentials and notification
          targets needs the <strong>{me.write_role || 'oidc-admin'}</strong> role for this app. A tenant admin grants it in
          Moses under the app&apos;s access settings (Roles).
        </div>
      )}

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
          <button className="btn btn-ghost btn-icon" onClick={() => setEditing(true)} aria-label="Edit profile">
            <Icon name="pencil" size={16} />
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
              <button className="btn btn-ghost btn-sm" onClick={() => setConfirming(false)}>Cancel</button>
            </span>
          ) : (
            <button className="btn btn-ghost btn-icon" onClick={() => setConfirming(true)} aria-label="Delete profile">
              <Icon name="trash" size={16} />
            </button>
          )}
        </div>
      </section>

      <EndpointsSection profileId={profile.id} profileName={profile.name} />
      <NotificationsSection profileId={profile.id} profileName={profile.name} />
      <ActionsSection profileId={profile.id} profileName={profile.name} isAdmin={isAdmin} />

      <Drawer open={editing} title="Edit profile" eyebrow={profile.name} onClose={() => setEditing(false)}>
        <ProfileForm profile={profile} onDone={() => setEditing(false)} />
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
