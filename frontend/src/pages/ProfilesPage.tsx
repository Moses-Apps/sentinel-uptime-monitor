import { useState, type CSSProperties, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '../auth/useAuth';
import {
  useProfiles,
  useCreateProfile,
  useUpdateProfile,
  useDeleteProfile,
  useSelectProfile,
} from '../api/hooks';
import { getErrorMessage, type Profile } from '../api/client';
import Drawer from '../components/Drawer';
import Icon from '../components/Icon';
import './pages.css';

const SWATCHES = ['#38BDF8', '#34D399', '#FBBF24', '#F87171', '#8B7CFF', '#F472B6', '#22D3EE', '#A3E635'];

/**
 * Profiles — altitude 2. The full CRUD + select surface: create, rename,
 * recolor, delete, and select/deselect a profile. Create/edit run through an
 * accessible Drawer (the same altitude-3 pattern the per-profile item editors
 * use). Selecting a profile includes it in the Overview light.
 */
export default function ProfilesPage() {
  const { phase, signIn } = useAuth();
  const authenticated = phase === 'authenticated';
  const { data: profiles, isPending, isError, error } = useProfiles(authenticated);

  const [editing, setEditing] = useState<Profile | null>(null);
  const [creating, setCreating] = useState(false);

  if (phase === 'loading') {
    return (
      <div className="page">
        <h2>Profiles</h2>
        <p className="empty-note">Checking your session…</p>
      </div>
    );
  }

  if (!authenticated) {
    return (
      <div className="page">
        <h2>Profiles</h2>
        <div className="card">
          <div className="banner banner-warn" style={{ marginBottom: 'var(--spacing-4)' }}>
            Sign in to create and manage your notification profiles.
          </div>
          <button className="btn btn-primary" onClick={signIn}>
            Sign in with Moses
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h2>Profiles</h2>
          <p className="page-intro">
            A profile is a named container for endpoints, notification designs,
            and actions. Select the profiles you want the Overview light to watch.
          </p>
        </div>
        <button className="btn btn-primary" onClick={() => setCreating(true)}>
          <Icon name="plus" size={18} /> New profile
        </button>
      </div>

      {isError && <div className="banner banner-error">{getErrorMessage(error)}</div>}

      {isPending ? (
        <p className="empty-note">Loading profiles…</p>
      ) : (profiles ?? []).length === 0 ? (
        <div className="card">
          <div className="empty-state">
            <Icon name="layers" size={28} />
            <p className="empty-title">No profiles yet</p>
            <p className="empty-note">
              Create your first profile to start grouping endpoints. Give it a
              name and a color so it's easy to spot in the Overview.
            </p>
            <button className="btn btn-primary btn-sm" onClick={() => setCreating(true)}>
              <Icon name="plus" size={16} /> Create a profile
            </button>
          </div>
        </div>
      ) : (
        <ul className="profile-list">
          {(profiles ?? []).map((p) => (
            <ProfileRow key={p.id} profile={p} onEdit={() => setEditing(p)} />
          ))}
        </ul>
      )}

      <Drawer
        open={creating}
        title="New profile"
        eyebrow="Profiles"
        onClose={() => setCreating(false)}
      >
        <ProfileForm onDone={() => setCreating(false)} />
      </Drawer>

      <Drawer
        open={editing !== null}
        title="Edit profile"
        eyebrow={editing?.name}
        onClose={() => setEditing(null)}
      >
        {editing && <ProfileForm profile={editing} onDone={() => setEditing(null)} />}
      </Drawer>
    </div>
  );
}

function ProfileRow({ profile, onEdit }: { profile: Profile; onEdit: () => void }) {
  const select = useSelectProfile();
  const del = useDeleteProfile();
  const [confirming, setConfirming] = useState(false);

  return (
    <li className="profile-row" style={{ '--chip': profile.color } as CSSProperties}>
      <button
        type="button"
        className={`select-toggle ${profile.is_selected ? 'on' : ''}`}
        onClick={() => select.mutate(profile.id)}
        disabled={select.isPending}
        aria-pressed={profile.is_selected}
        title={profile.is_selected ? 'Selected — watched by the Overview light' : 'Select to watch'}
      >
        <Icon name="check" size={16} />
      </button>

      <Link to={`/profiles/${profile.id}`} className="profile-row-main">
        <span className="profile-row-dot" />
        <span className="profile-row-text">
          <span className="profile-row-name">{profile.name}</span>
          <span className="profile-row-desc">{profile.description || 'No description'}</span>
        </span>
      </Link>

      <div className="profile-row-actions">
        {profile.is_selected && <span className="badge badge-watching">Watching</span>}
        <button className="btn btn-ghost btn-icon" onClick={onEdit} aria-label={`Edit ${profile.name}`}>
          <Icon name="pencil" size={16} />
        </button>
        {confirming ? (
          <span className="confirm-inline">
            <button
              className="btn btn-danger btn-sm"
              onClick={() => del.mutate(profile.id)}
              disabled={del.isPending}
            >
              {del.isPending ? 'Deleting…' : 'Delete'}
            </button>
            <button className="btn btn-ghost btn-sm" onClick={() => setConfirming(false)}>
              Cancel
            </button>
          </span>
        ) : (
          <button
            className="btn btn-ghost btn-icon"
            onClick={() => setConfirming(true)}
            aria-label={`Delete ${profile.name}`}
          >
            <Icon name="trash" size={16} />
          </button>
        )}
      </div>
    </li>
  );
}

function ProfileForm({ profile, onDone }: { profile?: Profile; onDone: () => void }) {
  const create = useCreateProfile();
  const update = useUpdateProfile();
  const [name, setName] = useState(profile?.name ?? '');
  const [description, setDescription] = useState(profile?.description ?? '');
  const [color, setColor] = useState(profile?.color ?? SWATCHES[0]);

  const busy = create.isPending || update.isPending;
  const err = create.error || update.error;

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    const trimmed = name.trim();
    if (!trimmed) return;
    const input = { name: trimmed, description: description.trim(), color };
    if (profile) {
      update.mutate({ id: profile.id, input }, { onSuccess: onDone });
    } else {
      create.mutate(input, { onSuccess: onDone });
    }
  }

  return (
    <form className="form" onSubmit={onSubmit}>
      <label className="field">
        <span className="field-label">Name</span>
        <input
          type="text"
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="e.g. Production APIs"
          maxLength={120}
          autoFocus
          required
        />
      </label>

      <label className="field">
        <span className="field-label">Description</span>
        <textarea
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          placeholder="What this profile watches (optional)"
          rows={3}
          maxLength={500}
        />
      </label>

      <div className="field">
        <span className="field-label">Color</span>
        <div className="swatches" role="radiogroup" aria-label="Profile color">
          {SWATCHES.map((c) => (
            <button
              type="button"
              key={c}
              className={`swatch ${color === c ? 'on' : ''}`}
              style={{ '--chip': c } as CSSProperties}
              onClick={() => setColor(c)}
              role="radio"
              aria-checked={color === c}
              aria-label={`Color ${c}`}
            />
          ))}
        </div>
      </div>

      {err && <div className="banner banner-error">{getErrorMessage(err)}</div>}

      <div className="form-actions">
        <button type="button" className="btn btn-ghost" onClick={onDone}>
          Cancel
        </button>
        <button type="submit" className="btn btn-primary" disabled={!name.trim() || busy}>
          {busy ? 'Saving…' : profile ? 'Save changes' : 'Create profile'}
        </button>
      </div>
    </form>
  );
}
