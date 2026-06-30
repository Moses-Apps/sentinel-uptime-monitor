import { useState, type CSSProperties, type FormEvent } from 'react';
import { useCreateProfile, useUpdateProfile } from '../../api/hooks';
import { getErrorMessage, type Profile } from '../../api/client';

/** The profile accent palette — shared by the create/edit form and swatches. */
export const SWATCHES = ['#38BDF8', '#34D399', '#FBBF24', '#F87171', '#8B7CFF', '#F472B6', '#22D3EE', '#A3E635'];

/**
 * Create/edit a notification profile. Extracted so both the Profiles list and
 * the per-profile header re-use one validated form (name required, optional
 * description + accent color) inside the accessible Drawer.
 */
export default function ProfileForm({ profile, onDone }: { profile?: Profile; onDone: () => void }) {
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
