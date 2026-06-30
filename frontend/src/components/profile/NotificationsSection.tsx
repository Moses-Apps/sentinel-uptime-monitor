import { useState } from 'react';
import {
  useNotifications,
  useDeleteNotification,
  useUpdateNotification,
  useTestNotification,
} from '../../api/hooks';
import { getErrorMessage, isNotImplemented, type NotificationDesign } from '../../api/client';
import Drawer from '../Drawer';
import Icon, { type IconName } from '../Icon';
import Toggle from '../Toggle';
import NotificationForm from './NotificationForm';

const CHANNEL_META: Record<NotificationDesign['channel'], { label: string; icon: IconName }> = {
  in_app: { label: 'In-app', icon: 'bell' },
  email: { label: 'Email', icon: 'mail' },
  webhook: { label: 'Webhook', icon: 'webhook' },
};

const TRIGGER_LABEL: Record<NotificationDesign['trigger_on'], string> = {
  down: 'on down',
  up: 'on recovery',
  both: 'on any change',
};

/**
 * Notifications section — lists the profile's notification designs with their
 * channel, trigger, and enable state, plus a test-send. Create/edit run the
 * full DESIGNER in the Drawer.
 */
export default function NotificationsSection({ profileId, profileName }: { profileId: string; profileName: string }) {
  const { data, isPending, isError, error } = useNotifications(profileId, true);
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<NotificationDesign | null>(null);

  const designs = data ?? [];

  return (
    <section className="card" aria-labelledby="sec-notifications">
      <div className="card-head">
        <h3 className="section-title" id="sec-notifications">
          <Icon name="bell" size={18} /> Notifications
          {designs.length > 0 && <span className="count-badge">{designs.length}</span>}
        </h3>
        <button className="btn btn-secondary btn-sm" onClick={() => setCreating(true)}>
          <Icon name="plus" size={16} /> Add notification
        </button>
      </div>

      {isError && !isNotImplemented(error) && <div className="banner banner-error">{getErrorMessage(error)}</div>}

      {isPending ? (
        <p className="empty-note">Loading notifications…</p>
      ) : designs.length === 0 ? (
        <div className="empty-state empty-state-sm">
          <Icon name="bell" size={24} />
          <p className="empty-note">Design the messages fired when an endpoint goes down or recovers — email, webhook, or in-app, with a live-previewed template.</p>
          <button className="btn btn-secondary btn-sm" onClick={() => setCreating(true)}>
            <Icon name="plus" size={16} /> Design the first notification
          </button>
        </div>
      ) : (
        <ul className="config-list">
          {designs.map((d) => (
            <NotificationRow key={d.id} design={d} profileId={profileId} onEdit={() => setEditing(d)} />
          ))}
        </ul>
      )}

      <Drawer open={creating} title="Design notification" eyebrow={profileName} onClose={() => setCreating(false)}>
        <NotificationForm profileId={profileId} profileName={profileName} onDone={() => setCreating(false)} />
      </Drawer>
      <Drawer open={editing !== null} title="Edit notification" eyebrow={editing?.name} onClose={() => setEditing(null)}>
        {editing && <NotificationForm profileId={profileId} profileName={profileName} design={editing} onDone={() => setEditing(null)} />}
      </Drawer>
    </section>
  );
}

function NotificationRow({ design, profileId, onEdit }: { design: NotificationDesign; profileId: string; onEdit: () => void }) {
  const update = useUpdateNotification(profileId);
  const del = useDeleteNotification(profileId);
  const test = useTestNotification();
  const [confirming, setConfirming] = useState(false);
  const meta = CHANNEL_META[design.channel];

  function toggleEnabled(next: boolean) {
    update.mutate({
      id: design.id,
      input: {
        name: design.name,
        channel: design.channel,
        subject_template: design.subject_template,
        body_template: design.body_template,
        trigger_on: design.trigger_on,
        target: design.target,
        is_enabled: next,
      },
    });
  }

  return (
    <li className="config-row">
      <div className="config-row-main">
        <span className="config-icon"><Icon name={meta.icon} size={16} /></span>
        <div className="config-text">
          <span className="config-name">{design.name}</span>
          <span className="config-sub">
            <span className="tag">{meta.label}</span>
            <span>fires {TRIGGER_LABEL[design.trigger_on]}</span>
          </span>
        </div>
      </div>

      <div className="config-row-actions">
        <Toggle checked={design.is_enabled} onChange={toggleEnabled} label={`Enable ${design.name}`} hideLabel busy={update.isPending} />
        <button className="btn btn-ghost btn-sm" onClick={() => test.mutate(design.id)} disabled={test.isPending} title="Send a one-off test">
          <Icon name="send" size={14} /> {test.isPending ? 'Sending…' : 'Test'}
        </button>
        <button className="btn btn-ghost btn-icon" onClick={onEdit} aria-label={`Edit ${design.name}`}>
          <Icon name="pencil" size={15} />
        </button>
        {confirming ? (
          <span className="confirm-inline">
            <button className="btn btn-danger btn-sm" onClick={() => del.mutate(design.id)} disabled={del.isPending}>
              {del.isPending ? 'Deleting…' : 'Delete'}
            </button>
            <button className="btn btn-ghost btn-sm" onClick={() => setConfirming(false)}>Cancel</button>
          </span>
        ) : (
          <button className="btn btn-ghost btn-icon" onClick={() => setConfirming(true)} aria-label={`Delete ${design.name}`}>
            <Icon name="trash" size={15} />
          </button>
        )}
      </div>

      {test.isSuccess && <p className="config-note ok"><Icon name="check" size={13} /> {test.data?.detail ?? 'Test dispatched.'}</p>}
      {test.isError && (
        <p className="config-note">
          {isNotImplemented(test.error) ? 'Test-send arrives with the dispatcher (Lane C).' : getErrorMessage(test.error)}
        </p>
      )}
    </li>
  );
}
