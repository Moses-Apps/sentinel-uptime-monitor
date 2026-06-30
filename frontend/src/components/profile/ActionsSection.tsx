import { useState } from 'react';
import {
  useActions,
  useDeleteAction,
  useUpdateAction,
  useApproveAction,
} from '../../api/hooks';
import { getErrorMessage, isNotImplemented, type PlatformAction } from '../../api/client';
import Drawer from '../Drawer';
import Icon from '../Icon';
import Toggle from '../Toggle';
import ActionForm from './ActionForm';

const TRIGGER_LABEL: Record<PlatformAction['trigger_on'], string> = {
  down: 'on down',
  up: 'on recovery',
};

/**
 * Actions section — ADMIN-gated platform automations ('start chat'). Approval
 * state is shown prominently on every row. Admins get create/edit/delete and an
 * Approve/Unapprove control; non-admins see a read-only list with a clear
 * "requires admin approval" notice. The admin gate is enforced server-side too.
 */
export default function ActionsSection({
  profileId,
  profileName,
  isAdmin,
}: {
  profileId: string;
  profileName: string;
  isAdmin: boolean;
}) {
  const { data, isPending, isError, error } = useActions(profileId, true);
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<PlatformAction | null>(null);

  const actions = data ?? [];

  return (
    <section className="card" aria-labelledby="sec-actions">
      <div className="card-head">
        <h3 className="section-title" id="sec-actions">
          <Icon name="bolt" size={18} /> Actions
          <span className={`admin-tag ${isAdmin ? 'is-admin' : ''}`}>
            <Icon name="shield" size={12} /> {isAdmin ? 'Admin' : 'Admin-gated'}
          </span>
          {actions.length > 0 && <span className="count-badge">{actions.length}</span>}
        </h3>
        {isAdmin && (
          <button className="btn btn-secondary btn-sm" onClick={() => setCreating(true)}>
            <Icon name="plus" size={16} /> Add action
          </button>
        )}
      </div>

      {!isAdmin && (
        <div className="banner banner-info" style={{ marginBottom: 'var(--spacing-4)' }}>
          <Icon name="lock" size={14} /> Platform actions are managed by app admins. You can review what’s configured, but creating, editing, and approving require the <code>oidc-admin</code> role.
        </div>
      )}

      {isError && !isNotImplemented(error) && <div className="banner banner-error">{getErrorMessage(error)}</div>}

      {isPending ? (
        <p className="empty-note">Loading actions…</p>
      ) : actions.length === 0 ? (
        <div className="empty-state empty-state-sm">
          <Icon name="bolt" size={24} />
          <p className="empty-note">Admin-approved Moses Manager prompts triggered on an up/down transition — e.g. open an incident chat when an endpoint goes down.</p>
          {isAdmin && (
            <button className="btn btn-secondary btn-sm" onClick={() => setCreating(true)}>
              <Icon name="plus" size={16} /> Create the first action
            </button>
          )}
        </div>
      ) : (
        <ul className="config-list">
          {actions.map((a) => (
            <ActionRow key={a.id} action={a} profileId={profileId} isAdmin={isAdmin} onEdit={() => setEditing(a)} />
          ))}
        </ul>
      )}

      <Drawer open={creating} title="Create action" eyebrow={profileName} onClose={() => setCreating(false)}>
        <ActionForm profileId={profileId} onDone={() => setCreating(false)} />
      </Drawer>
      <Drawer open={editing !== null} title="Edit action" eyebrow={editing?.name} onClose={() => setEditing(null)}>
        {editing && <ActionForm profileId={profileId} action={editing} onDone={() => setEditing(null)} />}
      </Drawer>
    </section>
  );
}

function ActionRow({
  action,
  profileId,
  isAdmin,
  onEdit,
}: {
  action: PlatformAction;
  profileId: string;
  isAdmin: boolean;
  onEdit: () => void;
}) {
  const update = useUpdateAction(profileId);
  const del = useDeleteAction(profileId);
  const approve = useApproveAction(profileId);
  const [confirming, setConfirming] = useState(false);

  function toggleEnabled(next: boolean) {
    update.mutate({
      id: action.id,
      input: {
        name: action.name,
        action_type: action.action_type,
        prompt_template: action.prompt_template,
        trigger_on: action.trigger_on,
        is_enabled: next,
      },
    });
  }

  return (
    <li className={`config-row action-row ${action.is_admin_approved ? '' : 'is-unapproved'}`}>
      <div className="config-row-main">
        <span className="config-icon"><Icon name="bolt" size={16} /></span>
        <div className="config-text">
          <span className="config-name">{action.name}</span>
          <span className="config-sub">
            <span className="tag">start chat</span>
            <span>fires {TRIGGER_LABEL[action.trigger_on]}</span>
          </span>
        </div>
      </div>

      <div className="action-approval">
        {action.is_admin_approved ? (
          <span className="approval-badge approved" title={action.approved_by ? `Approved by ${action.approved_by}` : 'Approved'}>
            <Icon name="check" size={13} /> Approved
          </span>
        ) : (
          <span className="approval-badge pending">
            <Icon name="alert" size={13} /> Requires admin approval
          </span>
        )}
      </div>

      <div className="config-row-actions">
        {isAdmin ? (
          <>
            <Toggle checked={action.is_enabled} onChange={toggleEnabled} label={`Enable ${action.name}`} hideLabel busy={update.isPending} />
            <button
              className={`btn btn-sm ${action.is_admin_approved ? 'btn-danger' : 'btn-primary'}`}
              onClick={() => approve.mutate({ id: action.id, approve: !action.is_admin_approved })}
              disabled={approve.isPending}
            >
              <Icon name={action.is_admin_approved ? 'x' : 'shield'} size={14} />
              {approve.isPending ? '…' : action.is_admin_approved ? 'Unapprove' : 'Approve'}
            </button>
            <button className="btn btn-ghost btn-icon" onClick={onEdit} aria-label={`Edit ${action.name}`}>
              <Icon name="pencil" size={15} />
            </button>
            {confirming ? (
              <span className="confirm-inline">
                <button className="btn btn-danger btn-sm" onClick={() => del.mutate(action.id)} disabled={del.isPending}>
                  {del.isPending ? 'Deleting…' : 'Delete'}
                </button>
                <button className="btn btn-ghost btn-sm" onClick={() => setConfirming(false)}>Cancel</button>
              </span>
            ) : (
              <button className="btn btn-ghost btn-icon" onClick={() => setConfirming(true)} aria-label={`Delete ${action.name}`}>
                <Icon name="trash" size={15} />
              </button>
            )}
          </>
        ) : (
          <span className="config-sub readonly-note"><Icon name="lock" size={13} /> Read-only</span>
        )}
      </div>

      {approve.isError && (
        <p className="config-note">
          {isNotImplemented(approve.error) ? 'Approval arrives with Lane D.' : getErrorMessage(approve.error)}
        </p>
      )}
    </li>
  );
}
