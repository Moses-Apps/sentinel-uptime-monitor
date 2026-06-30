import { useState } from 'react';
import {
  useEndpoints,
  useChecks,
  useDeleteEndpoint,
  useUpdateEndpoint,
  useCheckEndpointNow,
} from '../../api/hooks';
import { getErrorMessage, isNotImplemented, type Endpoint } from '../../api/client';
import { deriveHealth, timeAgo } from '../../lib/status';
import Drawer from '../Drawer';
import Icon from '../Icon';
import StatusPill from '../StatusPill';
import Sparkline from '../Sparkline';
import Toggle from '../Toggle';
import EndpointForm from './EndpointForm';

/**
 * Endpoints section of the profile page. Lists the profile's monitored
 * endpoints with a live status pill + latency sparkline (derived from the
 * /checks series), an enable toggle, a manual "check now", and edit/delete.
 * Create/edit happen in the shared accessible Drawer.
 */
export default function EndpointsSection({ profileId, profileName }: { profileId: string; profileName: string }) {
  const { data, isPending, isError, error } = useEndpoints(profileId, true);
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<Endpoint | null>(null);

  const endpoints = data ?? [];

  return (
    <section className="card" aria-labelledby="sec-endpoints">
      <div className="card-head">
        <h3 className="section-title" id="sec-endpoints">
          <Icon name="globe" size={18} /> Endpoints
          {endpoints.length > 0 && <span className="count-badge">{endpoints.length}</span>}
        </h3>
        <button className="btn btn-secondary btn-sm" onClick={() => setCreating(true)}>
          <Icon name="plus" size={16} /> Add endpoint
        </button>
      </div>

      {isError && !isNotImplemented(error) && <div className="banner banner-error">{getErrorMessage(error)}</div>}

      {isPending ? (
        <p className="empty-note">Loading endpoints…</p>
      ) : endpoints.length === 0 ? (
        <div className="empty-state empty-state-sm">
          <Icon name="globe" size={24} />
          <p className="empty-note">The URLs this profile watches — method, expected status, interval, and (for private endpoints) Keycloak credentials.</p>
          <button className="btn btn-secondary btn-sm" onClick={() => setCreating(true)}>
            <Icon name="plus" size={16} /> Add the first endpoint
          </button>
        </div>
      ) : (
        <ul className="ep-list">
          {endpoints.map((ep) => (
            <EndpointRow key={ep.id} endpoint={ep} profileId={profileId} onEdit={() => setEditing(ep)} />
          ))}
        </ul>
      )}

      <Drawer open={creating} title="Add endpoint" eyebrow={profileName} onClose={() => setCreating(false)}>
        <EndpointForm profileId={profileId} onDone={() => setCreating(false)} />
      </Drawer>
      <Drawer open={editing !== null} title="Edit endpoint" eyebrow={editing?.name} onClose={() => setEditing(null)}>
        {editing && <EndpointForm profileId={profileId} endpoint={editing} onDone={() => setEditing(null)} />}
      </Drawer>
    </section>
  );
}

function EndpointRow({ endpoint, profileId, onEdit }: { endpoint: Endpoint; profileId: string; onEdit: () => void }) {
  const { data: checks } = useChecks(endpoint.id, endpoint.is_enabled);
  const update = useUpdateEndpoint(profileId);
  const del = useDeleteEndpoint(profileId);
  const checkNow = useCheckEndpointNow(profileId);
  const [confirming, setConfirming] = useState(false);

  const health = deriveHealth(endpoint, checks ?? []);

  function toggleEnabled(next: boolean) {
    update.mutate({
      id: endpoint.id,
      input: {
        name: endpoint.name,
        kind: endpoint.kind,
        url: endpoint.url,
        method: endpoint.method,
        expected_status_codes: endpoint.expected_status_codes,
        expected_body_regex: endpoint.expected_body_regex,
        interval_seconds: endpoint.interval_seconds,
        timeout_seconds: endpoint.timeout_seconds,
        request_headers: endpoint.request_headers,
        is_enabled: next,
      },
    });
  }

  return (
    <li className="ep-row">
      <div className="ep-row-head">
        <div className="ep-id">
          <span className="ep-name">
            {endpoint.kind === 'private' && <Icon name="lock" size={14} title="Private endpoint" />}
            {endpoint.name}
          </span>
          <code className="ep-url" title={endpoint.url}>
            <span className="ep-method">{endpoint.method}</span> {endpoint.url}
          </code>
        </div>
        <StatusPill state={health.state} />
      </div>

      <div className="ep-row-meta">
        <span className="ep-spark" style={{ color: health.state === 'down' ? 'var(--status-down)' : health.state === 'up' ? 'var(--status-up)' : 'var(--color-text-tertiary)' }}>
          <Sparkline values={health.latencies} label={`${endpoint.name} latency`} />
        </span>
        <span className="ep-facts">
          {health.last?.latency_ms != null && <span><Icon name="signal" size={13} /> {health.last.latency_ms}ms</span>}
          <span>every {endpoint.interval_seconds}s</span>
          {health.last ? <span>checked {timeAgo(health.last.checked_at)}</span> : <span>not yet checked</span>}
        </span>
      </div>

      {health.state === 'down' && health.last?.error && (
        <p className="ep-error"><Icon name="alert" size={13} /> {health.last.error}</p>
      )}

      <div className="ep-row-actions">
        <Toggle checked={endpoint.is_enabled} onChange={toggleEnabled} label={`Monitoring ${endpoint.name}`} hideLabel busy={update.isPending} />
        <button className="btn btn-ghost btn-sm" onClick={() => checkNow.mutate(endpoint.id)} disabled={checkNow.isPending || !endpoint.is_enabled} title="Run a probe now">
          <Icon name="play" size={14} /> {checkNow.isPending ? 'Checking…' : 'Check now'}
        </button>
        <button className="btn btn-ghost btn-icon" onClick={onEdit} aria-label={`Edit ${endpoint.name}`}>
          <Icon name="pencil" size={15} />
        </button>
        {confirming ? (
          <span className="confirm-inline">
            <button className="btn btn-danger btn-sm" onClick={() => del.mutate(endpoint.id)} disabled={del.isPending}>
              {del.isPending ? 'Deleting…' : 'Delete'}
            </button>
            <button className="btn btn-ghost btn-sm" onClick={() => setConfirming(false)}>Cancel</button>
          </span>
        ) : (
          <button className="btn btn-ghost btn-icon" onClick={() => setConfirming(true)} aria-label={`Delete ${endpoint.name}`}>
            <Icon name="trash" size={15} />
          </button>
        )}
      </div>

      {checkNow.isError && (
        <p className="ep-error">
          {isNotImplemented(checkNow.error)
            ? 'On-demand checks arrive with the monitoring engine (Lane B).'
            : getErrorMessage(checkNow.error)}
        </p>
      )}
    </li>
  );
}
