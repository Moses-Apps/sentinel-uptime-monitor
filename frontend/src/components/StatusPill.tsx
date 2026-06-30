/**
 * StatusPill — a per-endpoint health badge. Status is NEVER conveyed by color
 * alone: each state pairs a distinct icon SHAPE and a text LABEL with its hue,
 * so it reads for color-blind users and screen readers alike.
 */
import Icon, { type IconName } from './Icon';
import { stateLabel, type EndpointState } from '../lib/status';
import './StatusPill.css';

const ICONS: Record<EndpointState, IconName> = {
  up: 'check',
  down: 'x',
  disabled: 'lock',
  unknown: 'signal',
};

export default function StatusPill({ state, size = 'md' }: { state: EndpointState; size?: 'sm' | 'md' }) {
  const label = stateLabel(state);
  return (
    <span className={`status-pill status-pill-${state} status-pill-${size}`} role="status" aria-label={`Status: ${label}`}>
      <span className="status-pill-dot" aria-hidden="true">
        <Icon name={ICONS[state]} size={size === 'sm' ? 11 : 13} />
      </span>
      {label}
    </span>
  );
}
