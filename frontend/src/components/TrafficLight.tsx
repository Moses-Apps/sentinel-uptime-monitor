/**
 * TrafficLight — the product's signature element (altitude 1). One round lamp
 * that aggregates the selected profiles' health: green (all up), amber (an
 * active outage < 5 min), red (an active outage >= 5 min). A soft radar ring
 * pulses while live; a degraded lamp breathes to draw the eye. The state is
 * ALSO carried by a glyph (check / alert / cross) and the aria-label, so it
 * never reads by color alone. Pure presentation: the `light` value is computed
 * server-side by status.Aggregate.
 */
import type { Light } from '../api/client';
import Icon, { type IconName } from './Icon';
import './TrafficLight.css';

const LABEL: Record<Light, string> = {
  green: 'All systems operational',
  yellow: 'Degraded — active outage',
  red: 'Major outage',
};

// Distinct glyph SHAPE per state so the light is legible without color.
const GLYPH: Record<Light, IconName> = {
  green: 'check',
  yellow: 'alert',
  red: 'x',
};

export interface TrafficLightProps {
  light: Light;
  /** 'lg' for the Overview hero, 'sm' for the header pip. */
  size?: 'sm' | 'lg';
  /** Show the pulsing radar ring (live). */
  live?: boolean;
  /** Render as a button that toggles the drill-down. */
  onClick?: () => void;
  /** Reflected to aria-expanded when interactive. */
  expanded?: boolean;
}

export default function TrafficLight({ light, size = 'lg', live = true, onClick, expanded }: TrafficLightProps) {
  const degraded = light !== 'green';
  const showGlyph = size === 'lg';
  const className = `traffic-light traffic-light-${size} tl-${light} ${live ? 'tl-live' : ''} ${
    degraded ? 'tl-degraded' : ''
  } ${onClick ? 'tl-interactive' : ''}`;

  const body = (
    <>
      <span className="tl-ring" aria-hidden="true" />
      <span className="tl-ring tl-ring-2" aria-hidden="true" />
      <span className="tl-lamp" aria-hidden="true">
        <span className="tl-gloss" />
        {showGlyph && (
          <span className="tl-glyph">
            <Icon name={GLYPH[light]} size={44} />
          </span>
        )}
      </span>
    </>
  );

  if (onClick) {
    return (
      <button
        type="button"
        className={className}
        onClick={onClick}
        aria-expanded={expanded}
        aria-label={`${LABEL[light]}. Show details`}
        title={LABEL[light]}
      >
        {body}
      </button>
    );
  }

  return (
    <span className={className} role="img" aria-label={LABEL[light]} title={LABEL[light]}>
      {body}
    </span>
  );
}

export { LABEL as trafficLightLabel };
