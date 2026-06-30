/**
 * TrafficLight — the product's signature element (altitude 1). One round lamp
 * that aggregates the selected profiles' health: green (all up), amber (an
 * active outage < 5 min), red (an active outage >= 5 min). A soft radar ring
 * pulses while live. Pure presentation: the `light` value is computed
 * server-side by status.Aggregate.
 */
import type { Light } from '../api/client';
import './TrafficLight.css';

const LABEL: Record<Light, string> = {
  green: 'All systems operational',
  yellow: 'Degraded — active outage',
  red: 'Major outage',
};

export interface TrafficLightProps {
  light: Light;
  /** 'lg' for the Overview hero, 'sm' for the header pip. */
  size?: 'sm' | 'lg';
  /** Show the pulsing radar ring (live). */
  live?: boolean;
}

export default function TrafficLight({ light, size = 'lg', live = true }: TrafficLightProps) {
  return (
    <span
      className={`traffic-light traffic-light-${size} tl-${light} ${live ? 'tl-live' : ''}`}
      role="img"
      aria-label={LABEL[light]}
      title={LABEL[light]}
    >
      <span className="tl-ring" aria-hidden="true" />
      <span className="tl-lamp" aria-hidden="true">
        <span className="tl-gloss" />
      </span>
    </span>
  );
}

export { LABEL as trafficLightLabel };
