/**
 * Sparkline — a compact latency trend for an endpoint, drawn from the recent
 * check series. Pure SVG (no chart dep), currentColor-driven so it inherits
 * the surrounding status hue. Accessible: an aria-label summarizes the trend
 * for screen readers instead of relying on the visual line.
 */
import './Sparkline.css';

export interface SparklineProps {
  values: number[];
  width?: number;
  height?: number;
  /** Extra context for the aria-label (e.g. "Checkout API latency"). */
  label?: string;
}

export default function Sparkline({ values, width = 96, height = 28, label }: SparklineProps) {
  if (values.length === 0) {
    return <span className="sparkline-empty" aria-label={`${label ? label + ': ' : ''}no latency samples yet`}>—</span>;
  }

  const max = Math.max(...values);
  const min = Math.min(...values);
  const range = max - min || 1;
  const pad = 2;
  const stepX = values.length > 1 ? (width - pad * 2) / (values.length - 1) : 0;

  const points = values.map((v, i) => {
    const x = pad + i * stepX;
    // Invert Y so higher latency sits higher on the chart.
    const y = height - pad - ((v - min) / range) * (height - pad * 2);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });

  const last = values[values.length - 1];
  const lastX = pad + (values.length - 1) * stepX;
  const lastY = height - pad - ((last - min) / range) * (height - pad * 2);

  const area = `${pad},${height - pad} ${points.join(' ')} ${lastX.toFixed(1)},${height - pad}`;
  const summary = `${label ? label + ': ' : ''}latency ${last}ms, ${values.length} samples, range ${min}–${max}ms`;

  return (
    <svg
      className="sparkline"
      width={width}
      height={height}
      viewBox={`0 0 ${width} ${height}`}
      role="img"
      aria-label={summary}
      preserveAspectRatio="none"
    >
      <polygon className="sparkline-area" points={area} />
      <polyline className="sparkline-line" points={points.join(' ')} fill="none" />
      <circle className="sparkline-head" cx={lastX} cy={lastY} r={2.2} />
    </svg>
  );
}
