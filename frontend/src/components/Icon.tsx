/**
 * Sentinel's bespoke icon set — one consistent system: 24×24 grid, 1.75
 * stroke, round caps/joins, currentColor. A small set that belongs to THIS
 * app (radar pulse, stacked profiles, endpoint globe, bell, bolt) rather than
 * a generic icon-font dump. Add to `paths` to extend; keep the same grid.
 */
import type { CSSProperties, ReactElement } from 'react';

export type IconName =
  | 'pulse'
  | 'layers'
  | 'globe'
  | 'bell'
  | 'bolt'
  | 'plus'
  | 'trash'
  | 'pencil'
  | 'check'
  | 'x'
  | 'chevron'
  | 'user'
  | 'signal'
  | 'lock'
  | 'send'
  | 'play'
  | 'shield'
  | 'rotate'
  | 'mail'
  | 'webhook'
  | 'code'
  | 'alert';

const paths: Record<IconName, ReactElement> = {
  // radar pulse — the app's monitoring signature
  pulse: <path d="M3 12h4l2.5-7 5 14L17 12h4" />,
  layers: (
    <>
      <path d="M12 3 3 8l9 5 9-5-9-5Z" />
      <path d="M3 13l9 5 9-5" />
    </>
  ),
  globe: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M3 12h18M12 3c2.5 2.5 2.5 15 0 18M12 3c-2.5 2.5-2.5 15 0 18" />
    </>
  ),
  bell: <path d="M6 9a6 6 0 1 1 12 0c0 5 2 6 2 6H4s2-1 2-6M10 21a2 2 0 0 0 4 0" />,
  bolt: <path d="M13 2 4 14h6l-1 8 9-12h-6l1-8Z" />,
  plus: <path d="M12 5v14M5 12h14" />,
  trash: <path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v6M14 11v6" />,
  pencil: <path d="M4 20h4L19 9a2.8 2.8 0 0 0-4-4L4 16v4Z" />,
  check: <path d="M4 12.5 9 17.5 20 6.5" />,
  x: <path d="M6 6l12 12M18 6 6 18" />,
  chevron: <path d="M9 6l6 6-6 6" />,
  user: (
    <>
      <circle cx="12" cy="8" r="4" />
      <path d="M4 21c0-4 4-6 8-6s8 2 8 6" />
    </>
  ),
  signal: <path d="M5 19v-3M10 19v-7M15 19v-11M20 19V4" />,
  lock: (
    <>
      <rect x="5" y="11" width="14" height="9" rx="2" />
      <path d="M8 11V8a4 4 0 0 1 8 0v3" />
    </>
  ),
  send: <path d="M21 3 10.5 13.5M21 3l-6.5 18-4-8-8-4L21 3Z" />,
  play: <path d="M7 4v16l13-8L7 4Z" />,
  shield: <path d="M12 3 5 6v6c0 4 3 7 7 9 4-2 7-5 7-9V6l-7-3Z" />,
  rotate: <path d="M3 12a9 9 0 1 0 3-6.7L3 8M3 3v5h5" />,
  mail: (
    <>
      <rect x="3" y="5" width="18" height="14" rx="2" />
      <path d="m3 7 9 6 9-6" />
    </>
  ),
  webhook: (
    <>
      <circle cx="7" cy="8" r="2.2" />
      <circle cx="17" cy="8" r="2.2" />
      <circle cx="12" cy="17" r="2.2" />
      <path d="M8.6 9.6 11 15M15.4 9.6 13 15M9.2 8h5.6" />
    </>
  ),
  code: <path d="M9 8 5 12l4 4M15 8l4 4-4 4" />,
  alert: <path d="M12 3 2 20h20L12 3ZM12 10v5M12 18h.01" />,
};

export interface IconProps {
  name: IconName;
  size?: number;
  className?: string;
  style?: CSSProperties;
  title?: string;
}

export default function Icon({ name, size = 20, className, style, title }: IconProps) {
  return (
    <svg
      className={className}
      style={style}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      role={title ? 'img' : undefined}
      aria-hidden={title ? undefined : true}
      aria-label={title}
    >
      {title ? <title>{title}</title> : null}
      {paths[name]}
    </svg>
  );
}
