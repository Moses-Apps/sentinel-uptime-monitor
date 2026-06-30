/**
 * Toggle — an accessible on/off switch (role=switch, aria-checked, keyboard
 * operable as a native <button>). Used for endpoint/notification/action
 * enable state. The label is rendered alongside so it's not state-by-color.
 */
import './Toggle.css';

export interface ToggleProps {
  checked: boolean;
  onChange: (next: boolean) => void;
  label: string;
  /** Hide the visible label (still exposed to assistive tech). */
  hideLabel?: boolean;
  disabled?: boolean;
  busy?: boolean;
}

export default function Toggle({ checked, onChange, label, hideLabel, disabled, busy }: ToggleProps) {
  return (
    <span className={`toggle-wrap ${disabled || busy ? 'is-disabled' : ''}`}>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={hideLabel ? label : undefined}
        className={`toggle ${checked ? 'on' : ''}`}
        onClick={() => !disabled && !busy && onChange(!checked)}
        disabled={disabled || busy}
      >
        <span className="toggle-knob" />
      </button>
      {!hideLabel && (
        <span className="toggle-label">
          {label}: <strong>{checked ? 'On' : 'Off'}</strong>
        </span>
      )}
    </span>
  );
}
