/**
 * Drawer — a right-side slide-in panel for item configuration (altitude 3:
 * endpoint / notification / action editors). Accessible: role="dialog" +
 * aria-modal, Escape to close, backdrop click to dismiss, and focus moved to
 * the panel on open. Lanes B/C/D drop their config forms in as `children`.
 */
import { useEffect, useRef, type ReactNode } from 'react';
import Icon from './Icon';
import './Drawer.css';

export interface DrawerProps {
  open: boolean;
  title: string;
  onClose: () => void;
  children: ReactNode;
  /** Optional eyebrow above the title (e.g. the profile name). */
  eyebrow?: string;
}

export default function Drawer({ open, title, onClose, children, eyebrow }: DrawerProps) {
  const panelRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', onKey);
    // Move focus into the panel for keyboard users.
    panelRef.current?.focus();
    return () => document.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div className="drawer-root">
      <div className="drawer-scrim" onClick={onClose} aria-hidden="true" />
      <div
        className="drawer-panel"
        role="dialog"
        aria-modal="true"
        aria-label={title}
        tabIndex={-1}
        ref={panelRef}
      >
        <header className="drawer-head">
          <div>
            {eyebrow && <p className="drawer-eyebrow">{eyebrow}</p>}
            <h3 className="drawer-title">{title}</h3>
          </div>
          <button type="button" className="btn btn-icon btn-ghost" onClick={onClose} aria-label="Close panel">
            <Icon name="x" size={18} />
          </button>
        </header>
        <div className="drawer-body">{children}</div>
      </div>
    </div>
  );
}
