import { useRef, useState, type FormEvent } from 'react';
import { useCreateNotification, useUpdateNotification, useNotificationPreview } from '../../api/hooks';
import {
  getErrorMessage,
  isNotImplemented,
  type NotificationChannel,
  type NotificationDesign,
  type NotificationInput,
  type NotificationTrigger,
} from '../../api/client';
import { TEMPLATE_VARS, insertToken, renderTemplate, sampleContext } from '../../lib/template';
import { useDebounced } from '../../lib/useDebounced';
import Icon, { type IconName } from '../Icon';
import Toggle from '../Toggle';

const CHANNELS: { value: NotificationChannel; label: string; icon: IconName; hint: string }[] = [
  { value: 'in_app', label: 'In-app', icon: 'bell', hint: 'Shows in the Sentinel notification feed.' },
  { value: 'email', label: 'Email', icon: 'mail', hint: 'Delivered to the target email address.' },
  { value: 'webhook', label: 'Webhook', icon: 'webhook', hint: 'POSTs the rendered payload to a URL.' },
];

const TRIGGERS: { value: NotificationTrigger; label: string }[] = [
  { value: 'down', label: 'On down' },
  { value: 'up', label: 'On recovery' },
  { value: 'both', label: 'On any change' },
];

/**
 * The custom notification DESIGNER. Channel picker, subject/body template
 * editors with one-click variable insertion, a trigger selector, an enable
 * toggle, and a LIVE PREVIEW. The preview prefers the C1 server render and
 * falls back to an instant local render so it is always accurate and never
 * blocks on a stubbed route.
 */
export default function NotificationForm({
  profileId,
  profileName,
  design,
  onDone,
}: {
  profileId: string;
  profileName: string;
  design?: NotificationDesign;
  onDone: () => void;
}) {
  const create = useCreateNotification(profileId);
  const update = useUpdateNotification(profileId);
  const editing = !!design;

  const [name, setName] = useState(design?.name ?? '');
  const [channel, setChannel] = useState<NotificationChannel>(design?.channel ?? 'in_app');
  const [subject, setSubject] = useState(design?.subject_template ?? '{{profile_name}} — {{endpoint_name}} is {{status}}');
  const [body, setBody] = useState(
    design?.body_template ??
      '{{endpoint_name}} ({{endpoint_url}}) went {{status}} at {{checked_at}}.\nOutage duration: {{outage_duration}}.',
  );
  const [trigger, setTrigger] = useState<NotificationTrigger>(design?.trigger_on ?? 'both');
  const [enabled, setEnabled] = useState(design?.is_enabled ?? true);
  const [target, setTarget] = useState(() => {
    const t = design?.target ?? {};
    if (typeof t.email === 'string') return t.email;
    if (typeof t.url === 'string') return t.url;
    return '';
  });

  const subjectRef = useRef<HTMLInputElement>(null);
  const bodyRef = useRef<HTMLTextAreaElement>(null);
  const [activeField, setActiveField] = useState<'subject' | 'body'>('body');

  const busy = create.isPending || update.isPending;
  const err = create.error || update.error;

  // Live preview: local render is instant + always accurate to the documented
  // variable set; the server preview (debounced) overlays it when available.
  const previewVars = profileName ? { profile_name: profileName } : undefined;
  const ctx = sampleContext(previewVars ?? {});
  const localSubject = renderTemplate(subject, ctx);
  const localBody = renderTemplate(body, ctx);
  const debounced = useDebounced({ channel, subject_template: subject, body_template: body, vars: previewVars });
  const preview = useNotificationPreview(profileId, debounced, !!(subject || body));
  const usingServer = preview.isSuccess && !!preview.data;
  const shownSubject = usingServer ? preview.data!.subject : localSubject;
  const shownBody = usingServer ? preview.data!.body : localBody;

  function insertVar(token: string) {
    if (activeField === 'subject') {
      const el = subjectRef.current;
      const start = el?.selectionStart ?? subject.length;
      const end = el?.selectionEnd ?? subject.length;
      const next = insertToken(subject, token, start, end);
      setSubject(next.text);
      requestAnimationFrame(() => {
        el?.focus();
        el?.setSelectionRange(next.caret, next.caret);
      });
    } else {
      const el = bodyRef.current;
      const start = el?.selectionStart ?? body.length;
      const end = el?.selectionEnd ?? body.length;
      const next = insertToken(body, token, start, end);
      setBody(next.text);
      requestAnimationFrame(() => {
        el?.focus();
        el?.setSelectionRange(next.caret, next.caret);
      });
    }
  }

  const targetLabel = channel === 'email' ? 'Recipient email' : channel === 'webhook' ? 'Webhook URL' : '';
  const targetNeeded = channel !== 'in_app';
  const canSubmit = !!name.trim() && !!body.trim() && (!targetNeeded || !!target.trim());

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (!canSubmit) return;
    const targetObj: Record<string, unknown> =
      channel === 'email' ? { email: target.trim() } : channel === 'webhook' ? { url: target.trim() } : {};
    const input: NotificationInput = {
      name: name.trim(),
      channel,
      subject_template: subject,
      body_template: body,
      trigger_on: trigger,
      target: targetObj,
      is_enabled: enabled,
    };
    const opts = { onSuccess: onDone };
    if (design) update.mutate({ id: design.id, input }, opts);
    else create.mutate(input, opts);
  }

  return (
    <form className="form notif-designer" onSubmit={onSubmit}>
      <label className="field">
        <span className="field-label">Name</span>
        <input type="text" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Pager email" maxLength={120} autoFocus required />
      </label>

      <div className="field">
        <span className="field-label">Channel</span>
        <div className="segmented" role="radiogroup" aria-label="Notification channel">
          {CHANNELS.map((c) => (
            <button type="button" key={c.value} role="radio" aria-checked={channel === c.value} className={`segmented-btn ${channel === c.value ? 'on' : ''}`} onClick={() => setChannel(c.value)}>
              <Icon name={c.icon} size={15} /> {c.label}
            </button>
          ))}
        </div>
        <p className="field-hint">{CHANNELS.find((c) => c.value === channel)?.hint}</p>
      </div>

      {targetNeeded && (
        <label className="field">
          <span className="field-label">{targetLabel}</span>
          <input
            type={channel === 'email' ? 'email' : 'url'}
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder={channel === 'email' ? 'oncall@example.com' : 'https://hooks.example.com/sentinel'}
            required
          />
        </label>
      )}

      <div className="field">
        <span className="field-label">Insert variable</span>
        <div className="var-chips">
          {TEMPLATE_VARS.map((v) => (
            <button type="button" key={v.token} className="var-chip" onClick={() => insertVar(v.token)} title={`Insert ${v.label}`}>
              <Icon name="code" size={12} /> {v.label}
            </button>
          ))}
        </div>
        <p className="field-hint">Inserts into the {activeField === 'subject' ? 'subject' : 'body'} at the cursor.</p>
      </div>

      <label className="field">
        <span className="field-label">Subject template</span>
        <input ref={subjectRef} type="text" value={subject} onChange={(e) => setSubject(e.target.value)} onFocus={() => setActiveField('subject')} placeholder="Subject line with {{variables}}" />
      </label>

      <label className="field">
        <span className="field-label">Body template</span>
        <textarea ref={bodyRef} value={body} onChange={(e) => setBody(e.target.value)} onFocus={() => setActiveField('body')} rows={5} placeholder="Message body with {{variables}}" required />
      </label>

      <div className="field">
        <span className="field-label">
          Live preview
          <span className={`preview-source ${usingServer ? 'is-server' : ''}`}>{usingServer ? 'server render' : 'local sample render'}</span>
        </span>
        <div className="notif-preview" aria-live="polite">
          {channel !== 'webhook' && shownSubject.trim() && <p className="notif-preview-subject">{shownSubject}</p>}
          <p className="notif-preview-body">{shownBody || <span className="empty-note">Body preview appears here…</span>}</p>
        </div>
        {preview.isError && !isNotImplemented(preview.error) && (
          <p className="field-hint">Server preview unavailable — showing a local render with sample data.</p>
        )}
      </div>

      <div className="field-row field-row-between">
        <label className="field field-grow">
          <span className="field-label">Trigger on</span>
          <select value={trigger} onChange={(e) => setTrigger(e.target.value as NotificationTrigger)}>
            {TRIGGERS.map((t) => (
              <option key={t.value} value={t.value}>{t.label}</option>
            ))}
          </select>
        </label>
        <div className="field field-inline">
          <Toggle checked={enabled} onChange={setEnabled} label="Enabled" />
        </div>
      </div>

      {err && (
        <div className={`banner ${isNotImplemented(err) ? 'banner-warn' : 'banner-error'}`}>
          {isNotImplemented(err)
            ? 'Saving notification designs isn’t available yet — Lane C delivers this route. Your design is valid and will save once it lands.'
            : getErrorMessage(err)}
        </div>
      )}

      <div className="form-actions">
        <button type="button" className="btn btn-ghost" onClick={onDone}>Cancel</button>
        <button type="submit" className="btn btn-primary" disabled={!canSubmit || busy}>
          {busy ? 'Saving…' : editing ? 'Save changes' : 'Create notification'}
        </button>
      </div>
    </form>
  );
}
