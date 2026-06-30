import { useRef, useState, type FormEvent } from 'react';
import { useCreateAction, useUpdateAction } from '../../api/hooks';
import {
  getErrorMessage,
  isNotImplemented,
  type ActionInput,
  type ActionTrigger,
  type PlatformAction,
} from '../../api/client';
import { TEMPLATE_VARS, insertToken } from '../../lib/template';
import Icon from '../Icon';
import Toggle from '../Toggle';

const TRIGGERS: { value: ActionTrigger; label: string }[] = [
  { value: 'down', label: 'On down' },
  { value: 'up', label: 'On recovery' },
];

/**
 * Create/edit a 'start chat' platform action. Same variable set as the
 * notification designer for the prompt template. New actions are always
 * created UNAPPROVED (approval is a separate admin control) — this form does
 * not expose approval, making the gating explicit.
 */
export default function ActionForm({
  profileId,
  action,
  onDone,
}: {
  profileId: string;
  action?: PlatformAction;
  onDone: () => void;
}) {
  const create = useCreateAction(profileId);
  const update = useUpdateAction(profileId);
  const editing = !!action;

  const [name, setName] = useState(action?.name ?? '');
  const [prompt, setPrompt] = useState(
    action?.prompt_template ??
      'Investigate {{endpoint_name}} ({{endpoint_url}}) which went {{status}} at {{checked_at}} on profile {{profile_name}}. Outage duration: {{outage_duration}}.',
  );
  const [trigger, setTrigger] = useState<ActionTrigger>(action?.trigger_on ?? 'down');
  const [enabled, setEnabled] = useState(action?.is_enabled ?? true);

  const promptRef = useRef<HTMLTextAreaElement>(null);
  const busy = create.isPending || update.isPending;
  const err = create.error || update.error;
  const canSubmit = !!name.trim() && !!prompt.trim();

  function insertVar(token: string) {
    const el = promptRef.current;
    const start = el?.selectionStart ?? prompt.length;
    const end = el?.selectionEnd ?? prompt.length;
    const next = insertToken(prompt, token, start, end);
    setPrompt(next.text);
    requestAnimationFrame(() => {
      el?.focus();
      el?.setSelectionRange(next.caret, next.caret);
    });
  }

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (!canSubmit) return;
    const input: ActionInput = {
      name: name.trim(),
      action_type: action?.action_type ?? 'chat_prompt',
      prompt_template: prompt,
      trigger_on: trigger,
      is_enabled: enabled,
    };
    const opts = { onSuccess: onDone };
    if (action) update.mutate({ id: action.id, input }, opts);
    else create.mutate(input, opts);
  }

  return (
    <form className="form" onSubmit={onSubmit}>
      <div className="banner banner-info">
        <Icon name="shield" size={14} /> This action starts a Moses chat. It is created <strong>unapproved</strong> and cannot fire until an admin approves it.
      </div>

      <label className="field">
        <span className="field-label">Name</span>
        <input type="text" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Open incident chat" maxLength={120} autoFocus required />
      </label>

      <div className="field">
        <span className="field-label">Insert variable</span>
        <div className="var-chips">
          {TEMPLATE_VARS.map((v) => (
            <button type="button" key={v.token} className="var-chip" onClick={() => insertVar(v.token)} title={`Insert ${v.label}`}>
              <Icon name="code" size={12} /> {v.label}
            </button>
          ))}
        </div>
      </div>

      <label className="field">
        <span className="field-label">Prompt template</span>
        <textarea ref={promptRef} value={prompt} onChange={(e) => setPrompt(e.target.value)} rows={5} placeholder="The chat prompt sent to Moses, with {{variables}}" required />
        <p className="field-hint">Rendered with the live outage context when the action fires.</p>
      </label>

      <div className="field-row field-row-between">
        <label className="field field-grow">
          <span className="field-label">Trigger on</span>
          <select value={trigger} onChange={(e) => setTrigger(e.target.value as ActionTrigger)}>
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
            ? 'Saving actions isn’t available yet — Lane D delivers this route. Your action is valid and will save once it lands.'
            : getErrorMessage(err)}
        </div>
      )}

      <div className="form-actions">
        <button type="button" className="btn btn-ghost" onClick={onDone}>Cancel</button>
        <button type="submit" className="btn btn-primary" disabled={!canSubmit || busy}>
          {busy ? 'Saving…' : editing ? 'Save changes' : 'Create action'}
        </button>
      </div>
    </form>
  );
}
