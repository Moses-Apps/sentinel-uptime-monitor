import { useMemo, useState, type FormEvent, type KeyboardEvent } from 'react';
import { useCreateEndpoint, useUpdateEndpoint } from '../../api/hooks';
import {
  getErrorMessage,
  isNotImplemented,
  type Endpoint,
  type EndpointInput,
  type EndpointKind,
} from '../../api/client';
import Icon from '../Icon';
import Toggle from '../Toggle';

const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'];

interface HeaderRow {
  key: string;
  value: string;
}

function toRows(headers: Record<string, string>): HeaderRow[] {
  const rows = Object.entries(headers).map(([key, value]) => ({ key, value }));
  return rows.length ? rows : [];
}

function isValidUrl(u: string): boolean {
  try {
    const parsed = new URL(u);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

/**
 * Add/edit form for a monitored endpoint. Handles both PUBLIC endpoints (HTTP
 * probe config) and PRIVATE endpoints (Keycloak credential block with a
 * write-only password + rotate). The stored secret is NEVER displayed or
 * round-tripped — an empty password on edit leaves it untouched.
 */
export default function EndpointForm({
  profileId,
  endpoint,
  onDone,
}: {
  profileId: string;
  endpoint?: Endpoint;
  onDone: () => void;
}) {
  const create = useCreateEndpoint(profileId);
  const update = useUpdateEndpoint(profileId);
  const editing = !!endpoint;

  const [name, setName] = useState(endpoint?.name ?? '');
  const [kind, setKind] = useState<EndpointKind>(endpoint?.kind ?? 'public');
  const [url, setUrl] = useState(endpoint?.url ?? '');
  const [method, setMethod] = useState(endpoint?.method ?? 'GET');
  const [codes, setCodes] = useState<number[]>(endpoint?.expected_status_codes ?? [200]);
  const [codeDraft, setCodeDraft] = useState('');
  const [regex, setRegex] = useState(endpoint?.expected_body_regex ?? '');
  const [interval, setInterval] = useState(endpoint?.interval_seconds ?? 60);
  const [timeout, setTimeout] = useState(endpoint?.timeout_seconds ?? 10);
  const [notice, setNotice] = useState('');
  const [headers, setHeaders] = useState<HeaderRow[]>(toRows(endpoint?.request_headers ?? {}));
  const [enabled, setEnabled] = useState(endpoint?.is_enabled ?? true);

  // Private credential block — password is write-only.
  const cred = endpoint?.credential;
  const [issuer, setIssuer] = useState(cred?.keycloak_issuer ?? '');
  const [clientId, setClientId] = useState(cred?.keycloak_client_id ?? '');
  const [username, setUsername] = useState(cred?.username ?? '');
  const [password, setPassword] = useState('');
  const hasStoredSecret = !!cred?.has_secret;

  const busy = create.isPending || update.isPending;
  const err = create.error || update.error;

  const regexError = useMemo(() => {
    if (!regex.trim()) return '';
    try {
      new RegExp(regex);
      return '';
    } catch (e) {
      return `Invalid regular expression: ${getErrorMessage(e)}`;
    }
  }, [regex]);

  const urlError = url.trim() && !isValidUrl(url.trim()) ? 'Enter a full http(s):// URL.' : '';
  const needsPassword = kind === 'private' && !editing && !password.trim();
  const credIncomplete = kind === 'private' && (!issuer.trim() || !clientId.trim() || !username.trim());

  const canSubmit =
    !!name.trim() && isValidUrl(url.trim()) && codes.length > 0 && !regexError && !credIncomplete && !needsPassword;

  function addCode(raw: string) {
    const n = Number(raw.trim());
    if (!Number.isInteger(n) || n < 100 || n > 599) return;
    if (!codes.includes(n)) setCodes([...codes, n].sort((a, b) => a - b));
    setCodeDraft('');
  }

  function onCodeKey(e: KeyboardEvent<HTMLInputElement>) {
    if (e.key === 'Enter' || e.key === ',') {
      e.preventDefault();
      addCode(codeDraft);
    } else if (e.key === 'Backspace' && !codeDraft && codes.length) {
      setCodes(codes.slice(0, -1));
    }
  }

  function setHeader(i: number, patch: Partial<HeaderRow>) {
    setHeaders((rows) => rows.map((r, idx) => (idx === i ? { ...r, ...patch } : r)));
  }

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (!canSubmit) return;

    const request_headers: Record<string, string> = {};
    for (const { key, value } of headers) {
      const k = key.trim();
      if (k) request_headers[k] = value;
    }

    const input: EndpointInput = {
      name: name.trim(),
      kind,
      url: url.trim(),
      method,
      expected_status_codes: codes,
      expected_body_regex: regex.trim() || null,
      interval_seconds: Math.max(30, interval),
      timeout_seconds: Math.max(1, timeout),
      request_headers,
      is_enabled: enabled,
    };

    if (kind === 'private') {
      input.credential = {
        keycloak_issuer: issuer.trim(),
        keycloak_client_id: clientId.trim(),
        username: username.trim(),
        ...(password.trim() ? { password: password.trim() } : {}),
      };
    }

    const opts = { onSuccess: (saved?: { notice?: string }) => (saved?.notice ? setNotice(saved.notice) : onDone()) };
    if (endpoint) update.mutate({ id: endpoint.id, input }, opts);
    else create.mutate(input, opts);
  }

  return (
    <form className="form" onSubmit={onSubmit}>
      {notice && (
        <div className="banner banner-warn" role="status">
          {notice}{' '}
          <button type="button" className="btn btn-ghost btn-sm" onClick={onDone}>Close</button>
        </div>
      )}
      <div className="field">
        <span className="field-label">Type</span>
        <div className="segmented" role="radiogroup" aria-label="Endpoint type">
          {(['public', 'private'] as EndpointKind[]).map((k) => (
            <button
              type="button"
              key={k}
              role="radio"
              aria-checked={kind === k}
              className={`segmented-btn ${kind === k ? 'on' : ''}`}
              onClick={() => setKind(k)}
            >
              <Icon name={k === 'private' ? 'lock' : 'globe'} size={15} />
              {k === 'private' ? 'Private (Keycloak)' : 'Public'}
            </button>
          ))}
        </div>
        <p className="field-hint">
          {kind === 'private'
            ? 'Probed after a Keycloak login; the password is encrypted at rest and never shown again.'
            : 'A directly reachable URL probed by an unauthenticated HTTP request.'}
        </p>
      </div>

      <label className="field">
        <span className="field-label">Name</span>
        <input type="text" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Checkout API" maxLength={120} autoFocus required />
      </label>

      <div className="field-row">
        <label className="field field-method">
          <span className="field-label">Method</span>
          <select value={method} onChange={(e) => setMethod(e.target.value)}>
            {METHODS.map((m) => (
              <option key={m} value={m}>{m}</option>
            ))}
          </select>
        </label>
        <label className="field field-grow">
          <span className="field-label">URL</span>
          <input type="url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://api.example.com/healthz" required aria-invalid={!!urlError} />
        </label>
      </div>
      {urlError && <p className="field-error">{urlError}</p>}

      <div className="field">
        <span className="field-label">Expected status codes</span>
        <div className="token-input" onClick={(e) => (e.currentTarget.querySelector('input') as HTMLInputElement)?.focus()}>
          {codes.map((c) => (
            <span className="token" key={c}>
              <code>{c}</code>
              <button type="button" aria-label={`Remove ${c}`} onClick={() => setCodes(codes.filter((x) => x !== c))}>
                <Icon name="x" size={12} />
              </button>
            </span>
          ))}
          <input
            value={codeDraft}
            onChange={(e) => setCodeDraft(e.target.value.replace(/[^0-9]/g, ''))}
            onKeyDown={onCodeKey}
            onBlur={() => codeDraft && addCode(codeDraft)}
            placeholder={codes.length ? '' : '200'}
            inputMode="numeric"
            aria-label="Add an expected status code"
          />
        </div>
        <p className="field-hint">Press Enter or comma to add. A probe is “up” only when the response code matches one of these.</p>
        {codes.length === 0 && <p className="field-error">Add at least one expected status code.</p>}
      </div>

      <label className="field">
        <span className="field-label">Body must match <span className="field-optional">(optional regex)</span></span>
        <input type="text" value={regex} onChange={(e) => setRegex(e.target.value)} placeholder='e.g. "status":\s*"ok"' aria-invalid={!!regexError} />
        {regexError && <p className="field-error">{regexError}</p>}
      </label>

      <div className="field-row">
        <label className="field field-grow">
          <span className="field-label">Interval <span className="field-optional">(seconds)</span></span>
          <input type="number" min={30} max={86400} value={interval} onChange={(e) => setInterval(Number(e.target.value))} />
        </label>
        <label className="field field-grow">
          <span className="field-label">Timeout <span className="field-optional">(seconds)</span></span>
          <input type="number" min={1} max={120} value={timeout} onChange={(e) => setTimeout(Number(e.target.value))} />
        </label>
      </div>

      <div className="field">
        <span className="field-label">Request headers <span className="field-optional">(optional)</span></span>
        <div className="kv-editor">
          {headers.map((row, i) => (
            <div className="kv-row" key={i}>
              <input type="text" value={row.key} onChange={(e) => setHeader(i, { key: e.target.value })} placeholder="Header" aria-label={`Header ${i + 1} name`} />
              <input type="text" value={row.value} onChange={(e) => setHeader(i, { value: e.target.value })} placeholder="Value" aria-label={`Header ${i + 1} value`} />
              <button type="button" className="btn btn-ghost btn-icon" aria-label={`Remove header ${i + 1}`} onClick={() => setHeaders(headers.filter((_, idx) => idx !== i))}>
                <Icon name="x" size={14} />
              </button>
            </div>
          ))}
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => setHeaders([...headers, { key: '', value: '' }])}>
            <Icon name="plus" size={14} /> Add header
          </button>
        </div>
      </div>

      {kind === 'private' && (
        <fieldset className="field-group">
          <legend className="field-group-legend">
            <Icon name="lock" size={15} /> Keycloak credentials
          </legend>
          <label className="field">
            <span className="field-label">Issuer URL</span>
            <input type="url" value={issuer} onChange={(e) => setIssuer(e.target.value)} placeholder="https://keycloak.example.com/realms/myrealm" required />
          </label>
          <div className="field-row">
            <label className="field field-grow">
              <span className="field-label">Client ID</span>
              <input type="text" value={clientId} onChange={(e) => setClientId(e.target.value)} placeholder="my-client" required />
            </label>
            <label className="field field-grow">
              <span className="field-label">Username</span>
              <input type="text" value={username} onChange={(e) => setUsername(e.target.value)} placeholder="monitor-bot" autoComplete="off" required />
            </label>
          </div>
          <label className="field">
            <span className="field-label">
              Password {editing && <span className="field-optional">(leave blank to keep stored secret)</span>}
            </span>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder={hasStoredSecret ? '•••••••• stored — enter to rotate' : 'Set a password'}
              autoComplete="new-password"
              required={!editing}
            />
            <p className="field-hint">
              <Icon name="shield" size={13} /> Encrypted at rest (AES-256-GCM). Write-only — the stored value is never returned to this form.
            </p>
            {needsPassword && <p className="field-error">A password is required for a new private endpoint.</p>}
          </label>
        </fieldset>
      )}

      <div className="field field-inline">
        <Toggle checked={enabled} onChange={setEnabled} label="Monitoring" />
      </div>

      {err && (
        <div className={`banner ${isNotImplemented(err) ? 'banner-warn' : 'banner-error'}`}>
          {isNotImplemented(err)
            ? 'Saving endpoints isn’t available yet — the monitoring engine (Lane B) delivers this route. Your input is valid and will work once it lands.'
            : getErrorMessage(err)}
        </div>
      )}

      <div className="form-actions">
        <button type="button" className="btn btn-ghost" onClick={onDone}>Cancel</button>
        <button type="submit" className="btn btn-primary" disabled={!canSubmit || busy}>
          {busy ? 'Saving…' : editing ? 'Save changes' : 'Add endpoint'}
        </button>
      </div>
    </form>
  );
}
