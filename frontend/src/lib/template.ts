// Client-side notification/action template engine.
//
// The C1 backend owns the authoritative render-preview endpoint; this module
// provides (a) the canonical documented variable set used by the insertion
// helpers, and (b) a faithful LOCAL render so the designer shows an accurate
// live preview the instant a key is pressed — and so the preview keeps working
// if the C1 route is still a stub (graceful degradation). When the server
// preview endpoint responds, the UI prefers its output.

/** One insertable template variable, with a human label + sample value. */
export interface TemplateVar {
  token: string;
  label: string;
  sample: string;
}

/**
 * The documented variable set (mirrors the C1 contract). Insertion helpers and
 * the local renderer are both driven by this single source of truth.
 */
// Token names match the deployed C1 renderer's variable set exactly (flat,
// snake_case — as exposed by the live preview endpoint's `vars` contract) so a
// local fallback render matches what the server produces.
export const TEMPLATE_VARS: TemplateVar[] = [
  { token: '{{endpoint_name}}', label: 'Endpoint name', sample: 'Checkout API' },
  { token: '{{endpoint_url}}', label: 'Endpoint URL', sample: 'https://api.example.com/healthz' },
  { token: '{{status}}', label: 'Status (up / down)', sample: 'down' },
  { token: '{{outage_duration}}', label: 'Outage duration', sample: '7m 12s' },
  { token: '{{profile_name}}', label: 'Profile name', sample: 'Production APIs' },
  { token: '{{checked_at}}', label: 'Checked-at time', sample: '2026-06-30 14:21 UTC' },
];

/** Map a token like `{{endpoint.url}}` to its dotted key `endpoint.url`. */
function tokenKey(token: string): string {
  return token.replace(/^\{\{\s*/, '').replace(/\s*\}\}$/, '');
}

/**
 * A sample render context built from TEMPLATE_VARS. Callers may override
 * individual keys (e.g. the real profile name) for a more accurate preview.
 */
export function sampleContext(overrides: Record<string, string> = {}): Record<string, string> {
  const ctx: Record<string, string> = {};
  for (const v of TEMPLATE_VARS) ctx[tokenKey(v.token)] = v.sample;
  return { ...ctx, ...overrides };
}

/**
 * Render a template by substituting `{{ dotted.key }}` placeholders from ctx.
 * Unknown keys are left verbatim so authors can see typos in the preview
 * rather than silently dropping content. Whitespace inside the braces is
 * tolerated to match common authoring habits.
 */
export function renderTemplate(tpl: string, ctx: Record<string, string>): string {
  return tpl.replace(/\{\{\s*([\w.]+)\s*\}\}/g, (match, key: string) =>
    Object.prototype.hasOwnProperty.call(ctx, key) ? ctx[key] : match,
  );
}

/** Insert `token` into `text` at [start,end), returning the new text + caret. */
export function insertToken(
  text: string,
  token: string,
  start: number,
  end: number,
): { text: string; caret: number } {
  const safeStart = Math.max(0, Math.min(start, text.length));
  const safeEnd = Math.max(safeStart, Math.min(end, text.length));
  const next = text.slice(0, safeStart) + token + text.slice(safeEnd);
  return { text: next, caret: safeStart + token.length };
}
