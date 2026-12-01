import { afterEach, describe, expect, it, vi } from 'vitest';
import { asList, friendlyApiError, getErrorMessage, getMe, listChecks, listEndpoints, listProfiles } from './client';

function respondWith(body: unknown, status = 200) {
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })),
  );
}

afterEach(() => vi.unstubAllGlobals());

describe('asList', () => {
  it('turns null/undefined into an empty array and keeps real lists', () => {
    expect(asList(null)).toEqual([]);
    expect(asList(undefined)).toEqual([]);
    expect(asList([1, 2])).toEqual([1, 2]);
  });
});

// A Go nil slice encodes as JSON null. Every list the UI maps over must be an
// array at the transport boundary, or a quiet backend renders a blank page.
describe('list responses are never null', () => {
  it('listProfiles / listEndpoints / listChecks', async () => {
    respondWith(null);
    expect(await listProfiles()).toEqual([]);
    expect(await listEndpoints('p1')).toEqual([]);
    expect(await listChecks('e1')).toEqual([]);
  });
});

describe('getMe', () => {
  it('normalises roles: null to an empty array', async () => {
    respondWith({ authenticated: true, subject: 's', roles: null });
    expect((await getMe())?.roles).toEqual([]);
  });
  it('is null when anonymous (401)', async () => {
    respondWith({}, 401);
    expect(await getMe()).toBeNull();
  });
});

// The backend answers with stable machine codes; the UI must say what happened
// and what to do instead of printing `API error 400: {"error":"..."}`.
describe('friendlyApiError', () => {
  it.each([
    ['url_target_not_allowed', /public/i],
    ['issuer_target_not_allowed', /public/i],
    ['target_not_allowed', /public/i],
    ['issuer_must_be_https', /https/i],
    ['agent_forbidden', /person|signed-in/i],
    ['role_required', /role/i],
    ['endpoint_limit_reached', /limit/i],
    ['check_too_soon', /wait|seconds/i],
    ['invalid_headers', /header/i],
  ])('maps %s', (code, re) => {
    expect(friendlyApiError(`API error 400: {"error":"${code}"}`)).toMatch(re);
  });
  it('passes unknown messages through unchanged', () => {
    expect(friendlyApiError('boom')).toBe('boom');
  });
  it('is applied by getErrorMessage', () => {
    expect(getErrorMessage(new Error('API error 400: {"error":"url_target_not_allowed"}'))).toMatch(/public/i);
  });
});
