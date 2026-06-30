import { getAPIURL, resetBasePathCache } from './baseUrl';

// getAPIURL must build an ABSOLUTE, base-path-correct URL that routes the same
// from ANY SPA sub-route. The SENT-2 regression was a path-relative fetch
// resolving against a deep route (/apps/<t>/<a>/profiles/123) and 404ing into
// the index.html SPA fallback. These tests pin the absolute construction.

function setBasePathMeta(path: string): void {
  const meta = document.createElement('meta');
  meta.setAttribute('name', 'moses-base-path');
  meta.setAttribute('content', path);
  document.head.appendChild(meta);
  resetBasePathCache();
}

function clearNode(node: Node): void {
  while (node.firstChild) node.removeChild(node.firstChild);
}

describe('getAPIURL', () => {
  beforeEach(() => {
    window.history.pushState({}, '', '/');
    clearNode(document.head);
    resetBasePathCache();
  });

  it('builds a root-absolute URL on a standalone deploy (no mount meta)', () => {
    expect(getAPIURL('api/v1/profiles')).toBe('/api/v1/profiles');
  });

  it('strips a leading slash from the input path', () => {
    expect(getAPIURL('/api/v1/me')).toBe('/api/v1/me');
  });

  it('prepends the mount exactly once, independent of the current deep route', () => {
    // The SENT-2 trigger: user sits on a deep profile route when the select
    // POST fires. A path-relative fetch would have produced
    // /apps/tenant/sentinel/profiles/api/v1/... — this must NOT.
    window.history.pushState({}, '', '/apps/tenant/sentinel/profiles/123');
    setBasePathMeta('/apps/tenant/sentinel');
    expect(getAPIURL('api/v1/profiles/123/select')).toBe(
      '/apps/tenant/sentinel/api/v1/profiles/123/select',
    );
  });

  it('falls back to root on a custom-hostname root even when a mount meta exists', () => {
    // Custom hostname serves the app at host root: getBasePath() -> "/".
    window.history.pushState({}, '', '/profiles/123');
    setBasePathMeta('/apps/tenant/sentinel');
    expect(getAPIURL('api/v1/status')).toBe('/api/v1/status');
  });
});
