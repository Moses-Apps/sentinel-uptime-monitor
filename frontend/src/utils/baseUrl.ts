/**
 * MOSES ROUTING — every browser-built URL (API fetches AND /auth/*
 * navigations) is ABSOLUTE and carries the live base path exactly ONCE.
 *
 * Why absolute, not path-relative: the app is a client-side-routed SPA, so
 * window.location is whatever sub-route the user is on (e.g.
 * /apps/<t>/<a>/profiles/123). A path-relative fetch like 'api/v1/...'
 * resolves against the CURRENT route's directory, not the app mount — under
 * /apps/<t>/<a>/profiles/123 it becomes /apps/<t>/<a>/profiles/api/v1/...,
 * which the backend never registered. That 404s, nginx's SPA try_files
 * fallback serves index.html, and the fetch crashes with
 * `Unexpected token '<' ... is not valid JSON` (SENT-2).
 *
 * getBasePath() returns the mount the app is reachable at RIGHT NOW
 * (/apps/<t>/<a> under the canonical Moses host, or "/" at a custom-hostname
 * root / standalone). Prepending it to the API path yields a single, correct,
 * route-independent URL. The /auth/* navigations in auth/silentSSO.ts already
 * use this exact construction — getAPIURL keeps the API surface consistent.
 */

/**
 * getAPIURL turns a bare API path ('api/v1/...') into an ABSOLUTE URL rooted
 * at the live base path, so it routes the same from any SPA sub-route:
 *   - standalone / custom-hostname root -> '/api/v1/...'
 *   - canonical Moses mount             -> '/apps/<t>/<a>/api/v1/...'
 * The leading slash on the input is stripped first so callers can pass either
 * 'api/v1/x' or '/api/v1/x'. See the MOSES ROUTING note at the top of file.
 */
export function getAPIURL(path: string): string {
  const cleanPath = path.replace(/^\/+/, '');
  const base = getBasePath();
  // base is "/" at root (no prefix) or "/apps/<t>/<a>" under the mount.
  const prefix = base === '/' ? '' : base;
  return `${prefix}/${cleanPath}`;
}

/**
 * CHAT-pbup: getBasePath returns the BASE_PATH the app is mounted under right
 * now — used as the BrowserRouter basename so internal <Link to="/foo">
 * resolves correctly. The <meta name="moses-base-path"> tag records the
 * canonical Moses mount (/apps/<t>/<a>); the app is reachable both there AND —
 * when an admin assigns a custom hostname — at that hostname's ROOT, so this
 * checks the live URL: under the canonical mount -> the mount; otherwise -> "/".
 * Falls back to "/" for standalone deploys.
 */
let cachedBasePath: string | null = null;
export function getBasePath(): string {
  if (cachedBasePath !== null) return cachedBasePath;
  if (typeof document !== 'undefined') {
    const meta = document.querySelector('meta[name="moses-base-path"]');
    const content = meta?.getAttribute('content') ?? '';
    if (content && content !== '__MOSES_BASE_PATH__') {
      const ensured = content.startsWith('/') ? content : `/${content}`;
      const mount = ensured.length > 1 && ensured.endsWith('/') ? ensured.slice(0, -1) : ensured;
      if (typeof window !== 'undefined' && window.location) {
        const p = window.location.pathname;
        cachedBasePath = p === mount || p.startsWith(`${mount}/`) ? mount : '/';
      } else {
        cachedBasePath = mount;
      }
      return cachedBasePath;
    }
  }
  cachedBasePath = '/';
  return cachedBasePath;
}

/** resetBasePathCache is for tests that need to re-read the meta tag. */
export function resetBasePathCache(): void {
  cachedBasePath = null;
}
