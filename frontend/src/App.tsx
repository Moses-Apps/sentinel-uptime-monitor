/**
 * Sentinel — OIDC-integrated uptime monitor.
 *
 * Three altitudes wired as navigation:
 *   1. Overview   — the aggregate traffic light (/).
 *   2. Profiles   — list + per-profile page (/profiles, /profiles/:id).
 *   3. Item config — endpoint / notification / action drawers, inside a page.
 *
 * MOSES ROUTING: all fetch() calls use RELATIVE paths (no leading '/'). The
 * app is served under /apps/<tenant>/<slug>/ — relative paths route through
 * the app's nginx proxy to the Go backend; absolute paths hit the platform.
 */
import { BrowserRouter, Routes, Route } from 'react-router-dom';
import { AuthProvider } from './auth/useAuth';
import { getBasePath } from './utils/baseUrl';
import Layout from './components/Layout';
import OverviewPage from './pages/OverviewPage';
import ProfilesPage from './pages/ProfilesPage';
import ProfilePage from './pages/ProfilePage';
import AccountPage from './pages/AccountPage';

function App() {
  const basename = getBasePath();

  return (
    <AuthProvider>
      <BrowserRouter basename={basename}>
        <Routes>
          <Route path="/" element={<Layout />}>
            <Route index element={<OverviewPage />} />
            <Route path="profiles" element={<ProfilesPage />} />
            <Route path="profiles/:id" element={<ProfilePage />} />
            <Route path="account" element={<AccountPage />} />
            {/* Hidden-iframe landing for the silent-SSO probe; the parent
                reads the ?silent_sso marker from the URL, not this content. */}
            <Route path="silent-result" element={<div aria-hidden="true" />} />
            <Route
              path="*"
              element={
                <div className="error-page">
                  <h1>404 — Page Not Found</h1>
                </div>
              }
            />
          </Route>
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}

export default App;
