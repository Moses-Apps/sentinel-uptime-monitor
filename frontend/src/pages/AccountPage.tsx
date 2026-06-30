import { useAuth } from '../auth/useAuth';
import Icon from '../components/Icon';
import './pages.css';

/**
 * Account — the current OIDC identity, read from the protected /api/v1/me
 * route via the auth provider. Proves the BFF round-trip end-to-end: subject,
 * email, projected roles, and how the session was established.
 */
export default function AccountPage() {
  const { phase, me, via, signIn, signOut } = useAuth();

  if (phase === 'loading') {
    return (
      <div className="page">
        <h2>Account</h2>
        <p className="empty-note">Checking your session…</p>
      </div>
    );
  }

  if (phase === 'anonymous' || !me) {
    return (
      <div className="page">
        <h2>Account</h2>
        <div className="card">
          <div className="empty-state">
            <Icon name="user" size={28} />
            <p className="empty-title">Not signed in</p>
            <p className="empty-note">
              Sentinel authenticates you through Moses (OIDC, BFF pattern). Sign
              in to see your identity and manage profiles.
            </p>
            <button className="btn btn-primary btn-sm" onClick={signIn}>
              Sign in with Moses
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="page">
      <h2>Account</h2>
      <p className="page-intro">
        Your identity comes from the validated OIDC session — the browser never
        holds a token (the backend keeps an HttpOnly session cookie).
      </p>

      <section className="card">
        <h3>Identity</h3>
        <dl className="kv">
          <dt>Name</dt>
          <dd>{me.name || '—'}</dd>
          <dt>Username</dt>
          <dd>{me.username || '—'}</dd>
          <dt>Email</dt>
          <dd>{me.email || '—'}</dd>
          <dt>Subject</dt>
          <dd>
            <code>{me.subject}</code>
          </dd>
          <dt>Signed in via</dt>
          <dd>{via === 'silent-sso' ? 'Silent SSO (prompt=none)' : 'Session cookie'}</dd>
        </dl>
      </section>

      <section className="card">
        <h3>Roles &amp; access</h3>
        {me.roles.length === 0 ? (
          <p className="empty-note">
            No app roles projected on your token. A tenant admin maps users to
            this app's roles in Moses.
          </p>
        ) : (
          <div className="chips">
            {me.roles.map((r) => (
              <span className="chip" key={r}>
                {r}
              </span>
            ))}
          </div>
        )}
        <p className="empty-note" style={{ marginTop: 'var(--spacing-4)' }}>
          App admin: <strong>{me.is_app_admin ? 'yes' : 'no'}</strong> — admins
          approve platform actions before they can fire.
        </p>
      </section>

      <section className="card">
        <h3>Session</h3>
        <button className="btn btn-ghost" onClick={signOut}>
          Sign out
        </button>
      </section>
    </div>
  );
}
