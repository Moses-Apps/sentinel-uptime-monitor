import { render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import App from './App';

// Stub the API client + silent-SSO modules so the mount-time bootstrap does
// not hit the network or open a real iframe. jsdom rejects relative-URL
// fetches (window.location is about:blank) and never fires iframe `load`,
// so the unmocked path would hang. The smoke test only verifies the
// component tree renders the anonymous Overview.
vi.mock('./api/client', async () => {
  const actual = await vi.importActual<typeof import('./api/client')>('./api/client');
  return {
    ...actual,
    getMe: vi.fn().mockResolvedValue(null),
    getPublicInfo: vi
      .fn()
      .mockResolvedValue({ app: 'sentinel-uptime-monitor', oidc_enabled: true, known_roles: ['oidc-admin'] }),
    getStatus: vi.fn().mockResolvedValue({
      light: 'green',
      selected_profiles: 0,
      total_endpoints: 0,
      open_outages: 0,
      evaluated_at: '2026-06-30T12:00:00Z',
    }),
    listProfiles: vi.fn().mockResolvedValue([]),
  };
});
vi.mock('./auth/silentSSO', () => ({
  attemptSilentSSO: vi.fn().mockResolvedValue({ authenticated: false, reason: 'login_required' }),
  startInteractiveLogin: vi.fn(),
  logout: vi.fn(),
}));

describe('App', () => {
  it('renders the Sentinel shell and the anonymous overview without crashing', async () => {
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={queryClient}>
        <App />
      </QueryClientProvider>,
    );
    // The shell header brand is always present.
    expect(screen.getAllByText('Sentinel').length).toBeGreaterThan(0);
    // After the mocked `me` query settles to anonymous, the sign-in CTA shows.
    expect((await screen.findAllByText('Sign in with Moses')).length).toBeGreaterThan(0);
    // The Overview anonymous hero renders.
    expect(screen.getByText('Watch every endpoint from one light')).toBeTruthy();
  });
});
