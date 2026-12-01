package ssrf

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeResolver maps host -> addresses; unknown hosts fail like NXDOMAIN.
type fakeResolver map[string][]string

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	v, ok := f[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	var out []netip.Addr
	for _, s := range v {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, nil
}

// countingDial records every connect attempt and never touches the network.
type countingDial struct {
	n    atomic.Int32
	addr atomic.Value
}

func (c *countingDial) dial(_ context.Context, _, address string) (net.Conn, error) {
	c.n.Add(1)
	c.addr.Store(address)
	return nil, errors.New("dial intercepted")
}

func TestCheckIP_BlocksNonPublicRanges(t *testing.T) {
	g := New(Config{})
	blocked := []string{
		"127.0.0.1", "127.8.8.8", "0.0.0.0", "10.0.0.1", "172.16.5.5", "172.31.255.255",
		"192.168.1.1", "169.254.169.254", "100.64.0.1", "100.100.100.200", "198.18.0.1",
		"192.0.0.192", "192.0.2.1", "198.51.100.1", "203.0.113.9", "224.0.0.1", "239.255.255.250",
		"240.0.0.1", "255.255.255.255", "168.63.129.16",
		"::1", "::", "fe80::1", "fc00::1", "fd00:ec2::254", "ff02::1", "2001:db8::1",
		"::ffff:127.0.0.1", "::ffff:10.1.2.3", "::ffff:169.254.169.254",
		"64:ff9b::7f00:1", "64:ff9b::a00:1", "2002:7f00:1::1", "2002:a9fe:a9fe::1", "::127.0.0.1", "fec0::1",
	}
	for _, s := range blocked {
		if err := g.CheckIP(netip.MustParseAddr(s)); !errors.Is(err, ErrBlocked) {
			t.Errorf("CheckIP(%s) = %v, want ErrBlocked", s, err)
		}
	}
	allowed := []string{"8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "::ffff:8.8.8.8"}
	for _, s := range allowed {
		if err := g.CheckIP(netip.MustParseAddr(s)); err != nil {
			t.Errorf("CheckIP(%s) = %v, want nil", s, err)
		}
	}
}

func TestValidateURL_Table(t *testing.T) {
	g := New(Config{})
	bad := []string{
		"", "ftp://example.com/", "file:///etc/passwd", "gopher://example.com/", "javascript:alert(1)",
		"http://", "http:///path", "https://user:pw@example.com/", "http://127.0.0.1/", "http://[::1]/",
		"http://localhost/", "http://LOCALHOST./", "http://foo.localhost/", "http://169.254.169.254/latest/meta-data/",
		"http://metadata.google.internal/", "http://moses-backend/", "http://moses-backend:8080/",
		"http://keycloak.moses.svc/", "http://x.svc.cluster.local/", "http://x.cluster.local./",
		"http://printer.local/", "http://db.internal/", "http://10.0.0.5:8080/", "http://2130706433/",
		"http://0x7f.0.0.1/", "http://0177.0.0.1/", "http://127.1/", "http://[::ffff:127.0.0.1]/",
		"http://example.com:22/", "https://example.com:6379/", "http://example.com:2375/", "http://example.com:10250/",
		"http://example.com:0/", "http://example.com:99999/", "http://exa mple.com/", "http://example.com\\@evil/",
		"http://100.64.0.1/", "http://[fd00::1]/",
	}
	for _, u := range bad {
		if err := g.ValidateURL(u); err == nil {
			t.Errorf("ValidateURL(%q) = nil, want error", u)
		}
	}
	good := []string{
		"https://example.com", "http://example.com/health", "https://example.com:8443/x?y=1",
		"https://sub.example.co.uk:443/", "http://8.8.8.8/", "https://[2606:4700:4700::1111]/", "https://EXAMPLE.com./",
	}
	for _, u := range good {
		if err := g.ValidateURL(u); err != nil {
			t.Errorf("ValidateURL(%q) = %v, want nil", u, err)
		}
	}
}

func TestValidateURLResolving_RefusesHostnamesThatResolveInternally(t *testing.T) {
	r := fakeResolver{
		"rebind.example.com": {"8.8.8.8", "10.0.0.7"}, // mixed answer: refuse
		"inner.example.com":  {"127.0.0.1"},
		"ok.example.com":     {"93.184.216.34"},
	}
	g := New(Config{Resolver: r})
	ctx := context.Background()
	for _, u := range []string{"http://rebind.example.com/", "http://inner.example.com/"} {
		if err := g.ValidateURLResolving(ctx, u); !errors.Is(err, ErrBlocked) {
			t.Errorf("%s: err = %v, want ErrBlocked", u, err)
		}
	}
	if err := g.ValidateURLResolving(ctx, "http://ok.example.com/"); err != nil {
		t.Errorf("ok host refused: %v", err)
	}
	// An unresolvable name is allowed at save time (the monitor will simply report DOWN).
	if err := g.ValidateURLResolving(ctx, "http://not-yet-live.example.com/"); err != nil {
		t.Errorf("unresolvable name refused: %v", err)
	}
}

func TestDial_RefusesBlockedBeforeAnyConnect(t *testing.T) {
	r := fakeResolver{
		"inner.example.com":  {"169.254.169.254"},
		"rebind.example.com": {"8.8.8.8", "192.168.0.10"},
	}
	for _, addr := range []string{"127.0.0.1:80", "[::1]:80", "10.1.1.1:443", "inner.example.com:80", "rebind.example.com:80", "[::ffff:10.0.0.1]:80", "example.com:22"} {
		cd := &countingDial{}
		g := New(Config{Resolver: r, Dial: cd.dial})
		_, err := g.DialContext(context.Background(), "tcp", addr)
		if !errors.Is(err, ErrBlocked) {
			t.Errorf("%s: err = %v, want ErrBlocked", addr, err)
		}
		if cd.n.Load() != 0 {
			t.Errorf("%s: %d connect attempts, want 0", addr, cd.n.Load())
		}
	}
}

func TestDial_ConnectsToTheValidatedIPNotTheName(t *testing.T) {
	cd := &countingDial{}
	g := New(Config{Resolver: fakeResolver{"ok.example.com": {"93.184.216.34"}}, Dial: cd.dial})
	_, _ = g.DialContext(context.Background(), "tcp", "ok.example.com:8080")
	if got, _ := cd.addr.Load().(string); got != "93.184.216.34:8080" {
		t.Fatalf("dialled %q, want the validated IP 93.184.216.34:8080", got)
	}
}

// DNS rebinding: the name answers public on the first lookup and internal on
// the second. Because the check happens at connect time on the resolved
// address, the second request is refused even though the first was fine.
func TestDial_DNSRebindingIsRefusedAtConnectTime(t *testing.T) {
	var calls atomic.Int32
	r := rebinder{calls: &calls}
	cd := &countingDial{}
	g := New(Config{Resolver: r, Dial: cd.dial})
	_, _ = g.DialContext(context.Background(), "tcp", "rebind.example.com:80")
	if cd.n.Load() != 1 {
		t.Fatalf("first dial should reach the dialer, got %d", cd.n.Load())
	}
	_, err := g.DialContext(context.Background(), "tcp", "rebind.example.com:80")
	if !errors.Is(err, ErrBlocked) || cd.n.Load() != 1 {
		t.Fatalf("second dial: err=%v connects=%d, want ErrBlocked and still 1 connect", err, cd.n.Load())
	}
}

type rebinder struct{ calls *atomic.Int32 }

func (r rebinder) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	if r.calls.Add(1) == 1 {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	return []netip.Addr{netip.MustParseAddr("10.96.0.1")}, nil
}

func TestAllowedInternalHosts_ExactNamesOnlyAndNeverLoopbackOrMetadata(t *testing.T) {
	r := fakeResolver{
		"app.tenant-ns.svc":  {"10.96.4.4"},
		"evil.tenant-ns.svc": {"10.96.4.5"},
		"loop.tenant-ns.svc": {"127.0.0.1"},
		"meta.tenant-ns.svc": {"169.254.169.254"},
	}
	g := New(Config{Resolver: r, AllowedInternalHosts: []string{"app.tenant-ns.svc", "loop.tenant-ns.svc", "meta.tenant-ns.svc"}})
	if err := g.ValidateURLResolving(context.Background(), "http://app.tenant-ns.svc:8080/health"); err != nil {
		t.Errorf("allow-listed internal host refused: %v", err)
	}
	for _, u := range []string{"http://evil.tenant-ns.svc/", "http://loop.tenant-ns.svc/", "http://meta.tenant-ns.svc/"} {
		if err := g.ValidateURLResolving(context.Background(), u); !errors.Is(err, ErrBlocked) {
			t.Errorf("%s: err = %v, want ErrBlocked", u, err)
		}
	}
}

// End to end through a real http.Client against a local httptest server: the
// dialer is injected so the test never leaves the machine; the resolver
// returns a public-looking address which the injected dialer maps to the
// httptest listener.
func newGuardedClientTo(t *testing.T, srv *httptest.Server, hosts map[string][]string) (*http.Client, *atomic.Int32) {
	t.Helper()
	var connects atomic.Int32
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		connects.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	return New(Config{Resolver: fakeResolver(hosts), Dial: dial}).Client(), &connects
}

func TestClient_FollowsAllowedRedirectsAndRefusesInternalHops(t *testing.T) {
	var internalHits, loopHits atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = io.WriteString(w, "fine")
		case "/hop-ok":
			http.Redirect(w, r, "http://good.example.com/ok", http.StatusFound)
		case "/to-metadata":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		case "/to-name":
			http.Redirect(w, r, "http://inner.example.com/", http.StatusFound)
		case "/to-file":
			http.Redirect(w, r, "file:///etc/passwd", http.StatusFound)
		case "/to-svc":
			http.Redirect(w, r, "http://moses-backend:8080/", http.StatusFound)
		case "/loop":
			loopHits.Add(1)
			http.Redirect(w, r, "http://good.example.com/loop", http.StatusFound)
		default:
			internalHits.Add(1)
		}
	}))
	defer srv.Close()
	client, _ := newGuardedClientTo(t, srv, map[string][]string{
		"good.example.com":  {"93.184.216.34"},
		"inner.example.com": {"10.0.0.9"},
	})
	get := func(p string) (*http.Response, error) {
		return client.Get("http://good.example.com" + p)
	}
	resp, err := get("/hop-ok")
	if err != nil {
		t.Fatalf("allowed redirect failed: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "fine" {
		t.Errorf("body = %q", b)
	}
	for _, p := range []string{"/to-metadata", "/to-name", "/to-file", "/to-svc"} {
		resp, err := get(p)
		if err == nil {
			resp.Body.Close()
			t.Errorf("%s: redirect to a forbidden target was followed", p)
			continue
		}
		if !errors.Is(err, ErrBlocked) {
			t.Errorf("%s: err = %v, want ErrBlocked", p, err)
		}
	}
	// A redirect loop stops at the cap and the last 3xx is returned (never followed forever).
	if resp, err := get("/loop"); err != nil || resp.StatusCode != http.StatusFound {
		t.Errorf("loop: resp=%v err=%v, want the last 302 returned", resp, err)
	} else {
		resp.Body.Close()
	}
	if loopHits.Load() != 5 {
		t.Errorf("loop followed %d times, want the cap of 5 requests", loopHits.Load())
	}
	if internalHits.Load() != 0 {
		t.Errorf("internal handler hit %d times", internalHits.Load())
	}
}

func TestClient_IgnoresProxyEnvironment(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	tr, ok := New(Config{}).Client().Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatalf("transport must not use a proxy (it would bypass the connect-time check)")
	}
}

func TestClassifyError_NeverLeaksAddressesOrURLs(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{ErrBlocked, "target address not allowed"},
		{&net.OpError{Op: "dial", Err: ErrBlocked}, "target address not allowed"},
		{context.DeadlineExceeded, "timeout"},
		{&net.DNSError{Err: "no such host", Name: "x.example.com", IsNotFound: true}, "dns lookup failed"},
		{errors.New(`Get "http://10.0.0.1:5432/": dial tcp 10.0.0.1:5432: connect: connection refused`), "connection refused"},
		{errors.New(`Get "https://h/": tls: failed to verify certificate: x509: certificate signed by unknown authority`), "tls error"},
		{errors.New("stopped after 5 redirects"), "too many redirects"},
		{errors.New(`Get "http://secret-host/token=abc": weird`), "request failed"},
	}
	for _, tc := range cases {
		got := ClassifyError(tc.err)
		if got != tc.want {
			t.Errorf("ClassifyError(%v) = %q, want %q", tc.err, got, tc.want)
		}
		if strings.ContainsAny(got, "/:0123456789") {
			t.Errorf("classified message %q leaks detail", got)
		}
	}
	_ = time.Second
}
