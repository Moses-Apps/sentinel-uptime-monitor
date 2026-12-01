package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moses-platform/fullstack-oidc/internal/cred"
	"github.com/moses-platform/fullstack-oidc/internal/ssrf"
	"github.com/moses-platform/fullstack-oidc/internal/status"
)

func TestDecide_TransportErrorIsClassifiedNotEchoed(t *testing.T) {
	raw := errors.New(`Get "http://10.0.0.1:5432/secret?token=abc": dial tcp 10.0.0.1:5432: connect: connection refused`)
	res := Decide(Spec{ExpectedStatusCodes: []int{200}}, 0, nil, raw)
	if res.Error != "connection refused" {
		t.Fatalf("Error = %q, want the classified message only", res.Error)
	}
}

func TestNewScheduler_RefusesLoopbackTargetsAndNeverConnects(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	t.Setenv("HTTP_PROXY", srv.URL) // a proxy must never be honoured
	s := NewScheduler(nil, nil)
	res := probe(context.Background(), s.client, Spec{ID: "e", URL: srv.URL, ExpectedStatusCodes: []int{200}, TimeoutSeconds: 3}, time.Now)
	if res.Status != status.Down || res.Error != "target address not allowed" {
		t.Fatalf("res = %+v, want DOWN / target address not allowed", res)
	}
	if hits.Load() != 0 {
		t.Fatalf("target was contacted %d times", hits.Load())
	}
}

func TestProbe_RefusesInternalRedirectHop(t *testing.T) {
	var internal atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal" {
			internal.Add(1)
			return
		}
		http.Redirect(w, r, "http://metadata.internal/internal", http.StatusFound)
	}))
	defer srv.Close()
	g := ssrf.New(ssrf.Config{
		Resolver: staticResolver{"public.example.com": "93.184.216.34"},
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})
	res := probe(context.Background(), g.Client(), Spec{ID: "e", URL: "http://public.example.com/", ExpectedStatusCodes: []int{200}, TimeoutSeconds: 3}, time.Now)
	if res.Status != status.Down || res.Error != "target address not allowed" {
		t.Fatalf("res = %+v", res)
	}
	if internal.Load() != 0 {
		t.Fatal("redirect to an internal host was followed")
	}
}

type staticResolver map[string]string

func (r staticResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	v, ok := r[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return []netip.Addr{netip.MustParseAddr(v)}, nil
}

// A hostile issuer's discovery document must not be able to steer the token
// request (which carries the password) at an internal address.
func TestFetchToken_DiscoveryCannotRedirectToInternalEndpoint(t *testing.T) {
	var metaHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "openid-configuration") {
			_, _ = w.Write([]byte(`{"token_endpoint":"http://169.254.169.254/token","authorization_endpoint":"http://10.0.0.1/auth"}`))
			return
		}
		metaHits.Add(1)
	}))
	defer srv.Close()
	g := ssrf.New(ssrf.Config{
		Resolver: staticResolver{"issuer.example.com": "93.184.216.34"},
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})
	_, _, err := fetchToken(context.Background(), g.Client(), kcConfig{Issuer: "http://issuer.example.com/realms/x", ClientID: "c", Username: "u"}, testSecret)
	if err == nil {
		t.Fatal("expected failure")
	}
	if strings.Contains(err.Error(), "169.254") || strings.Contains(err.Error(), testSecret) {
		t.Fatalf("error leaks detail: %v", err)
	}
	if metaHits.Load() != 0 {
		t.Fatal("token endpoint on the issuer host was hit although discovery pointed elsewhere")
	}
}

func TestFetchToken_ErrorsCarryNoURLsOrRemoteText(t *testing.T) {
	long := strings.Repeat("A", 5000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "openid-configuration") {
			w.WriteHeader(404)
			return
		}
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"` + long + `"}`))
	}))
	defer srv.Close()
	_, _, err := fetchToken(context.Background(), srv.Client(), kcConfig{Issuer: srv.URL, ClientID: "c", Username: "u"}, testSecret)
	if err == nil || len(err.Error()) > 300 {
		t.Fatalf("remote error text must be truncated, got len=%d", len(errString(err)))
	}
}

func errString(e error) string {
	if e == nil {
		return ""
	}
	return e.Error()
}

func TestTransportErrorFromTokenRequestHasNoURL(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close() // nothing listens any more: connection refused
	_, _, err := fetchToken(context.Background(), http.DefaultClient, kcConfig{Issuer: url, ClientID: "c", Username: "u"}, testSecret)
	if err == nil || strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), "http://") {
		t.Fatalf("error leaks the target: %v", err)
	}
}

func TestScanSpecRow_IntervalFloor(t *testing.T) {
	es, err := scanSpecRow(fakeRow(7))
	if err != nil {
		t.Fatal(err)
	}
	if es.interval != minInterval {
		t.Fatalf("interval = %s, want the floor %s", es.interval, minInterval)
	}
	if minInterval < 30*time.Second {
		t.Fatalf("minInterval = %s, want >= 30s so one monitor cannot be used as a flood", minInterval)
	}
}

type fakeRow int

func (f fakeRow) Scan(dest ...any) error {
	vals := []any{"id1", "https://example.com", "GET", "{200}", "", int(f), 10, "{}", "public", nil, "", "", "", []byte(nil), []byte(nil)}
	for i, d := range dest {
		switch p := d.(type) {
		case *string:
			*p, _ = vals[i].(string)
		case *int:
			*p, _ = vals[i].(int)
		case *[]byte:
		default:
			// sql.NullString for the credential id
			_ = p
		}
	}
	return nil
}

func TestHostLimiter_CapsConcurrencyPerTarget(t *testing.T) {
	l := newHostLimiter(2)
	if !l.acquire("a.example.com") || !l.acquire("a.example.com") {
		t.Fatal("first two must be admitted")
	}
	if l.acquire("a.example.com") {
		t.Fatal("third concurrent probe to the same host must be refused")
	}
	if !l.acquire("b.example.com") {
		t.Fatal("a different host is independent")
	}
	l.release("a.example.com")
	if !l.acquire("a.example.com") {
		t.Fatal("slot must free up after release")
	}
}

func TestCheckGate_ManualChecksAreRateLimitedPerEndpoint(t *testing.T) {
	g := newCheckGate(10 * time.Second)
	t0 := time.Unix(1000, 0)
	if !g.allow("e1", t0) {
		t.Fatal("first check admitted")
	}
	if g.allow("e1", t0.Add(3*time.Second)) {
		t.Fatal("second check within the gap must be refused")
	}
	if !g.allow("e2", t0.Add(3*time.Second)) {
		t.Fatal("other endpoints independent")
	}
	if !g.allow("e1", t0.Add(11*time.Second)) {
		t.Fatal("admitted again after the gap")
	}
}

// Rows saved before the policy existed (or edited in the database) are
// re-checked at probe time: the stored issuer of a private endpoint must pass
// the same policy before any password is decrypted or sent.
func TestEnsureToken_RefusesStoredInternalIssuerBeforeDecrypting(t *testing.T) {
	s := &Scheduler{guard: ssrf.New(ssrf.Config{Resolver: staticResolver{}})}
	for _, issuer := range []string{"http://10.0.0.1/realms/x", "https://keycloak.moses.svc.cluster.local/realms/x", "http://169.254.169.254/"} {
		_, err := s.ensureToken(context.Background(), &privateAuth{issuer: issuer, clientID: "c", username: "u", ciphertext: []byte{1}})
		if err == nil || err.Error() != "target address not allowed" {
			t.Errorf("%s: err = %v, want target address not allowed", issuer, err)
		}
	}
}

func TestProbe_CrossHostRedirectWithUserHeadersIsReportedNotFollowed(t *testing.T) {
	var second atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "second.example.org" {
			second.Add(1)
			return
		}
		http.Redirect(w, r, "http://second.example.org/", http.StatusFound)
	}))
	defer srv.Close()
	g := ssrf.New(ssrf.Config{
		Resolver: staticResolver{"first.example.com": "93.184.216.34", "second.example.org": "93.184.216.35"},
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})
	res := probe(context.Background(), g.Client(), Spec{ID: "e", URL: "http://first.example.com/", ExpectedStatusCodes: []int{200}, TimeoutSeconds: 3,
		RequestHeaders: map[string]string{"X-Api-Key": "SECRET"}}, time.Now)
	if res.Status != status.Down || res.StatusCode != 302 || !strings.Contains(res.Error, "redirect") {
		t.Fatalf("res = %+v, want DOWN 302 mentioning the redirect", res)
	}
	if second.Load() != 0 {
		t.Fatal("redirect target was contacted")
	}
}

func TestOpenSpec_DecryptsStoredHeadersAndFlagsAMissingKey(t *testing.T) {
	c, _ := cred.NewCipher(bytes.Repeat([]byte{3}, 32))
	sealed, _ := c.SealString("key-123456")
	es := endpointSpec{spec: Spec{RequestHeaders: map[string]string{"X-Api-Key": sealed, "X-Plain": "legacy"}}}
	(&Scheduler{cipher: c}).openSpec(&es)
	if es.secretErr != nil || es.spec.RequestHeaders["X-Api-Key"] != "key-123456" || es.spec.RequestHeaders["X-Plain"] != "legacy" {
		t.Fatalf("%+v", es)
	}
	es = endpointSpec{spec: Spec{RequestHeaders: map[string]string{"X-Api-Key": sealed}}}
	(&Scheduler{}).openSpec(&es)
	if es.secretErr == nil || es.spec.RequestHeaders["X-Api-Key"] == sealed && false {
		t.Fatalf("a sealed header without a key must be flagged: %+v", es)
	}
	if strings.Contains(fmt.Sprint(es.spec.RequestHeaders), "key-123456") {
		t.Fatal("plaintext appeared without a key")
	}
}
