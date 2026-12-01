package notify

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/moses-platform/fullstack-oidc/internal/ssrf"
)

type pubResolver struct{}

func (pubResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if host == "hooks.example.com" {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func TestPost_RefusesInternalTargetsAndNeverEchoesTheURL(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	d := NewDBDispatcherWithGuard(nil, ssrf.New(ssrf.Config{Resolver: pubResolver{}}))
	for _, u := range []string{srv.URL + "/hook?token=SECRET", "http://169.254.169.254/x", "http://moses-backend:8080/x"} {
		status, detail := d.post(context.Background(), u, nil, map[string]string{"a": "b"})
		if status != "failed" || detail != "target address not allowed" {
			t.Errorf("%s: status=%q detail=%q", u, status, detail)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("internal target contacted %d times", hits.Load())
	}
}

func TestPost_SuccessAndFailureDetailsCarryNoURLOrQuery(t *testing.T) {
	var code atomic.Int32
	code.Store(200)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(int(code.Load())) }))
	defer srv.Close()
	g := ssrf.New(ssrf.Config{Resolver: pubResolver{}, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}})
	d := NewDBDispatcherWithGuard(nil, g)
	status, detail := d.post(context.Background(), "http://hooks.example.com/services/T0/B0/SECRETTOKEN", nil, map[string]string{})
	if status != "delivered" || strings.Contains(detail, "SECRETTOKEN") || strings.Contains(detail, "services") {
		t.Fatalf("delivered: status=%q detail=%q", status, detail)
	}
	code.Store(500)
	status, detail = d.post(context.Background(), "http://hooks.example.com/services/T0/B0/SECRETTOKEN", nil, map[string]string{})
	if status != "failed" || strings.Contains(detail, "SECRETTOKEN") || !strings.Contains(detail, "500") {
		t.Fatalf("failed: status=%q detail=%q", status, detail)
	}
}

func TestPost_RejectsHeaderInjection(t *testing.T) {
	d := NewDBDispatcherWithGuard(nil, ssrf.New(ssrf.Config{Resolver: pubResolver{}}))
	status, _ := d.post(context.Background(), "https://hooks.example.com/x", map[string]string{"Host": "evil", "X-A": "v\r\nX-B: w"}, map[string]string{})
	if status != "failed" {
		t.Fatalf("status = %q, want failed", status)
	}
}
