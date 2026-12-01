package ssrf

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func mkReq(t *testing.T, url string, hdr map[string]string) *http.Request {
	t.Helper()
	r, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	return r
}

// Secrets travel only to the origin they were configured for.
func TestCheckRedirect_UserHeadersNeverCrossAnOrigin(t *testing.T) {
	g := New(Config{})
	cases := []struct {
		name     string
		from, to string
		hdr      map[string]string
		wantStop bool // ErrUseLastResponse: the redirect is the result
	}{
		{"cross host with api key", "https://a.example.com/x", "https://b.example.org/", map[string]string{"X-Api-Key": "k"}, true},
		{"cross port with api key", "https://a.example.com/x", "https://a.example.com:8443/", map[string]string{"X-Api-Key": "k"}, true},
		{"cross scheme with api key", "http://a.example.com/x", "https://a.example.com/", map[string]string{"X-Api-Key": "k"}, true},
		{"https to http downgrade, same host, with authorization", "https://a.example.com/x", "http://a.example.com/", map[string]string{"Authorization": "Bearer t"}, true},
		{"https to http downgrade, no headers", "https://a.example.com/x", "http://a.example.com/", nil, true},
		{"same origin keeps going", "https://a.example.com/x", "https://a.example.com/y", map[string]string{"X-Api-Key": "k"}, false},
		{"cross host without user headers is followed", "https://a.example.com/x", "https://b.example.org/", map[string]string{"Content-Type": "application/json"}, false},
	}
	for _, tc := range cases {
		via := []*http.Request{mkReq(t, tc.from, tc.hdr)}
		next := mkReq(t, tc.to, tc.hdr)
		err := g.CheckRedirect(next, via)
		if tc.wantStop != errors.Is(err, http.ErrUseLastResponse) {
			t.Errorf("%s: err = %v, wantStop = %v", tc.name, err, tc.wantStop)
		}
	}
}

func TestCheckRedirect_FollowedCrossOriginHopCarriesNoUserHeaders(t *testing.T) {
	g := New(Config{})
	via := []*http.Request{mkReq(t, "https://a.example.com/x", map[string]string{"Content-Type": "application/json"})}
	next := mkReq(t, "https://b.example.org/", map[string]string{"Content-Type": "application/json", "X-Late": "v"})
	if err := g.CheckRedirect(next, via); err != nil {
		t.Fatal(err)
	}
	if next.Header.Get("X-Late") != "" {
		t.Fatal("headers other than the benign set must be dropped on a followed cross-origin hop")
	}
}

// End to end through the real client: the second host never sees the key.
func TestClient_ApiKeyIsNotSentToTheRedirectTarget(t *testing.T) {
	var secondHits, keyAtSecond atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "second.example.org" {
			secondHits.Add(1)
			if r.Header.Get("X-Api-Key") != "" {
				keyAtSecond.Add(1)
			}
			return
		}
		http.Redirect(w, r, "http://second.example.org/", http.StatusFound)
	}))
	defer srv.Close()
	g := New(Config{
		Resolver: fakeResolver{"first.example.com": {"93.184.216.34"}, "second.example.org": {"93.184.216.35"}},
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})
	req := mkReq(t, "http://first.example.com/", map[string]string{"X-Api-Key": "SECRET"})
	resp, err := g.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want the 302 returned as the result", resp.StatusCode)
	}
	if secondHits.Load() != 0 || keyAtSecond.Load() != 0 {
		t.Fatalf("second host contacted %d times, key seen %d times", secondHits.Load(), keyAtSecond.Load())
	}
}
