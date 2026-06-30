package engine

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/moses-platform/fullstack-oidc/internal/status"
)

func TestDecide(t *testing.T) {
	cases := []struct {
		name       string
		spec       Spec
		statusCode int
		body       string
		transport  error
		wantStatus status.CheckStatus
		wantCode   int
		wantErr    bool
	}{
		{
			name:       "expected status, no body check, is up",
			spec:       Spec{ExpectedStatusCodes: []int{200}},
			statusCode: 200,
			wantStatus: status.Up,
			wantCode:   200,
		},
		{
			name:       "status in multi-value set is up",
			spec:       Spec{ExpectedStatusCodes: []int{200, 201, 204}},
			statusCode: 204,
			wantStatus: status.Up,
			wantCode:   204,
		},
		{
			name:       "unexpected status is down",
			spec:       Spec{ExpectedStatusCodes: []int{200}},
			statusCode: 500,
			wantStatus: status.Down,
			wantCode:   500,
			wantErr:    true,
		},
		{
			name:       "matching body regex is up",
			spec:       Spec{ExpectedStatusCodes: []int{200}, ExpectedBodyRegex: `"status"\s*:\s*"ok"`},
			statusCode: 200,
			body:       `{"status": "ok"}`,
			wantStatus: status.Up,
			wantCode:   200,
		},
		{
			name:       "expected status but body mismatch is down",
			spec:       Spec{ExpectedStatusCodes: []int{200}, ExpectedBodyRegex: `healthy`},
			statusCode: 200,
			body:       `degraded`,
			wantStatus: status.Down,
			wantCode:   200,
			wantErr:    true,
		},
		{
			name:       "transport error is down with zero code",
			spec:       Spec{ExpectedStatusCodes: []int{200}},
			transport:  errors.New("dial tcp: connection refused"),
			wantStatus: status.Down,
			wantCode:   0,
			wantErr:    true,
		},
		{
			name:       "invalid regex is down",
			spec:       Spec{ExpectedStatusCodes: []int{200}, ExpectedBodyRegex: `(unclosed`},
			statusCode: 200,
			body:       `whatever`,
			wantStatus: status.Down,
			wantCode:   200,
			wantErr:    true,
		},
		{
			name:       "empty expected set is down (never silently up)",
			spec:       Spec{ExpectedStatusCodes: nil},
			statusCode: 200,
			wantStatus: status.Down,
			wantCode:   200,
			wantErr:    true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Decide(tc.spec, tc.statusCode, []byte(tc.body), tc.transport)
			if got.Status != tc.wantStatus {
				t.Errorf("Status = %q, want %q", got.Status, tc.wantStatus)
			}
			if got.StatusCode != tc.wantCode {
				t.Errorf("StatusCode = %d, want %d", got.StatusCode, tc.wantCode)
			}
			if (got.Error != "") != tc.wantErr {
				t.Errorf("Error = %q, wantErr = %v", got.Error, tc.wantErr)
			}
		})
	}
}

func TestProbeLive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Probe") != "yes" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	clock := time.Unix(0, 0)
	now := func() time.Time { clock = clock.Add(5 * time.Millisecond); return clock }

	spec := Spec{
		ID:                  "e1",
		URL:                 srv.URL,
		Method:              http.MethodGet,
		ExpectedStatusCodes: []int{200},
		ExpectedBodyRegex:   `"status":"ok"`,
		TimeoutSeconds:      5,
		RequestHeaders:      map[string]string{"X-Probe": "yes"},
	}
	res := probe(context.Background(), srv.Client(), spec, now)
	if res.Status != status.Up {
		t.Fatalf("expected up, got %q (err=%q)", res.Status, res.Error)
	}
	if res.StatusCode != 200 {
		t.Fatalf("expected code 200, got %d", res.StatusCode)
	}
	if res.LatencyMS <= 0 {
		t.Fatalf("expected positive latency, got %d", res.LatencyMS)
	}
}

func TestProbeMissingHeaderIsDown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	spec := Spec{
		ID:                  "e1",
		URL:                 srv.URL,
		ExpectedStatusCodes: []int{200},
		TimeoutSeconds:      5,
	}
	res := probe(context.Background(), srv.Client(), spec, time.Now)
	if res.Status != status.Down {
		t.Fatalf("expected down, got %q", res.Status)
	}
	if res.StatusCode != 403 {
		t.Fatalf("expected code 403, got %d", res.StatusCode)
	}
}
