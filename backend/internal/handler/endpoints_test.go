package handler

import (
	"reflect"
	"testing"
)

func intPtr(n int) *int    { return &n }
func boolPtr(b bool) *bool { return &b }

func TestNormalizeEndpointInput(t *testing.T) {
	t.Run("defaults applied", func(t *testing.T) {
		v, code, ok := normalizeEndpointInput(endpointInput{Name: "API", URL: "https://example.com"})
		if !ok {
			t.Fatalf("expected ok, got code %q", code)
		}
		if v.method != "GET" {
			t.Errorf("method = %q, want GET", v.method)
		}
		if v.codesLiteral != "{200}" {
			t.Errorf("codes = %q, want {200}", v.codesLiteral)
		}
		if v.interval != defaultIntervalSeconds || v.timeout != defaultTimeoutSeconds {
			t.Errorf("interval/timeout = %d/%d, want %d/%d", v.interval, v.timeout, defaultIntervalSeconds, defaultTimeoutSeconds)
		}
		if !v.isEnabled {
			t.Errorf("isEnabled = false, want true (default)")
		}
		if v.bodyRegex != nil {
			t.Errorf("bodyRegex = %v, want nil", v.bodyRegex)
		}
		if v.headersJSON != "{}" {
			t.Errorf("headersJSON = %q, want {}", v.headersJSON)
		}
	})

	cases := []struct {
		name string
		in   endpointInput
		code string
	}{
		{"missing name", endpointInput{URL: "https://x"}, "name_required"},
		{"missing url", endpointInput{Name: "n"}, "url_required"},
		{"non-http url", endpointInput{Name: "n", URL: "ftp://x"}, "url_must_be_http"},
		{"bad method", endpointInput{Name: "n", URL: "https://x", Method: "FETCH"}, "invalid_method"},
		{"bad status code", endpointInput{Name: "n", URL: "https://x", ExpectedStatusCodes: []int{99}}, "invalid_status_code"},
		{"bad regex", endpointInput{Name: "n", URL: "https://x", ExpectedBodyRegex: "(unclosed"}, "invalid_body_regex"},
		{"interval too low", endpointInput{Name: "n", URL: "https://x", IntervalSeconds: intPtr(1)}, "invalid_interval"},
		{"timeout too high", endpointInput{Name: "n", URL: "https://x", TimeoutSeconds: intPtr(999)}, "invalid_timeout"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, code, ok := normalizeEndpointInput(tc.in)
			if ok {
				t.Fatalf("expected failure, got ok")
			}
			if code != tc.code {
				t.Errorf("code = %q, want %q", code, tc.code)
			}
		})
	}

	t.Run("valid full input", func(t *testing.T) {
		v, _, ok := normalizeEndpointInput(endpointInput{
			Name: "API", URL: "http://svc.local/health", Method: "post",
			ExpectedStatusCodes: []int{200, 204}, ExpectedBodyRegex: "ok",
			IntervalSeconds: intPtr(30), TimeoutSeconds: intPtr(5),
			RequestHeaders: map[string]string{"Authorization": "Bearer x"},
			IsEnabled:      boolPtr(false),
		})
		if !ok {
			t.Fatal("expected ok")
		}
		if v.method != "POST" {
			t.Errorf("method = %q, want POST (upper-cased)", v.method)
		}
		if v.codesLiteral != "{200,204}" {
			t.Errorf("codes = %q, want {200,204}", v.codesLiteral)
		}
		if v.isEnabled {
			t.Errorf("isEnabled = true, want false")
		}
	})
}

func TestPGIntArrayRoundTrip(t *testing.T) {
	cases := [][]int{{200}, {200, 201, 204}, {}, {500, 502, 503}}
	for _, in := range cases {
		lit := intsToPGArray(in)
		got := parsePGIntArray(lit)
		if len(in) == 0 {
			if len(got) != 0 {
				t.Errorf("empty round-trip got %v", got)
			}
			continue
		}
		if !reflect.DeepEqual(got, in) {
			t.Errorf("round-trip %v -> %q -> %v", in, lit, got)
		}
	}
}
