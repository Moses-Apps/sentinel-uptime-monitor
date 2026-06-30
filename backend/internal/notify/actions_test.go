package notify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRecordingInvoker_RecordsWithoutFiring(t *testing.T) {
	out := RecordingInvoker{}.Invoke(context.Background(), ActionInvocation{Prompt: "hi"})
	if out.Status != "recorded" {
		t.Errorf("status = %q, want recorded", out.Status)
	}
	if out.Ref != "" {
		t.Errorf("recording invoker should return no ref, got %q", out.Ref)
	}
}

func TestNewInvokerFromEnv_FallsBackToRecording(t *testing.T) {
	t.Setenv(EnvPlatformActionURL, "")
	if _, ok := NewInvokerFromEnv().(RecordingInvoker); !ok {
		t.Errorf("with no URL configured, invoker should be RecordingInvoker")
	}
}

func TestHTTPInvoker_Success(t *testing.T) {
	var gotPrompt, gotConsent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if len(body) == 0 {
			t.Errorf("expected a request body")
		}
		gotPrompt = string(body)
		gotConsent = r.Header.Get("X-Moses-Consent-Token")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"invocationId":"inv-123","result":{"conversationId":"conv-9"}}`))
	}))
	defer srv.Close()

	inv := &HTTPInvoker{url: srv.URL, client: srv.Client()}
	out := inv.Invoke(context.Background(), ActionInvocation{
		ActionType: "chat_prompt", Prompt: "Endpoint down!", ConsentToken: "tok-1",
	})
	if out.Status != "invoked" {
		t.Fatalf("status = %q, want invoked (detail=%q)", out.Status, out.Detail)
	}
	if out.Ref != "inv-123" {
		t.Errorf("ref = %q, want inv-123", out.Ref)
	}
	if gotConsent != "tok-1" {
		t.Errorf("consent token header = %q, want tok-1", gotConsent)
	}
	if gotPrompt == "" {
		t.Errorf("prompt body not forwarded")
	}
}

func TestHTTPInvoker_RateLimited(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	inv := &HTTPInvoker{url: srv.URL, client: srv.Client()}
	if out := inv.Invoke(context.Background(), ActionInvocation{}); out.Status != "rate_limited" {
		t.Errorf("status = %q, want rate_limited", out.Status)
	}
}

func TestHTTPInvoker_ServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	inv := &HTTPInvoker{url: srv.URL, client: srv.Client()}
	if out := inv.Invoke(context.Background(), ActionInvocation{}); out.Status != "failed" {
		t.Errorf("status = %q, want failed", out.Status)
	}
}

// DispatchActions must refuse a transition with no outage id — the idempotency
// key is mandatory, mirroring Lane C.
func TestDispatchActions_RequiresOutageID(t *testing.T) {
	d := NewActionDispatcherWithInvoker(nil, RecordingInvoker{})
	if _, err := d.DispatchActions(context.Background(), Transition{ProfileID: "p", Kind: Down}); err == nil {
		t.Errorf("expected error for missing outage_id")
	}
}
