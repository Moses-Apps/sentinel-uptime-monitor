package notify

import (
	"strings"
	"testing"
)

// A failed delivery must be visible to the caller of OnTransition (which
// surfaces it in the in-app feed), not only buried in notification_deliveries.
func TestFailureSummary(t *testing.T) {
	if err := failureSummary([]DeliveryResult{{Name: "a", Status: "delivered"}, {Name: "b", Status: "deduped"}, {Name: "c", Status: "skipped"}}); err != nil {
		t.Fatalf("no failure expected: %v", err)
	}
	err := failureSummary([]DeliveryResult{{Name: "Pager hook", Channel: "webhook", Status: "failed", Detail: "target address not allowed"}, {Name: "ok", Status: "delivered"}})
	if err == nil || !strings.Contains(err.Error(), "Pager hook") || !strings.Contains(err.Error(), "target address not allowed") {
		t.Fatalf("err = %v", err)
	}
}

// Webhook bodies and platform-action prompts are rendered from the transition;
// a monitor URL's query string (tokens) and userinfo must never be included.
func TestTransition_EndpointURLCarriesNoQueryOrUserinfo(t *testing.T) {
	cases := map[string]string{
		"https://user:pw@api.example.com/health?token=SECRET&x=1#frag": "https://api.example.com/health",
		"https://api.example.com:8443/a/b?k=v":                         "https://api.example.com:8443/a/b",
		"https://api.example.com":                                      "https://api.example.com",
		"not a url ?token=SECRET":                                      "",
	}
	for in, want := range cases {
		v := Transition{EndpointURL: in}.vars("p")
		if v.EndpointURL != want {
			t.Errorf("%q -> %q, want %q", in, v.EndpointURL, want)
		}
		body := Render("{{endpoint.url}}", v)
		if strings.Contains(body, "SECRET") || strings.Contains(body, "pw@") {
			t.Errorf("rendered body leaks: %q", body)
		}
	}
}
