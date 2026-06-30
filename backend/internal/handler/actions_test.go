package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/moses-platform/fullstack-oidc/internal/oidcauth"
)

func TestActionInput_ValidateDefaults(t *testing.T) {
	in := actionInput{Name: "  Start chat  "}
	name, actionType, trigger, enabled, rate, code := in.validate()
	if code != "" {
		t.Fatalf("unexpected error code %q", code)
	}
	if name != "Start chat" {
		t.Errorf("name = %q, want trimmed", name)
	}
	if actionType != "chat_prompt" {
		t.Errorf("action_type default = %q, want chat_prompt", actionType)
	}
	if trigger != "down" {
		t.Errorf("trigger default = %q, want down", trigger)
	}
	if !enabled {
		t.Errorf("enabled default should be true")
	}
	if rate != defaultActionRateLimitPerHour {
		t.Errorf("rate default = %d, want %d", rate, defaultActionRateLimitPerHour)
	}
}

func TestActionInput_ValidateRejects(t *testing.T) {
	bad := -1
	cases := []struct {
		name string
		in   actionInput
		code string
	}{
		{"empty name", actionInput{Name: "  "}, "name_required"},
		{"bad type", actionInput{Name: "x", ActionType: "launch_agent"}, "invalid_action_type"},
		{"bad trigger", actionInput{Name: "x", TriggerOn: "both"}, "invalid_trigger_on"},
		{"negative rate", actionInput{Name: "x", RateLimitPerHour: &bad}, "invalid_rate_limit"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, _, _, _, _, code := c.in.validate(); code != c.code {
				t.Errorf("validate code = %q, want %q", code, c.code)
			}
		})
	}
}

// withIdentityReq builds a request carrying an Identity and an {id} path value,
// as the router + oidcauth middleware would.
func withIdentityReq(id oidcauth.Identity, actionID string) *http.Request {
	r := httptest.NewRequest("POST", "/api/v1/actions/"+actionID+"/approve", nil)
	r.SetPathValue("id", actionID)
	return r.WithContext(oidcauth.ContextWithIdentity(r.Context(), id))
}

// Approve must 403 a signed-in user who lacks the oidc-admin role — the
// server-side admin gate, BEFORE any DB work.
func TestApprove_ForbidsNonAdmin(t *testing.T) {
	h := &ActionsHandler{} // db unused: adminOwner rejects before touching it
	rec := httptest.NewRecorder()
	h.Approve(rec, withIdentityReq(oidcauth.Identity{
		Authenticated: true, Source: "session", Subject: "user-1",
		Roles: []string{"oidc-member"},
	}, "00000000-0000-0000-0000-000000000001"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

// Unapprove is equally admin-gated.
func TestUnapprove_ForbidsNonAdmin(t *testing.T) {
	h := &ActionsHandler{}
	rec := httptest.NewRecorder()
	h.Unapprove(rec, withIdentityReq(oidcauth.Identity{
		Authenticated: true, Source: "session", Subject: "user-1",
		Roles: nil,
	}, "00000000-0000-0000-0000-000000000001"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

// The pod-to-pod header-trust path carries no app roles, so approval is 403'd —
// approving an action is a human-admin concern, never a pod-to-pod one.
func TestApprove_ForbidsHeaderTrustCaller(t *testing.T) {
	h := &ActionsHandler{}
	rec := httptest.NewRecorder()
	h.Approve(rec, withIdentityReq(oidcauth.Identity{
		Authenticated: true, Source: "moses-headers", Subject: "pod-caller",
	}, "00000000-0000-0000-0000-000000000001"))
	if rec.Code != http.StatusForbidden {
		t.Errorf("header-trust caller status = %d, want 403", rec.Code)
	}
}

// An unauthenticated caller gets 401, not 403.
func TestApprove_RequiresAuth(t *testing.T) {
	h := &ActionsHandler{}
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/v1/actions/x/approve", nil)
	r.SetPathValue("id", "x")
	h.Approve(rec, r) // no identity in context
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}
