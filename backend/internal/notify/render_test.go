package notify

import (
	"testing"
	"time"
)

func sampleVars() Vars {
	return Vars{
		EndpointName:   "API",
		EndpointURL:    "https://api.example.com",
		Status:         "down",
		OutageDuration: "5m00s",
		ProfileName:    "Prod",
		CheckedAt:      "2026-06-30T12:00:00Z",
	}
}

func TestRender_InterpolatesKnownVariables(t *testing.T) {
	tmpl := "{{endpoint.name}} is {{status}} ({{endpoint.url}}) for {{outage.duration}} on {{profile.name}} at {{checked_at}}"
	got := Render(tmpl, sampleVars())
	want := "API is down (https://api.example.com) for 5m00s on Prod at 2026-06-30T12:00:00Z"
	if got != want {
		t.Fatalf("Render = %q, want %q", got, want)
	}
}

func TestRender_ToleratesWhitespaceInPlaceholders(t *testing.T) {
	if got := Render("{{  status  }}", sampleVars()); got != "down" {
		t.Fatalf("Render with padded placeholder = %q, want %q", got, "down")
	}
}

func TestRender_UnknownPlaceholderBecomesEmpty(t *testing.T) {
	// An unrecognised variable must NOT echo the raw template back (no leak),
	// and must not execute anything — it renders as empty.
	if got := Render("a{{secret.value}}b", sampleVars()); got != "ab" {
		t.Fatalf("Render unknown var = %q, want %q", got, "ab")
	}
}

func TestRender_PlainTextUntouched(t *testing.T) {
	if got := Render("no placeholders here", sampleVars()); got != "no placeholders here" {
		t.Fatalf("plain text changed: %q", got)
	}
}

func TestFormatDuration(t *testing.T) {
	cases := []struct {
		in   time.Duration
		want string
	}{
		{0, "0s"},
		{500 * time.Millisecond, "0s"},
		{45 * time.Second, "45s"},
		{5 * time.Minute, "5m00s"},
		{5*time.Minute + 12*time.Second, "5m12s"},
		{time.Hour + 3*time.Minute, "1h03m"},
		{-1 * time.Second, "0s"},
	}
	for _, c := range cases {
		if got := FormatDuration(c.in); got != c.want {
			t.Errorf("FormatDuration(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestKindMatches(t *testing.T) {
	cases := []struct {
		kind    Kind
		trigger string
		want    bool
	}{
		{Down, "down", true},
		{Down, "up", false},
		{Down, "both", true},
		{Up, "up", true},
		{Up, "down", false},
		{Up, "both", true},
	}
	for _, c := range cases {
		if got := c.kind.Matches(c.trigger); got != c.want {
			t.Errorf("Kind(%s).Matches(%q) = %v, want %v", c.kind, c.trigger, got, c.want)
		}
	}
}

func TestTransitionVars_FormatsAndDefaultsCheckedAt(t *testing.T) {
	tr := Transition{
		Kind:         Up,
		EndpointName: "Web",
		EndpointURL:  "https://web",
		Duration:     90 * time.Second,
		// CheckedAt intentionally zero → defaults to now (non-empty RFC3339).
	}
	v := tr.vars("MyProfile")
	if v.Status != "up" {
		t.Errorf("Status = %q, want up", v.Status)
	}
	if v.OutageDuration != "1m30s" {
		t.Errorf("OutageDuration = %q, want 1m30s", v.OutageDuration)
	}
	if v.ProfileName != "MyProfile" {
		t.Errorf("ProfileName = %q", v.ProfileName)
	}
	if _, err := time.Parse(time.RFC3339, v.CheckedAt); err != nil {
		t.Errorf("CheckedAt %q not RFC3339: %v", v.CheckedAt, err)
	}
}

func TestNopDispatcher_DoesNothing(t *testing.T) {
	if err := (NopDispatcher{}).OnTransition(nil, Transition{}); err != nil {
		t.Errorf("NopDispatcher returned error: %v", err)
	}
}
