package handler

import (
	"encoding/json"
	"testing"

	"github.com/moses-platform/fullstack-oidc/internal/notify"
)

func TestDesignInput_ValidateDefaults(t *testing.T) {
	in := designInput{Name: "  Alert  "}
	name, channel, trigger, target, enabled, code := in.validate(testGuard())
	if code != "" {
		t.Fatalf("unexpected error code %q", code)
	}
	if name != "Alert" {
		t.Errorf("name = %q, want trimmed Alert", name)
	}
	if channel != "in_app" {
		t.Errorf("channel default = %q, want in_app", channel)
	}
	if trigger != "both" {
		t.Errorf("trigger default = %q, want both", trigger)
	}
	if string(target) != "{}" {
		t.Errorf("target default = %q, want {}", string(target))
	}
	if !enabled {
		t.Errorf("enabled default should be true")
	}
}

func TestDesignInput_ValidateRejects(t *testing.T) {
	cases := []struct {
		name string
		in   designInput
		code string
	}{
		{"empty name", designInput{Name: "  "}, "name_required"},
		{"bad channel", designInput{Name: "x", Channel: "sms"}, "invalid_channel"},
		{"bad trigger", designInput{Name: "x", TriggerOn: "sideways"}, "invalid_trigger_on"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, _, _, _, _, code := c.in.validate(testGuard()); code != c.code {
				t.Errorf("validate code = %q, want %q", code, c.code)
			}
		})
	}
}

func TestDesignInput_PreservesValidTarget(t *testing.T) {
	in := designInput{Name: "x", Channel: "webhook", Target: json.RawMessage(`{"url":"https://hooks.example.com/x"}`)}
	_, _, _, target, _, code := in.validate(testGuard())
	if code != "" {
		t.Fatalf("unexpected code %q", code)
	}
	var parsed map[string]string
	if err := json.Unmarshal(target, &parsed); err != nil || parsed["url"] != "https://hooks.example.com/x" {
		t.Errorf("target not preserved: %s (%v)", target, err)
	}
}

func TestDesignInput_DisabledRespected(t *testing.T) {
	f := false
	if _, _, _, _, enabled, _ := (designInput{Name: "x", IsEnabled: &f}).validate(testGuard()); enabled {
		t.Errorf("is_enabled=false should be respected")
	}
}

func TestApplyVarOverrides(t *testing.T) {
	v := notify.SampleVars()
	name := "Custom"
	status := "up"
	applyVarOverrides(&v, &previewVar{EndpointName: &name, Status: &status})
	if v.EndpointName != "Custom" {
		t.Errorf("EndpointName override = %q", v.EndpointName)
	}
	if v.Status != "up" {
		t.Errorf("Status override = %q", v.Status)
	}
	// Unset fields retain the sample values.
	if v.ProfileName != notify.SampleVars().ProfileName {
		t.Errorf("ProfileName should be unchanged, got %q", v.ProfileName)
	}
}
