package handler

import "testing"

func TestNormalizeCredentialInput(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		v, code, ok := normalizeCredentialInput(testGuard(), credentialInput{
			KeycloakIssuer:   "  https://kc.example.com/realms/app ",
			KeycloakClientID: " sentinel ",
			Username:         " alice ",
			Password:         "hunter2",
		})
		if !ok {
			t.Fatalf("expected ok, got code %q", code)
		}
		if v.issuer != "https://kc.example.com/realms/app" {
			t.Errorf("issuer = %q (should be trimmed)", v.issuer)
		}
		if v.clientID != "sentinel" || v.username != "alice" {
			t.Errorf("clientID/username = %q/%q", v.clientID, v.username)
		}
		if v.password != "hunter2" {
			t.Errorf("password should be taken verbatim, got %q", v.password)
		}
	})

	cases := []struct {
		name string
		in   credentialInput
		code string
	}{
		{"missing issuer", credentialInput{KeycloakClientID: "c", Username: "u", Password: "p"}, "issuer_required"},
		{"non-http issuer", credentialInput{KeycloakIssuer: "kc.example.com", KeycloakClientID: "c", Username: "u", Password: "p"}, "issuer_must_be_http"},
		{"missing client", credentialInput{KeycloakIssuer: "https://kc.example.com", Username: "u", Password: "p"}, "client_id_required"},
		{"missing username", credentialInput{KeycloakIssuer: "https://kc.example.com", KeycloakClientID: "c", Password: "p"}, "username_required"},
		{"missing password", credentialInput{KeycloakIssuer: "https://kc.example.com", KeycloakClientID: "c", Username: "u"}, "password_required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, code, ok := normalizeCredentialInput(testGuard(), tc.in)
			if ok {
				t.Fatal("expected failure")
			}
			if code != tc.code {
				t.Errorf("code = %q, want %q", code, tc.code)
			}
		})
	}
}
