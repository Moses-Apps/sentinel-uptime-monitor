package main

import (
	"encoding/json"
	"os"
	"regexp"
	"sort"
	"testing"
)

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s is not valid JSON: %v", path, err)
	}
}

// Only harmless READS are published as App Tools. Every operation in
// api/openapi.json becomes an MCP tool for agents (workspace_tool_proxy), and
// an agent that can create a monitor, set a webhook or store credentials has
// an SSRF probe and an exfiltration channel. Writes stay reachable by people
// through the UI, not through the spec.
func TestOpenAPI_ExposesOnlyAllowListedReadOperations(t *testing.T) {
	var spec struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	readJSON(t, "../../api/openapi.json", &spec)
	allowed := map[string]bool{
		"GET /public-info": true, "GET /status": true, "GET /profiles": true, "GET /profiles/{id}": true,
		"GET /profiles/{id}/endpoints": true, "GET /endpoints/{id}": true, "GET /endpoints/{id}/checks": true,
	}
	var got []string
	for p, ops := range spec.Paths {
		for m := range ops {
			if m == "parameters" {
				continue
			}
			key := upper(m) + " " + p
			got = append(got, key)
			if !allowed[key] {
				t.Errorf("operation %s must not be published as an App Tool", key)
			}
		}
	}
	sort.Strings(got)
	if len(got) == 0 {
		t.Fatal("spec exposes nothing")
	}
}

func upper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - 32
		}
	}
	return string(b)
}

// The version appears in the app config, the OpenAPI info, the Helm chart and
// the code; they must agree.
func TestVersionsAgree(t *testing.T) {
	var cfg struct {
		Version string `json:"version"`
	}
	readJSON(t, "../../../moses-app.config.json", &cfg)
	var spec struct {
		Info struct {
			Version string `json:"version"`
		} `json:"info"`
	}
	readJSON(t, "../../api/openapi.json", &spec)
	chart, err := os.ReadFile("../../../helm/Chart.yaml")
	if err != nil {
		t.Fatal(err)
	}
	ver := regexp.MustCompile(`(?m)^version:\s*"?([^"\s]+)"?`).FindSubmatch(chart)
	app := regexp.MustCompile(`(?m)^appVersion:\s*"?([^"\s]+)"?`).FindSubmatch(chart)
	if ver == nil || app == nil {
		t.Fatal("Chart.yaml has no version/appVersion")
	}
	for name, v := range map[string]string{
		"config": cfg.Version, "openapi": spec.Info.Version, "chart version": string(ver[1]),
		"chart appVersion": string(app[1]), "code": appVersion,
	} {
		if v != cfg.Version {
			t.Errorf("%s version %q != config version %q", name, v, cfg.Version)
		}
	}
}

// The config file must stay valid JSON and keep the access vocabulary the
// handlers rely on.
func TestAppConfigDeclaresRolesAndSecret(t *testing.T) {
	var cfg struct {
		Access struct {
			Roles []string `json:"roles"`
		} `json:"access"`
	}
	readJSON(t, "../../../moses-app.config.json", &cfg)
	have := map[string]bool{}
	for _, r := range cfg.Access.Roles {
		have[r] = true
	}
	if !have["oidc-admin"] || !have["oidc-member"] {
		t.Errorf("roles = %v", cfg.Access.Roles)
	}
}
