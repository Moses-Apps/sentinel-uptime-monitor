// Package chart renders the Helm chart with `helm template` and checks the
// platform contract: hardened pods, no placeholder credentials, no OIDC env
// that would shadow the platform's Secret, every env name rendered once.
// The tests skip (with a reason) when the helm binary is not installed.
// SENTINEL_CHART_DIR points them at another chart directory (used to prove the
// tests fail against the pre-1.1.0 chart).
package chart

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func chartDir(t *testing.T) string {
	t.Helper()
	if d := os.Getenv("SENTINEL_CHART_DIR"); d != "" {
		return d
	}
	abs, err := filepath.Abs("../../helm")
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

type doc map[string]any

func render(t *testing.T, args ...string) []doc {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm binary not installed")
	}
	cmd := exec.Command("helm", append([]string{"template", "t", chartDir(t)}, args...)...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("helm template: %v\n%s", err, errb.String())
	}
	var docs []doc
	dec := yaml.NewDecoder(&out)
	for {
		var d doc
		if err := dec.Decode(&d); err != nil {
			break
		}
		if d != nil {
			docs = append(docs, d)
		}
	}
	return docs
}

func get(v any, path ...string) any {
	for _, p := range path {
		if d, isDoc := v.(doc); isDoc {
			v = map[string]any(d)
		}
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[p]
	}
	return v
}

func workloads(docs []doc) []doc {
	var out []doc
	for _, d := range docs {
		if k, _ := d["kind"].(string); k == "Deployment" || k == "StatefulSet" {
			out = append(out, d)
		}
	}
	return out
}

var base = []string{"--set", "postgresql.auth.existingSecret=pg", "--set", "globalEnv.SENTINEL_WRITE_ROLE=oidc-admin"}

func TestChart_WorkloadsAreHardened(t *testing.T) {
	docs := render(t, base...)
	ws := workloads(docs)
	if len(ws) < 3 {
		t.Fatalf("expected frontend, backend and postgres workloads, got %d", len(ws))
	}
	for _, w := range ws {
		name, _ := get(w, "metadata", "name").(string)
		pod := get(w, "spec", "template", "spec")
		if get(pod, "automountServiceAccountToken") != false {
			t.Errorf("%s: automountServiceAccountToken must be false", name)
		}
		if get(pod, "securityContext", "runAsNonRoot") != true {
			t.Errorf("%s: pod runAsNonRoot must be true", name)
		}
		if get(pod, "securityContext", "seccompProfile", "type") != "RuntimeDefault" {
			t.Errorf("%s: pod seccomp RuntimeDefault required", name)
		}
		cs, _ := get(pod, "containers").([]any)
		if len(cs) == 0 {
			t.Fatalf("%s: no containers", name)
		}
		for _, c := range cs {
			cn, _ := get(c, "name").(string)
			sc := get(c, "securityContext")
			if get(sc, "allowPrivilegeEscalation") != false || get(sc, "readOnlyRootFilesystem") != true {
				t.Errorf("%s/%s: allowPrivilegeEscalation=false and readOnlyRootFilesystem=true required", name, cn)
			}
			drop, _ := get(sc, "capabilities", "drop").([]any)
			if len(drop) != 1 || drop[0] != "ALL" {
				t.Errorf("%s/%s: capabilities.drop must be [ALL]", name, cn)
			}
			if get(sc, "seccompProfile", "type") != "RuntimeDefault" {
				t.Errorf("%s/%s: container seccomp RuntimeDefault required", name, cn)
			}
			mounts, _ := get(c, "volumeMounts").([]any)
			hasTmp := false
			for _, m := range mounts {
				if get(m, "mountPath") == "/tmp" {
					hasTmp = true
				}
			}
			if !hasTmp {
				t.Errorf("%s/%s: writable /tmp volume required with a read-only root", name, cn)
			}
		}
	}
}

func TestChart_NoDuplicateEnvNamesAndNoOIDCShadowing(t *testing.T) {
	docs := render(t, append(base, "--set", "globalEnv.MOSES_EDGE_URL=http://edge", "--set", "env.MOSES_EDGE_URL=http://edge")...)
	for _, w := range workloads(docs) {
		pod := get(w, "spec", "template", "spec")
		cs, _ := get(pod, "containers").([]any)
		for _, c := range cs {
			seen := map[string]int{}
			env, _ := get(c, "env").([]any)
			for _, e := range env {
				n, _ := get(e, "name").(string)
				seen[n]++
				if strings.HasPrefix(n, "MOSES_OIDC_") {
					t.Errorf("chart must not render %s: an explicit env entry shadows the platform's Secret", n)
				}
			}
			for n, k := range seen {
				if k > 1 {
					t.Errorf("env %s rendered %d times", n, k)
				}
			}
		}
	}
}

func TestChart_NoPlaceholderCredentialsOrChartOwnedSecrets(t *testing.T) {
	docs := render(t, base...)
	for _, d := range docs {
		if d["kind"] == "Secret" {
			t.Errorf("chart must not create Secrets (credentials come from the platform): %v", get(d, "metadata", "name"))
		}
	}
	b, _ := yaml.Marshal(docs)
	if strings.Contains(string(b), "3lvG0ISpDuBuuV9fjNM6klyh") {
		t.Error("placeholder database password rendered")
	}
}

func TestChart_PostgresPasswordComesFromPrecreatedSecret(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm binary not installed")
	}
	// Without a precreated Secret the chart must refuse to render.
	cmd := exec.Command("helm", "template", "t", chartDir(t))
	if err := cmd.Run(); err == nil {
		t.Error("render without postgresql.auth.existingSecret must fail")
	}
}

func TestChart_OperatorKnobsReachTheBackend(t *testing.T) {
	docs := render(t, base...)
	found := false
	for _, w := range workloads(docs) {
		if get(w, "metadata", "name") == nil {
			continue
		}
		cs, _ := get(w, "spec", "template", "spec", "containers").([]any)
		for _, c := range cs {
			env, _ := get(c, "env").([]any)
			for _, e := range env {
				if get(e, "name") == "SENTINEL_WRITE_ROLE" && get(e, "value") == "oidc-admin" {
					found = true
				}
			}
		}
	}
	if !found {
		t.Error("SENTINEL_WRITE_ROLE was not rendered into a container")
	}
}

// Writes fail closed: without an operator override the chart renders the
// admin role (an EMPTY value would be the documented opt-out).
func TestChart_WriteRoleDefaultsToAdmin(t *testing.T) {
	docs := render(t, "--set", "postgresql.auth.existingSecret=pg")
	found := false
	for _, w := range workloads(docs) {
		cs, _ := get(w, "spec", "template", "spec", "containers").([]any)
		for _, c := range cs {
			env, _ := get(c, "env").([]any)
			for _, e := range env {
				if get(e, "name") == "SENTINEL_WRITE_ROLE" {
					found = true
					if get(e, "value") != "oidc-admin" {
						t.Errorf("SENTINEL_WRITE_ROLE = %v, want oidc-admin", get(e, "value"))
					}
				}
			}
		}
	}
	if !found {
		t.Error("SENTINEL_WRITE_ROLE not rendered")
	}
}
