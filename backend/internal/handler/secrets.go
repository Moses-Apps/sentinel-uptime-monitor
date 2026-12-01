package handler

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

// Request headers and webhook targets are SECRETS (API keys, bearer tokens,
// tokens embedded in webhook URLs). They are stored as the user entered them
// but never returned by the API: responses carry the header NAMES with a
// mask, and a webhook URL reduced to scheme://host/<mask>. A PUT that sends
// the mask back keeps the stored value; anything else replaces it.
const secretMask = "********"

func maskHeaders(h map[string]string) map[string]string {
	out := make(map[string]string, len(h))
	for k := range h {
		out[k] = secretMask
	}
	return out
}

func lookupFold(m map[string]string, name string) (string, bool) {
	for k, v := range m {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return "", false
}

// mergeHeaders applies a client-submitted header map over the stored one:
// the mask keeps the stored value, a header the client omitted is dropped, and
// a masked name that was never stored is dropped (the mask is never persisted).
func mergeHeaders(in, stored map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		if v == secretMask {
			if sv, ok := lookupFold(stored, k); ok {
				out[k] = sv
			}
			continue
		}
		out[k] = v
	}
	return out
}

// maskURL keeps scheme and host (so the owner recognises the target) and
// hides path, query and userinfo, where tokens live.
func maskURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return secretMask
	}
	base := u.Scheme + "://" + u.Host
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil {
		return base + "/" + secretMask
	}
	return base
}

var targetURLKeys = []string{"url", "provider_url"}

func toStringMap(v any) map[string]string {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, x := range m {
		if s, ok := x.(string); ok {
			out[k] = s
		}
	}
	return out
}

// maskTarget returns a notification design's target with secrets hidden.
func maskTarget(raw json.RawMessage) json.RawMessage {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return json.RawMessage(`{}`)
	}
	for _, k := range targetURLKeys {
		if s, ok := m[k].(string); ok && s != "" {
			m[k] = maskURL(s)
		}
	}
	if h := toStringMap(m["headers"]); h != nil {
		m["headers"] = maskHeaders(h)
	}
	out, err := json.Marshal(m)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return out
}

// mergeTarget restores stored secrets wherever the client sent the mask back.
func mergeTarget(in, stored []byte) []byte {
	var m, s map[string]any
	if json.Unmarshal(in, &m) != nil || m == nil {
		return in
	}
	_ = json.Unmarshal(stored, &s)
	for _, k := range targetURLKeys {
		got, _ := m[k].(string)
		old, _ := s[k].(string)
		if got != "" && old != "" && (got == maskURL(old) || got == secretMask) {
			m[k] = old
		}
	}
	if h := toStringMap(m["headers"]); h != nil {
		m["headers"] = mergeHeaders(h, toStringMap(s["headers"]))
	}
	out, err := json.Marshal(m)
	if err != nil {
		return in
	}
	return out
}

var headerName = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$")

// forbiddenHeaders cannot be set by a monitor or webhook: they would change
// framing/routing of the outbound request or impersonate platform identity.
var forbiddenHeaders = map[string]bool{
	"host": true, "content-length": true, "transfer-encoding": true, "connection": true, "keep-alive": true,
	"upgrade": true, "te": true, "trailer": true, "expect": true, "proxy-authorization": true, "proxy-connection": true,
}

const (
	maxHeaderCount = 20
	maxHeaderValue = 2048
)

// validHeaders reports whether a user-supplied header map is safe to send.
func validHeaders(h map[string]string) bool {
	if len(h) > maxHeaderCount {
		return false
	}
	for k, v := range h {
		lk := strings.ToLower(k)
		if !headerName.MatchString(k) || forbiddenHeaders[lk] || strings.HasPrefix(lk, "x-moses-") {
			return false
		}
		if len(v) > maxHeaderValue {
			return false
		}
		for _, r := range v {
			if (r < ' ' && r != '\t') || r == 0x7f {
				return false
			}
		}
	}
	return true
}
