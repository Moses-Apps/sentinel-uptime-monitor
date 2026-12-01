package engine

// Keycloak login for PRIVATE endpoints.
//
// A private endpoint sits behind an external Keycloak-protected site. To probe
// it we must first obtain an access token from the endpoint's own Keycloak
// issuer, then call the protected URL with `Authorization: Bearer <token>`.
//
// Primary path — Resource Owner Password Credentials (ROPC) grant:
//   POST {token_endpoint}
//        grant_type=password & client_id & username & password & scope=openid
// This is the simplest server-to-server login and is what Sentinel relies on.
// The Keycloak client used MUST have "Direct access grants" enabled and be a
// public client (no client secret — we deliberately store only a client_id).
//
// Fallback — browser-style form login (authorization-code flow):
//   When the client has direct access grants DISABLED, Keycloak rejects the
//   password grant with `unauthorized_client` / "not allowed for direct access
//   grants". In that case we attempt a best-effort form login: drive the
//   login-actions form with a cookie jar and exchange the resulting code.
//
//   DOCUMENTED LIMITATION: the authorization-code flow requires a redirect_uri
//   that is whitelisted on the Keycloak client. Sentinel does not know the
//   client's registered redirect URIs, so it attempts the origin of the probed
//   URL as the redirect_uri. This succeeds only when that origin is whitelisted
//   (a common setup when the protected site IS the client). When it is not, the
//   check is marked DOWN with a clear, non-secret reason and the operator must
//   enable direct access grants on the client for monitoring to work.
//
// SECRET HYGIENE: the password and any obtained token are NEVER logged and are
// NEVER placed into returned errors. Errors carry only Keycloak's own `error` /
// `error_description` fields (which never echo the password) plus generic
// transport descriptions.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/moses-platform/fullstack-oidc/internal/ssrf"
)

// kcConfig is the non-secret half of a private endpoint's credentials.
type kcConfig struct {
	Issuer   string
	ClientID string
	Username string
}

// maxAuthBody caps how much of a Keycloak response we read, guarding against a
// hostile issuer returning an unbounded body.
const maxAuthBody = 1 << 20

// grantDisabledError signals that the ROPC (password) grant is not permitted
// for the client, so the form-login fallback should be attempted.
type grantDisabledError struct{ reason string }

func (e *grantDisabledError) Error() string { return e.reason }

// fetchToken obtains an access token for cfg using password, returning the
// token and its lifetime in seconds. It tries the password grant first and
// falls back to a form login when the grant is disabled. The returned error is
// always safe to persist/log (no secrets).
func fetchToken(ctx context.Context, client *http.Client, cfg kcConfig, password string) (token string, expiresIn int, err error) {
	tokenEndpoint, authEndpoint := discover(ctx, client, cfg.Issuer)

	token, expiresIn, err = passwordGrant(ctx, client, tokenEndpoint, cfg, password)
	if err == nil {
		return token, expiresIn, nil
	}

	var disabled *grantDisabledError
	if errors.As(err, &disabled) {
		token, expiresIn, ferr := formLogin(ctx, client, cfg, authEndpoint, tokenEndpoint, password)
		if ferr == nil {
			return token, expiresIn, nil
		}
		return "", 0, fmt.Errorf("password grant disabled for client and form-login fallback failed: %v", ferr)
	}
	return "", 0, err
}

// discover resolves the token and authorization endpoints from the issuer's
// OIDC discovery document, falling back to the conventional Keycloak paths when
// discovery is unavailable.
func discover(ctx context.Context, client *http.Client, issuer string) (tokenEndpoint, authEndpoint string) {
	base := strings.TrimRight(issuer, "/")
	tokenEndpoint = base + "/protocol/openid-connect/token"
	authEndpoint = base + "/protocol/openid-connect/auth"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/.well-known/openid-configuration", nil)
	if err != nil {
		return tokenEndpoint, authEndpoint
	}
	resp, err := client.Do(req)
	if err != nil {
		return tokenEndpoint, authEndpoint
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return tokenEndpoint, authEndpoint
	}
	var doc struct {
		TokenEndpoint         string `json:"token_endpoint"`
		AuthorizationEndpoint string `json:"authorization_endpoint"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAuthBody)).Decode(&doc); err != nil {
		return tokenEndpoint, authEndpoint
	}
	if doc.TokenEndpoint != "" {
		tokenEndpoint = doc.TokenEndpoint
	}
	if doc.AuthorizationEndpoint != "" {
		authEndpoint = doc.AuthorizationEndpoint
	}
	return tokenEndpoint, authEndpoint
}

// tokenResponse is the subset of a Keycloak token response we consume.
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
	TokenType   string `json:"token_type"`
}

// tokenError is Keycloak's RFC 6749 error envelope.
type tokenError struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

// passwordGrant performs the ROPC grant. On a disabled-grant rejection it
// returns *grantDisabledError so the caller can attempt the fallback.
func passwordGrant(ctx context.Context, client *http.Client, tokenEndpoint string, cfg kcConfig, password string) (string, int, error) {
	form := url.Values{
		"grant_type": {"password"},
		"client_id":  {cfg.ClientID},
		"username":   {cfg.Username},
		"password":   {password},
		"scope":      {"openid"},
	}
	resp, body, err := postForm(ctx, client, tokenEndpoint, form)
	if err != nil {
		return "", 0, fmt.Errorf("keycloak token request failed: %s", ssrf.ClassifyError(err))
	}

	if resp.StatusCode == http.StatusOK {
		var tr tokenResponse
		if err := json.Unmarshal(body, &tr); err != nil || tr.AccessToken == "" {
			return "", 0, errors.New("keycloak returned an unparseable token response")
		}
		return tr.AccessToken, tr.ExpiresIn, nil
	}

	te := parseTokenError(body)
	if isGrantDisabled(te) {
		return "", 0, &grantDisabledError{reason: safeAuthReason(te)}
	}
	return "", 0, fmt.Errorf("keycloak auth failed: %s", safeAuthReason(te))
}

// isGrantDisabled reports whether the token error means the password grant is
// not permitted for this client (so the form-login fallback is warranted).
func isGrantDisabled(te tokenError) bool {
	if te.Error == "unauthorized_client" {
		return true
	}
	d := strings.ToLower(te.ErrorDescription)
	return strings.Contains(d, "direct access grants") ||
		strings.Contains(d, "not allowed for direct") ||
		strings.Contains(d, "direct grant")
}

// safeAuthReason renders a non-secret, human-readable reason from a Keycloak
// error envelope. It never contains credentials.
func safeAuthReason(te tokenError) string {
	return truncateReason(rawAuthReason(te))
}

// maxReasonLen bounds how much remote-controlled text a failed login can put
// into check history (the issuer is user-configured, so its text is untrusted).
const maxReasonLen = 160

func truncateReason(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < ' ' || r == 0x7f {
			r = ' '
		}
		b.WriteRune(r)
		if b.Len() >= maxReasonLen {
			return b.String() + "..."
		}
	}
	return b.String()
}

func rawAuthReason(te tokenError) string {
	switch {
	case te.Error != "" && te.ErrorDescription != "":
		return te.Error + ": " + te.ErrorDescription
	case te.Error != "":
		return te.Error
	case te.ErrorDescription != "":
		return te.ErrorDescription
	default:
		return "unexpected response from keycloak"
	}
}

func parseTokenError(body []byte) tokenError {
	var te tokenError
	_ = json.Unmarshal(body, &te)
	return te
}

// formLogin is the best-effort authorization-code fallback used when the
// password grant is disabled. See the package doc comment for its documented
// limitation around redirect_uri whitelisting.
func formLogin(ctx context.Context, base *http.Client, cfg kcConfig, authEndpoint, tokenEndpoint, password string) (string, int, error) {
	redirectURI := originOf(cfg.Issuer)
	if redirectURI == "" {
		return "", 0, errors.New("cannot derive a redirect_uri for the authorization-code flow")
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		return "", 0, errors.New("failed to initialise auth session")
	}
	// A dedicated client carrying the cookie jar; stop following redirects so we
	// can capture the authorization code from the Location header.
	var captured *url.URL
	client := &http.Client{
		Transport: base.Transport,
		Jar:       jar,
		Timeout:   20 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Query().Get("code") != "" || req.URL.Query().Get("error") != "" {
				captured = req.URL
				return http.ErrUseLastResponse
			}
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}

	authURL := authEndpoint + "?" + url.Values{
		"client_id":     {cfg.ClientID},
		"response_type": {"code"},
		"scope":         {"openid"},
		"redirect_uri":  {redirectURI},
		"state":         {"sentinel"},
	}.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, authURL, nil)
	if err != nil {
		return "", 0, errors.New("failed to build authorization request")
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("authorization request failed: %s", ssrf.ClassifyError(err))
	}
	page, _ := io.ReadAll(io.LimitReader(resp.Body, maxAuthBody))
	resp.Body.Close()

	action := loginFormAction(string(page))
	if action == "" {
		return "", 0, errors.New("could not locate the keycloak login form")
	}
	action = resolveRef(resp.Request.URL, action)

	login := url.Values{"username": {cfg.Username}, "password": {password}}
	resp2, _, err := postForm(ctx, client, action, login)
	if err != nil {
		return "", 0, fmt.Errorf("login form submission failed: %s", ssrf.ClassifyError(err))
	}
	if loc := resp2.Header.Get("Location"); loc != "" {
		if u, perr := url.Parse(loc); perr == nil && u.Query().Get("code") != "" {
			captured = u
		}
	}
	if captured == nil || captured.Query().Get("code") == "" {
		return "", 0, errors.New("login did not yield an authorization code (check client redirect URIs)")
	}

	exch := url.Values{
		"grant_type":   {"authorization_code"},
		"client_id":    {cfg.ClientID},
		"code":         {captured.Query().Get("code")},
		"redirect_uri": {redirectURI},
	}
	resp3, body, err := postForm(ctx, client, tokenEndpoint, exch)
	if err != nil {
		return "", 0, fmt.Errorf("code exchange failed: %s", ssrf.ClassifyError(err))
	}
	if resp3.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("code exchange rejected: %s", safeAuthReason(parseTokenError(body)))
	}
	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil || tr.AccessToken == "" {
		return "", 0, errors.New("keycloak returned an unparseable token response")
	}
	return tr.AccessToken, tr.ExpiresIn, nil
}

// postForm POSTs url-encoded form values and returns the response plus its
// (bounded) body. The caller owns interpreting the status code.
func postForm(ctx context.Context, client *http.Client, endpoint string, form url.Values) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxAuthBody))
	return resp, body, nil
}

var formActionRe = regexp.MustCompile(`(?is)<form[^>]*\saction="([^"]+)"`)

// loginFormAction extracts the action URL of the first <form> in a Keycloak
// login page. It returns "" when no form is present.
func loginFormAction(html string) string {
	m := formActionRe.FindStringSubmatch(html)
	if len(m) < 2 {
		return ""
	}
	return htmlUnescapeAmp(m[1])
}

// htmlUnescapeAmp undoes the only entity Keycloak emits in form action URLs.
func htmlUnescapeAmp(s string) string { return strings.ReplaceAll(s, "&amp;", "&") }

// resolveRef resolves a possibly-relative href against the page URL.
func resolveRef(base *url.URL, ref string) string {
	u, err := url.Parse(ref)
	if err != nil {
		return ref
	}
	if base == nil {
		return ref
	}
	return base.ResolveReference(u).String()
}

// originOf returns the scheme://host origin of a URL, or "" if it cannot parse.
func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
