package oidcauth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

// SessionCookieName is the app-host-scoped session cookie. It is
// HttpOnly (no JS access — BFF: the browser never touches the token)
// and, by default, Secure.
const SessionCookieName = "moses_app_session"

// stateCookieName is the prefix for the short-lived cookies that carry an
// OIDC `state` nonce and PKCE verifier across the authorize redirect. Each
// in-flight authorization request gets its OWN cookie, named
// stateCookieName[_<appSuffix>]_<state>, so concurrent flows (e.g. several
// silent-SSO probes fired on page load) do NOT overwrite one another. Each
// callback reads back the cookie keyed by ITS OWN state and is cleared
// independently. See stateCookieNameFor.
const stateCookieName = "moses_app_oidc_state"

// SameSite=Lax is the chosen value for the session cookie.
//
// WHY Lax (documented per the ticket):
//
//   - The Moses Manager iframe embeds the app at a SAME-SITE sub-path
//     (`/apps/<tenant>/<slug>/` on the very same host as Manager). A
//     same-site subframe is, for cookie purposes, same-site — Lax
//     cookies ARE sent on its requests, including its top-level
//     document load and its same-origin `fetch`/XHR. So Lax works for
//     the in-iframe case here.
//   - On a standalone custom hostname the app is the top-level
//     document; Lax cookies are always sent same-origin. Works.
//   - SameSite=None would be required only if the app were embedded
//     cross-site (a different registrable domain than the embedder),
//     and None additionally MANDATES Secure — which breaks plain-HTTP
//     local dev. Moses embeds same-site, so None buys nothing and
//     costs CSRF surface + a hard Secure requirement.
//   - SameSite=Strict would drop the cookie on the cross-site
//     top-level navigation BACK from Keycloak to `/auth/callback`
//     after login, silently breaking the auth-code round-trip. The
//     state cookie below works around that for the handshake, but Lax
//     keeps the steady-state session cookie present on the post-login
//     redirect too.
//
// Net: Lax is the correct, browser-default-aligned choice for a
// same-site-embedded BFF. The callback handshake's cross-site return
// is covered because the `state` cookie is also Lax and IS sent on the
// top-level GET navigation from Keycloak back to /auth/callback.
const sessionSameSite = http.SameSiteLaxMode

// Session is the server-side-validated session payload. It is the
// minimal projection of the validated ID token the app needs — never
// the raw token. Stored signed (HMAC) inside the cookie value; the
// browser cannot read or forge it.
type Session struct {
	Subject  string   `json:"sub"`
	Email    string   `json:"email"`
	Name     string   `json:"name"`
	Username string   `json:"username"`
	Roles    []string `json:"roles"` // resource_access.<client>.roles snapshot
	Expiry   int64    `json:"exp"`   // unix seconds — session hard expiry
	IssuedAt int64    `json:"iat"`

	// AccessExpiry is the underlying OIDC access/ID-token expiry (unix
	// seconds). It is SOONER than Expiry whenever a refresh token is held:
	// the BFF session lives as long as the refresh token (capped 8h), but the
	// access token expires every ~15 min. When `now` reaches AccessExpiry the
	// middleware silently refreshes the token set before serving. Zero when
	// not tracked (legacy / no token info).
	AccessExpiry int64 `json:"aexp,omitempty"`

	// RefreshToken is the OIDC refresh token, AES-GCM ENCRYPTED at rest in the
	// cookie (the cookie is HMAC-signed but its payload is otherwise readable,
	// so the refresh token is encrypted, never stored in clear). Empty when the
	// IdP issued no refresh token — the session then behaves as a short-lived,
	// non-refreshable session (legacy behaviour).
	RefreshToken string `json:"rtok,omitempty"`

	// RefreshExpiry is the refresh token's own expiry (unix seconds); it is the
	// upper bound the session Expiry is capped to.
	RefreshExpiry int64 `json:"rexp,omitempty"`
}

// refreshSkew renews the access token slightly BEFORE it actually expires so a
// request landing right on the boundary is not racing the IdP's clock.
const refreshSkew = 30 * time.Second

// Valid reports whether the session is structurally usable and unexpired.
func (s *Session) Valid(now time.Time) bool {
	if s == nil || s.Subject == "" || s.Expiry == 0 {
		return false
	}
	return now.Before(time.Unix(s.Expiry, 0))
}

// NeedsRefresh reports whether the session is still valid but its underlying
// access token has reached (or is within refreshSkew of) its expiry AND a
// refresh token is held — i.e. the middleware should silently renew the token
// set before serving. Sessions without a refresh token never need a refresh.
func (s *Session) NeedsRefresh(now time.Time) bool {
	if s == nil || s.RefreshToken == "" || s.AccessExpiry == 0 {
		return false
	}
	return now.Add(refreshSkew).After(time.Unix(s.AccessExpiry, 0))
}

// cookiePath returns the Path attribute for the app's cookies. It is ALWAYS
// "/" so the session is returned on every path the app occupies on a host —
// root on a custom (apex) hostname, the /apps/<tenant>/<slug>/ subpath on the
// platform host. Cross-app isolation on a shared host is provided by the
// per-app cookie NAME (Config.sessionCookieName / stateCookieName), not by Path.
func cookiePath(string) string { return "/" }

// sessionCookieVersion prefixes the sealed format so a future codec change
// (and the legacy HMAC cookies of earlier versions) can be told apart cheaply.
const sessionCookieVersion = "v2"

// sessionAAD separates session cookies from the refresh-token ciphertexts
// that share the key derivation.
var sessionAAD = []byte("oidcauth/session/v2")

// encodeSession serializes + AES-256-GCM encrypts a Session into a cookie
// value:
//
//	"v2." base64url(nonce || ciphertext)
//
// GCM is an AEAD: the value is confidential (identity, roles and the refresh
// token are not readable by the browser) and tamper-proof (a different
// subject cannot be forged). Ported from the fullstack-oidc template; the
// refresh token additionally keeps its own inner encryption (see
// encryptToken). Legacy HMAC-signed cookies fail decodeSession and simply
// trigger one re-login.
func encodeSession(s *Session, secret []byte) (string, error) {
	payload, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	aead, err := tokenAEAD(secret)
	if err != nil {
		return "", err
	}
	nonce := randomBytes(aead.NonceSize())
	sealed := aead.Seal(nonce, nonce, payload, sessionAAD)
	return sessionCookieVersion + "." + base64.RawURLEncoding.EncodeToString(sealed), nil
}

// decodeSession authenticates + decrypts the Session. A tampered, wrong-key
// or legacy-format value fails.
func decodeSession(value string, secret []byte) (*Session, error) {
	parts := strings.SplitN(value, ".", 2)
	if len(parts) != 2 || parts[0] != sessionCookieVersion {
		return nil, errors.New("oidcauth: unrecognised session cookie format")
	}
	sealed, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("oidcauth: session cookie not base64url")
	}
	aead, err := tokenAEAD(secret)
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize() {
		return nil, errors.New("oidcauth: session cookie too short")
	}
	payload, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], sessionAAD)
	if err != nil {
		return nil, errors.New("oidcauth: session cookie authentication failed")
	}
	var s Session
	if err := json.Unmarshal(payload, &s); err != nil {
		return nil, errors.New("oidcauth: session cookie payload not JSON")
	}
	return &s, nil
}

// setSessionCookie writes the signed session cookie. HttpOnly, Path=/,
// SameSite=Lax (see sessionSameSite), Secure unless explicitly disabled for
// local dev. Cookie name is per-app (Config.sessionCookieName) so co-tenant
// apps on the same host do not collide when all share Path=/.
func setSessionCookie(w http.ResponseWriter, cfg Config, s *Session) error {
	value, err := encodeSession(s, cfg.CookieSecret)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     cfg.sessionCookieName(),
		Value:    value,
		Path:     cookiePath(cfg.BasePath),
		HttpOnly: true,
		Secure:   cfg.SecureCookie,
		SameSite: sessionSameSite,
		Expires:  time.Unix(s.Expiry, 0),
		MaxAge:   int(time.Until(time.Unix(s.Expiry, 0)).Seconds()),
	})
	return nil
}

// clearSessionCookie expires the session cookie (used by /auth/logout).
func clearSessionCookie(w http.ResponseWriter, cfg Config) {
	http.SetCookie(w, &http.Cookie{
		Name:     cfg.sessionCookieName(),
		Value:    "",
		Path:     cookiePath(cfg.BasePath),
		HttpOnly: true,
		Secure:   cfg.SecureCookie,
		SameSite: sessionSameSite,
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
	})
}

// readSessionCookie extracts and verifies the session from a request.
func readSessionCookie(r *http.Request, cfg Config) (*Session, error) {
	c, err := r.Cookie(cfg.sessionCookieName())
	if err != nil {
		return nil, err
	}
	return decodeSession(c.Value, cfg.CookieSecret)
}

// --- OIDC handshake state cookie -------------------------------------

// handshakeState bundles the data the callback handler needs to finish
// the auth-code exchange: the CSRF `state` nonce, the PKCE code
// verifier, and where to send the user afterwards.
type handshakeState struct {
	State        string `json:"state"`
	CodeVerifier string `json:"cv"`
	ReturnTo     string `json:"rt"`
	Prompt       string `json:"p"`  // "none" for the silent-SSO attempt
	Nonce        string `json:"nc"` // OIDC nonce sent on the authorization request
}

// stateCookieNameFor returns the per-state handshake cookie name. Keying the
// cookie by the (server-generated, random) `state` value lets multiple
// authorization requests be in flight at once without clobbering each other —
// the fix for the concurrent silent-SSO 400 race. The base name is still
// app-namespaced via cfg.stateCookieName() so co-tenant apps on a shared host
// stay isolated.
func stateCookieNameFor(cfg Config, state string) string {
	return cfg.stateCookieName() + "_" + state
}

// setStateCookie writes the short-lived (10 min) handshake cookie for hs.State.
// It is also Lax so it survives the top-level redirect back from Keycloak.
func setStateCookie(w http.ResponseWriter, cfg Config, hs *handshakeState) error {
	payload, err := json.Marshal(hs)
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, cfg.CookieSecret)
	mac.Write(payload)
	signed := base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	http.SetCookie(w, &http.Cookie{
		Name:     stateCookieNameFor(cfg, hs.State),
		Value:    signed,
		Path:     cookiePath(cfg.BasePath),
		HttpOnly: true,
		Secure:   cfg.SecureCookie,
		SameSite: sessionSameSite,
		MaxAge:   600,
	})
	return nil
}

// readStateCookie verifies and decodes the handshake cookie for the given
// `state`. Returns an error when no cookie matches that state (unknown,
// expired, replayed, or already consumed) or when the signature fails.
func readStateCookie(r *http.Request, cfg Config, state string) (*handshakeState, error) {
	c, err := r.Cookie(stateCookieNameFor(cfg, state))
	if err != nil {
		return nil, err
	}
	parts := strings.SplitN(c.Value, ".", 2)
	if len(parts) != 2 {
		return nil, errors.New("oidcauth: malformed state cookie")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("oidcauth: state cookie payload not base64url")
	}
	gotTag, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("oidcauth: state cookie tag not base64url")
	}
	mac := hmac.New(sha256.New, cfg.CookieSecret)
	mac.Write(payload)
	if subtle.ConstantTimeCompare(gotTag, mac.Sum(nil)) != 1 {
		return nil, errors.New("oidcauth: state cookie signature invalid")
	}
	var hs handshakeState
	if err := json.Unmarshal(payload, &hs); err != nil {
		return nil, errors.New("oidcauth: state cookie payload not JSON")
	}
	return &hs, nil
}

// clearStateCookie expires the per-state handshake cookie after the callback.
func clearStateCookie(w http.ResponseWriter, cfg Config, state string) {
	http.SetCookie(w, &http.Cookie{
		Name:     stateCookieNameFor(cfg, state),
		Value:    "",
		Path:     cookiePath(cfg.BasePath),
		HttpOnly: true,
		Secure:   cfg.SecureCookie,
		SameSite: sessionSameSite,
		MaxAge:   -1,
	})
}

// --- refresh-token encryption at rest --------------------------------
//
// The session cookie is HMAC-signed (tamper-proof) but its payload is
// base64, not encrypted — fine for the projected ID-token claims, which are
// not secret. A refresh token IS a bearer secret, so it is encrypted with
// AES-256-GCM under a key derived from the cookie secret before being placed
// in the cookie. The signing HMAC still covers the (encrypted) value, so a
// tampered ciphertext fails both the GCM tag and the cookie HMAC.

// tokenAEAD builds the AES-256-GCM AEAD keyed by SHA-256(cookie secret).
func tokenAEAD(secret []byte) (cipher.AEAD, error) {
	key := sha256.Sum256(secret)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// encryptToken seals plain with AES-256-GCM, returning base64url(nonce||ct).
func encryptToken(plain string, secret []byte) (string, error) {
	aead, err := tokenAEAD(secret)
	if err != nil {
		return "", err
	}
	nonce := randomBytes(aead.NonceSize())
	sealed := aead.Seal(nonce, nonce, []byte(plain), nil)
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

// decryptToken reverses encryptToken. It returns "" on any failure (wrong key,
// truncated, tampered) so callers degrade to a clean re-auth instead of using a
// corrupt token.
func decryptToken(enc string, secret []byte) string {
	if enc == "" {
		return ""
	}
	aead, err := tokenAEAD(secret)
	if err != nil {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil || len(raw) < aead.NonceSize() {
		return ""
	}
	nonce, ct := raw[:aead.NonceSize()], raw[aead.NonceSize():]
	pt, err := aead.Open(nil, nonce, ct, nil)
	if err != nil {
		return ""
	}
	return string(pt)
}

// randomBytes returns n cryptographically-random bytes.
func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failure is catastrophic; surface it loudly
		// rather than returning predictable zeros.
		panic("oidcauth: crypto/rand failed: " + err.Error())
	}
	return b
}

// randomURLToken returns a URL-safe random token of byte-length n.
func randomURLToken(n int) string {
	return base64.RawURLEncoding.EncodeToString(randomBytes(n))
}
