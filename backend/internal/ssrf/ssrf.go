// Package ssrf is the single outbound-request policy for Sentinel.
//
// Sentinel makes HTTP requests to targets a USER configures (monitors, the
// Keycloak issuer of a private monitor, notification webhooks). From inside
// the cluster that is a server-side request forgery surface: the platform
// backend, Keycloak, the object store, the registry, the Kubernetes API,
// other tenants' Services and the cloud metadata address are all reachable.
//
// The policy is enforced at three layers, and only the last one is reliable
// against DNS rebinding:
//
//  1. ValidateURL (save time, syntactic): scheme, no userinfo, port deny
//     list, literal IPs, internal DNS suffixes and single-label names.
//  2. ValidateURLResolving (save time): additionally resolves the name and
//     refuses it when ANY answer is non-public.
//  3. Guard.DialContext (request time, every connection and every redirect
//     hop): resolves, validates every answer, then dials the VALIDATED IP
//     (never the name), and re-checks the connected address in the socket
//     Control hook.
//
// Errors surfaced to users are classified by ClassifyError so that they
// never carry an address, URL or port.
package ssrf

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ErrBlocked means the target is refused by policy. Its text is generic on
// purpose: it is shown to users and stored in check history.
var ErrBlocked = errors.New("target address not allowed")

// ErrInvalidURL means the URL is syntactically unusable (not a policy match).
var ErrInvalidURL = errors.New("invalid url")

// Resolver is the subset of net.Resolver the guard needs (injectable in tests).
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Config configures a Guard. The zero value is the production policy.
type Config struct {
	// Resolver defaults to net.DefaultResolver.
	Resolver Resolver
	// Dial opens the connection to an already validated "ip:port". Nil means a
	// hardened net.Dialer. Tests inject a dialer that never leaves the machine.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// AllowedInternalHosts are exact hostnames an ADMIN deliberately allows to
	// resolve to private ranges (e.g. one tenant app Service). Loopback,
	// link-local, metadata, multicast and reserved ranges stay refused.
	AllowedInternalHosts []string
	// MaxRedirects caps followed redirects (default 5).
	MaxRedirects int
}

// Guard applies the outbound policy.
type Guard struct {
	resolver     Resolver
	dial         func(ctx context.Context, network, address string) (net.Conn, error)
	allowed      map[string]bool
	maxRedirects int
}

// New builds a Guard.
func New(cfg Config) *Guard {
	g := &Guard{resolver: cfg.Resolver, dial: cfg.Dial, allowed: map[string]bool{}, maxRedirects: cfg.MaxRedirects}
	if g.resolver == nil {
		g.resolver = net.DefaultResolver
	}
	if g.maxRedirects <= 0 {
		g.maxRedirects = 5
	}
	for _, h := range cfg.AllowedInternalHosts {
		if h = normHost(h); h != "" {
			g.allowed[h] = true
		}
	}
	return g
}

// NewFromEnv builds the production Guard. SENTINEL_ALLOWED_INTERNAL_HOSTS is a
// comma-separated list of exact hostnames; it is set by the operator in chart
// values, never by app users.
func NewFromEnv() *Guard {
	var hosts []string
	for _, h := range strings.Split(os.Getenv("SENTINEL_ALLOWED_INTERNAL_HOSTS"), ",") {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	return New(Config{AllowedInternalHosts: hosts})
}

func normHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

func blocked(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrBlocked, fmt.Sprintf(format, a...))
}

// deniedPorts are well-known non-HTTP service ports (databases, caches,
// mail, remote shells, container runtimes, the kubelet). A monitor has no
// business there and they turn the app into a port scanner.
var deniedPorts = map[int]bool{
	22: true, 23: true, 25: true, 53: true, 110: true, 111: true, 135: true, 137: true, 138: true, 139: true,
	143: true, 389: true, 445: true, 465: true, 587: true, 636: true, 873: true, 993: true, 995: true,
	1433: true, 1521: true, 2049: true, 2181: true, 2375: true, 2376: true, 2379: true, 2380: true,
	3306: true, 3389: true, 4789: true, 5432: true, 5671: true, 5672: true, 5900: true, 6379: true, 6443: true,
	9092: true, 9200: true, 9300: true, 10250: true, 10255: true, 11211: true, 27017: true,
}

func checkPort(p int) error {
	if p < 1 || p > 65535 {
		return fmt.Errorf("%w: port out of range", ErrInvalidURL)
	}
	if deniedPorts[p] {
		return blocked("port %d", p)
	}
	return nil
}

func prefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// alwaysBlocked is refused even for an allow-listed internal host.
var alwaysBlocked = prefixes(
	"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24", "224.0.0.0/4", "240.0.0.0/4",
	"100.100.100.200/32", "168.63.129.16/32",
	"::/96", "::1/128", "fe80::/10", "ff00::/8", "fd00:ec2::254/128",
)

// nonPublic is refused for every ordinary target.
var nonPublic = prefixes(
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "192.0.2.0/24", "192.88.99.0/24",
	"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
	"fc00::/7", "fec0::/10", "100::/64", "2001::/32", "2001:db8::/32", "2002::/16", "64:ff9b::/96", "64:ff9b:1::/48",
)

func inAny(a netip.Addr, ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (g *Guard) checkIP(a netip.Addr, host string) error {
	a = a.Unmap().WithZone("")
	if !a.IsValid() {
		return blocked("invalid address")
	}
	if a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() || inAny(a, alwaysBlocked) {
		return blocked("reserved address")
	}
	if g.allowed[normHost(host)] {
		return nil
	}
	if a.IsPrivate() || inAny(a, nonPublic) {
		return blocked("non-public address")
	}
	return nil
}

// CheckIP reports whether a is a publicly routable unicast address.
func (g *Guard) CheckIP(a netip.Addr) error { return g.checkIP(a, "") }

var numericHost = regexp.MustCompile(`^(0x[0-9a-f]*|[0-9]+)(\.(0x[0-9a-f]*|[0-9]+))*$`)

var internalSuffixes = []string{
	".localhost", ".local", ".internal", ".svc", ".cluster", ".cluster.local", ".lan", ".home", ".corp",
	".intranet", ".private", ".home.arpa", ".in-addr.arpa", ".ip6.arpa",
}

// ValidateURL checks a user-supplied URL without touching the network.
func (g *Guard) ValidateURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 2048 {
		return fmt.Errorf("%w: empty or too long", ErrInvalidURL)
	}
	for _, r := range raw {
		if r <= ' ' || r == 0x7f || r == '\\' {
			return fmt.Errorf("%w: illegal character", ErrInvalidURL)
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidURL, "unparseable")
	}
	if s := strings.ToLower(u.Scheme); s != "http" && s != "https" {
		return fmt.Errorf("%w: scheme must be http or https", ErrInvalidURL)
	}
	if u.User != nil {
		return fmt.Errorf("%w: credentials in the url are not allowed", ErrInvalidURL)
	}
	host := normHost(u.Hostname())
	if host == "" {
		return fmt.Errorf("%w: missing host", ErrInvalidURL)
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return fmt.Errorf("%w: bad port", ErrInvalidURL)
		}
		if err := checkPort(n); err != nil {
			return err
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return fmt.Errorf("%w: bad port", ErrInvalidURL)
	}
	if strings.Contains(host, "%") {
		return fmt.Errorf("%w: zone identifiers are not allowed", ErrInvalidURL)
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return g.checkIP(a, host)
	}
	if strings.Contains(host, ":") || numericHost.MatchString(host) {
		// Not a canonical IP but shaped like one (2130706433, 0x7f.1, 127.1,
		// 0177.0.0.1): refuse rather than let a resolver interpret it.
		return blocked("non-canonical ip literal")
	}
	if g.allowed[host] {
		return nil
	}
	if host == "localhost" || !strings.Contains(host, ".") {
		return blocked("internal host name")
	}
	for _, s := range internalSuffixes {
		if strings.HasSuffix(host, s) {
			return blocked("internal domain")
		}
	}
	return nil
}

// ValidateURLResolving is ValidateURL plus a DNS check: the name is refused
// when ANY of its answers is non-public. A name that does not resolve yet is
// accepted (the monitor will report DOWN); the request-time dial check is the
// authority either way.
func (g *Guard) ValidateURLResolving(ctx context.Context, raw string) error {
	if err := g.ValidateURL(raw); err != nil {
		return err
	}
	u, _ := url.Parse(strings.TrimSpace(raw))
	host := normHost(u.Hostname())
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, err := g.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		if err := g.checkIP(a, host); err != nil {
			return err
		}
	}
	return nil
}

// DialContext resolves addr, validates every answer, and dials the validated
// IP. It is the only reliable SSRF control: it runs for every connection,
// including redirect hops and re-resolutions after a DNS answer changed.
func (g *Guard) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, blocked("bad address")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, blocked("bad port")
	}
	if err := checkPort(port); err != nil {
		return nil, blocked("port")
	}
	host = normHost(host)

	var ips []netip.Addr
	if a, perr := netip.ParseAddr(host); perr == nil {
		ips = []netip.Addr{a}
	} else {
		ips, err = g.resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
	}
	if len(ips) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: "target", IsNotFound: true}
	}
	for _, ip := range ips {
		if err := g.checkIP(ip, host); err != nil {
			return nil, err
		}
	}

	var lastErr error
	for _, ip := range ips {
		target := net.JoinHostPort(ip.Unmap().String(), portStr)
		var c net.Conn
		if g.dial != nil {
			c, lastErr = g.dial(ctx, network, target)
		} else {
			d := &net.Dialer{
				Timeout: 10 * time.Second,
				// Belt and braces: validate the address the kernel is really
				// connecting to, whatever happened above.
				Control: func(_, address string, _ syscall.RawConn) error {
					h, _, err := net.SplitHostPort(address)
					if err != nil {
						return blocked("bad address")
					}
					a, err := netip.ParseAddr(h)
					if err != nil {
						return blocked("bad address")
					}
					return g.checkIP(a, host)
				},
			}
			c, lastErr = d.DialContext(ctx, network, target)
		}
		if lastErr == nil {
			return c, nil
		}
	}
	return nil, lastErr
}

// Client returns an http.Client whose every connection and redirect hop is
// validated. It ignores proxy environment variables (a proxy would dial on
// the client's behalf and bypass the connect-time check) and applies no
// global timeout: callers bound each request with a context.
func (g *Guard) Client() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                  nil,
			DialContext:            g.DialContext,
			TLSHandshakeTimeout:    10 * time.Second,
			ResponseHeaderTimeout:  30 * time.Second,
			MaxResponseHeaderBytes: 64 << 10,
			MaxIdleConns:           100,
			MaxIdleConnsPerHost:    4,
			IdleConnTimeout:        90 * time.Second,
		},
		CheckRedirect: g.CheckRedirect,
	}
}

// originOf returns scheme://host:port with default ports spelled out, lower
// case and without a trailing dot ("" when the URL cannot be parsed).
func originOf(u *url.URL) string {
	if u == nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return scheme + "://" + net.JoinHostPort(normHost(u.Hostname()), port)
}

// SameOrigin reports whether two URLs share scheme, host and port.
func SameOrigin(a, b string) bool {
	ua, errA := url.Parse(strings.TrimSpace(a))
	ub, errB := url.Parse(strings.TrimSpace(b))
	if errA != nil || errB != nil {
		return false
	}
	oa := originOf(ua)
	return oa != "" && oa == originOf(ub)
}

// benignHeaders are the only headers a monitor or webhook request may carry
// without being treated as holding a secret.
var benignHeaders = map[string]bool{"Content-Type": true, "Accept": true, "User-Agent": true}

func carriesUserHeaders(h http.Header) bool {
	for k := range h {
		if !benignHeaders[http.CanonicalHeaderKey(k)] {
			return true
		}
	}
	return false
}

// CheckRedirect validates every hop and caps the chain. Past the cap the last
// response is returned as-is (the caller sees the 3xx status).
//
// Secrets stay with the origin they were configured for: a request carrying
// any user-configured header (API keys, bearer tokens) never follows a
// redirect to another scheme, host or port; the redirect itself is the result
// and nothing is sent to the new location. An https -> http hop is never
// followed. A header-less request may follow a cross-origin hop (the target
// is re-validated), and then carries nothing but the benign headers.
func (g *Guard) CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= g.maxRedirects {
		return http.ErrUseLastResponse
	}
	if err := g.ValidateURL(req.URL.String()); err != nil {
		return blocked("redirect target")
	}
	first := via[0]
	if strings.EqualFold(first.URL.Scheme, "https") && strings.EqualFold(req.URL.Scheme, "http") {
		return http.ErrUseLastResponse
	}
	if originOf(first.URL) != originOf(req.URL) {
		if carriesUserHeaders(first.Header) {
			return http.ErrUseLastResponse
		}
		for k := range req.Header {
			if !benignHeaders[http.CanonicalHeaderKey(k)] {
				req.Header.Del(k)
			}
		}
	}
	return nil
}

// ClassifyError maps a transport error to a short, fixed message that never
// contains an address, URL, port or response content.
func ClassifyError(err error) string {
	var dns *net.DNSError
	msg := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, ErrBlocked):
		return "target address not allowed"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &dns):
		return "dns lookup failed"
	case strings.Contains(msg, "redirects"):
		return "too many redirects"
	case strings.Contains(msg, "tls:") || strings.Contains(msg, "x509"):
		return "tls error"
	case strings.Contains(msg, "connection refused"):
		return "connection refused"
	case strings.Contains(msg, "no route to host") || strings.Contains(msg, "network is unreachable"):
		return "host unreachable"
	case strings.Contains(msg, "connection reset") || strings.Contains(msg, "eof"):
		return "connection closed"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	return "request failed"
}
