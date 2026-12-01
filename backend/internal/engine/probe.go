// Package engine is Lane B's monitoring engine: it probes each enabled PUBLIC
// endpoint on its own interval, records every result into the append-only
// `checks` series, and maintains the derived `outages` state (one open outage
// per endpoint) that the Overview traffic light is computed from.
//
// The up/down decision (Decide) is a pure function so it can be unit-tested
// without a network or a database; Scheduler wires it to real HTTP probes and
// persistence.
package engine

import (
	"context"
	"io"
	"net/http"
	"regexp"
	"time"

	"github.com/moses-platform/fullstack-oidc/internal/ssrf"
	"github.com/moses-platform/fullstack-oidc/internal/status"
)

// maxBodyRead caps how many bytes of a response body we read for regex
// matching, so a hostile or huge endpoint can't exhaust memory. 1 MiB is
// generous for health/status payloads.
const maxBodyRead = 1 << 20

// Spec is the immutable probe configuration for one endpoint — the inputs the
// engine needs to issue a request and judge the result.
type Spec struct {
	ID                  string
	URL                 string
	Method              string
	ExpectedStatusCodes []int
	ExpectedBodyRegex   string // empty ⇒ body is not checked
	TimeoutSeconds      int
	RequestHeaders      map[string]string
}

// Result is the outcome of a single probe — exactly the columns of a `checks`
// row (sans the endpoint id / timestamp the caller adds).
type Result struct {
	Status     status.CheckStatus
	StatusCode int    // 0 when no response was received (transport error/timeout)
	LatencyMS  int    // wall-clock duration of the probe
	Error      string // non-empty on transport error, timeout, or a failed match
}

// Decide is the single source of truth for the up/down rule, isolated as a
// pure function. A probe is UP iff a response was received (transportErr is
// nil), its status code is in expected, AND — when expectedBodyRegex is set —
// the body matches it. Any other case is DOWN, with Error explaining why.
//
// A nil/empty ExpectedStatusCodes never matches, so a misconfigured endpoint
// is reported DOWN rather than silently UP.
func Decide(spec Spec, statusCode int, body []byte, transportErr error) Result {
	if transportErr != nil {
		// Classified, never echoed: raw transport errors carry the target URL,
		// resolved address and port, which would turn a monitor into a
		// network-topology oracle.
		return Result{Status: status.Down, StatusCode: 0, Error: ssrf.ClassifyError(transportErr)}
	}
	if !containsInt(spec.ExpectedStatusCodes, statusCode) {
		msg := "unexpected status code"
		if statusCode >= 300 && statusCode < 400 {
			// Redirects that carry credentials, change origin or downgrade to
			// http are not followed; say so instead of a bare status.
			msg = "redirect not followed"
		}
		return Result{Status: status.Down, StatusCode: statusCode, Error: msg}
	}
	if spec.ExpectedBodyRegex != "" {
		re, err := regexp.Compile(spec.ExpectedBodyRegex)
		if err != nil {
			return Result{
				Status:     status.Down,
				StatusCode: statusCode,
				Error:      "invalid body regex: " + err.Error(),
			}
		}
		if !re.Match(body) {
			return Result{
				Status:     status.Down,
				StatusCode: statusCode,
				Error:      "body did not match expected pattern",
			}
		}
	}
	return Result{Status: status.Up, StatusCode: statusCode}
}

func containsInt(haystack []int, needle int) bool {
	for _, v := range haystack {
		if v == needle {
			return true
		}
	}
	return false
}

// probe issues one HTTP request for spec and returns the judged Result,
// including the measured latency. It never returns an error: a transport
// failure or timeout is folded into a DOWN Result via Decide.
func probe(ctx context.Context, client *http.Client, spec Spec, now func() time.Time) Result {
	timeout := time.Duration(spec.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	method := spec.Method
	if method == "" {
		method = http.MethodGet
	}

	start := now()
	req, err := http.NewRequestWithContext(reqCtx, method, spec.URL, nil)
	if err != nil {
		res := Decide(spec, 0, nil, err)
		res.LatencyMS = int(now().Sub(start).Milliseconds())
		return res
	}
	for k, v := range spec.RequestHeaders {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		res := Decide(spec, 0, nil, err)
		res.LatencyMS = int(now().Sub(start).Milliseconds())
		return res
	}
	defer resp.Body.Close()

	var body []byte
	if spec.ExpectedBodyRegex != "" {
		body, _ = io.ReadAll(io.LimitReader(resp.Body, maxBodyRead))
	} else {
		// Drain (bounded) so the connection can be reused, but ignore content.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBodyRead))
	}

	res := Decide(spec, resp.StatusCode, body, nil)
	res.LatencyMS = int(now().Sub(start).Milliseconds())
	return res
}
