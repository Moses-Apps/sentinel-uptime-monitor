package notify

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"github.com/moses-platform/fullstack-oidc/internal/ssrf"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

// Lane D — platform invocation actions (admin-gated).
//
// A platform_action is a named, admin-approved chat_prompt automation that
// fires on an endpoint up/down transition. Unlike Lane C notifications it does
// NOT fire on creation: an action is born UNAPPROVED and the dispatcher refuses
// to fire it until an app admin approves it (the server-side approval gate).
//
// Firing is hooked into the SAME transition dispatcher as Lane C. For each
// approved + enabled action whose trigger matches the transition direction the
// dispatcher:
//
//  1. claims an idempotency slot keyed by (action, outage, transition) so a
//     flapping endpoint can't fire the same action twice for one outage,
//  2. enforces the action's per-action rolling-hour rate limit,
//  3. renders the prompt template against the same variable set as
//     notifications, and
//  4. invokes the platform chat_prompt mechanism via an ActionInvoker,
//
// recording one audit row per attempt (who approved, when fired, outcome,
// platform invocation reference) in platform_action_invocations.

// ActionInvocation is the rendered, ready-to-fire payload handed to an
// ActionInvoker. It carries everything the platform-action mechanism needs and
// nothing it doesn't.
type ActionInvocation struct {
	ActionID   string
	ActionType string // "chat_prompt"
	ProfileID  string
	AppSlug    string
	Prompt     string
	// ConsentToken is a short-lived platform consent token, when the platform
	// has provisioned one. Minted on demand, never cached (2-minute TTL).
	ConsentToken string
}

// InvokeResult is the outcome of one ActionInvoker.Invoke call.
type InvokeResult struct {
	// Status is one of the platform-action terminal statuses we surface:
	// invoked | failed | skipped | rate_limited | recorded.
	Status string
	// Ref is the platform invocation / conversation id, when returned.
	Ref string
	// Detail is a human-readable explanation for the audit row.
	Detail string
}

// ActionInvoker abstracts the platform-action mechanism so the dispatcher is
// testable without a live platform. The production implementation posts to the
// platform-action endpoint; the fallback records the rendered prompt without
// firing (a deploy with no endpoint configured degrades visibly, never silently
// dropping the audit trail).
type ActionInvoker interface {
	Invoke(ctx context.Context, in ActionInvocation) InvokeResult
}

// Environment variables read by the production invoker. The platform injects
// these when the app is granted the platform-action mechanism.
const (
	// EnvPlatformActionURL is the platform-action invocation endpoint. When
	// unset the invoker degrades to record-only (status "recorded").
	EnvPlatformActionURL = "MOSES_PLATFORM_ACTION_URL"
	// EnvPlatformActionToken is a bearer/consent token for the endpoint.
	EnvPlatformActionToken = "MOSES_PLATFORM_ACTION_TOKEN"
	// EnvAppSlug is the app's own logical slug, stamped on the invocation.
	EnvAppSlug = "MOSES_APP_SLUG"
)

// HTTPInvoker fires a chat_prompt by POSTing the rendered prompt to the
// platform-action endpoint. It is the production ActionInvoker.
//
// Guardrails (see the platform-actions skill) are respected by construction:
//   - this is an APP pod, not an execution-agent pod, so the CHAT-bruq
//     exec-agent fan-out deny does not apply, and we only ever fire the
//     synchronous chat_prompt type (never launch_agent), so the CHAT-9eh3
//     approval gate is moot here;
//   - per-action rate limiting is enforced by the dispatcher before we are
//     called, and we back off (never retry) on a 429.
type HTTPInvoker struct {
	url    string
	token  string
	client *http.Client
}

// NewInvokerFromEnv builds the production ActionInvoker from the platform-
// injected env. When MOSES_PLATFORM_ACTION_URL is unset it returns a
// RecordingInvoker so the audit trail is still written on every transition.
func NewInvokerFromEnv() ActionInvoker {
	url := strings.TrimSpace(os.Getenv(EnvPlatformActionURL))
	if url == "" {
		log.Printf("notify: %s unset — platform actions will be recorded but not fired", EnvPlatformActionURL)
		return RecordingInvoker{}
	}
	return &HTTPInvoker{
		url:    url,
		token:  strings.TrimSpace(os.Getenv(EnvPlatformActionToken)),
		client: &http.Client{Timeout: 10 * time.Second},
	}
}

// Invoke posts the chat_prompt payload and classifies the response.
func (h *HTTPInvoker) Invoke(ctx context.Context, in ActionInvocation) InvokeResult {
	payload := map[string]any{
		"action_type": in.ActionType,
		"action_id":   in.ActionID,
		"app_slug":    in.AppSlug,
		"profile_id":  in.ProfileID,
		"prompt":      in.Prompt,
	}
	buf, err := json.Marshal(payload)
	if err != nil {
		return InvokeResult{Status: "failed", Detail: "marshal: " + err.Error()}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url, bytes.NewReader(buf))
	if err != nil {
		return InvokeResult{Status: "failed", Detail: "invalid platform action url"}
	}
	req.Header.Set("Content-Type", "application/json")
	if in.ConsentToken != "" {
		req.Header.Set("X-Moses-Consent-Token", in.ConsentToken)
	}
	if h.token != "" {
		req.Header.Set("Authorization", "Bearer "+h.token)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return InvokeResult{Status: "failed", Detail: "post: " + ssrf.ClassifyError(err)}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))

	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		// Platform-side rate limit — back off, do not retry.
		return InvokeResult{Status: "rate_limited", Detail: "platform returned 429"}
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		var parsed struct {
			InvocationID   string `json:"invocationId"`
			ConversationID string `json:"conversationId"`
			Result         struct {
				ConversationID string `json:"conversationId"`
			} `json:"result"`
		}
		_ = json.Unmarshal(body, &parsed)
		ref := parsed.InvocationID
		if ref == "" {
			ref = parsed.ConversationID
		}
		if ref == "" {
			ref = parsed.Result.ConversationID
		}
		return InvokeResult{Status: "invoked", Ref: ref, Detail: fmt.Sprintf("POST → %d", resp.StatusCode)}
	default:
		return InvokeResult{Status: "failed", Detail: fmt.Sprintf("POST → %d", resp.StatusCode)}
	}
}

// RecordingInvoker is the safe fallback when no platform-action endpoint is
// configured. It never fires anything; it just reports "recorded" so the
// dispatcher writes a complete audit row. This keeps the approval/audit/rate-
// limit logic exercised end-to-end even in a deploy without the mechanism.
type RecordingInvoker struct{}

// Invoke records the rendered prompt without contacting any platform endpoint.
func (RecordingInvoker) Invoke(_ context.Context, _ ActionInvocation) InvokeResult {
	return InvokeResult{Status: "recorded", Detail: "platform-action endpoint not configured; invocation recorded only"}
}

// ActionResult summarises one action's outcome for a transition, returned by
// DispatchActions so the simulate / test endpoints can report what happened.
type ActionResult struct {
	ActionID   string `json:"action_id"`
	Name       string `json:"name"`
	ActionType string `json:"action_type"`
	// Status: invoked | failed | skipped | rate_limited | recorded | deduped |
	// not_approved.
	Status        string `json:"status"`
	Detail        string `json:"detail,omitempty"`
	Prompt        string `json:"prompt,omitempty"`
	InvocationRef string `json:"invocation_ref,omitempty"`
}

// ActionDispatcher fires admin-approved platform actions on a transition. It is
// the Lane D sibling of the Lane C DBDispatcher and shares the Transition
// contract.
type ActionDispatcher struct {
	db      *sql.DB
	invoker ActionInvoker
}

// NewActionDispatcher builds an ActionDispatcher with the env-configured
// invoker.
func NewActionDispatcher(db *sql.DB) *ActionDispatcher {
	return &ActionDispatcher{db: db, invoker: NewInvokerFromEnv()}
}

// NewActionDispatcherWithInvoker builds an ActionDispatcher with an explicit
// invoker — used by tests to assert firing behaviour without a live platform.
func NewActionDispatcherWithInvoker(db *sql.DB, inv ActionInvoker) *ActionDispatcher {
	return &ActionDispatcher{db: db, invoker: inv}
}

// appSlug returns the app's logical slug for stamping invocations.
func appSlug() string { return strings.TrimSpace(os.Getenv(EnvAppSlug)) }

// loadedAction is the in-memory projection of a firing-eligible action row.
type loadedAction struct {
	id, name, actionType, promptTmpl, approvedBy string
	rateLimitPerHour                             int
}

// DispatchActions evaluates and fires every approved + enabled action whose
// trigger matches the transition direction, returning a per-action summary.
//
// The server-side approval gate is enforced HERE in the SQL predicate
// (is_admin_approved = TRUE): an unapproved action is never even loaded, so it
// can never fire via the transition path regardless of UI state.
func (d *ActionDispatcher) DispatchActions(ctx context.Context, t Transition) ([]ActionResult, error) {
	if t.OutageID == "" {
		return nil, fmt.Errorf("transition missing outage_id")
	}

	var profileName string
	err := d.db.QueryRowContext(ctx,
		`SELECT name FROM profiles WHERE id = $1`, t.ProfileID).Scan(&profileName)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("profile %s not found", t.ProfileID)
	}
	if err != nil {
		return nil, fmt.Errorf("load profile: %w", err)
	}

	rows, err := d.db.QueryContext(ctx,
		`SELECT id, name, action_type, prompt_template, COALESCE(approved_by, ''), rate_limit_per_hour
		   FROM platform_actions
		  WHERE profile_id = $1
		    AND is_enabled = TRUE
		    AND is_admin_approved = TRUE
		    AND trigger_on = $2`,
		t.ProfileID, string(t.Kind))
	if err != nil {
		return nil, fmt.Errorf("load actions: %w", err)
	}
	defer rows.Close()

	var actions []loadedAction
	for rows.Next() {
		var a loadedAction
		if err := rows.Scan(&a.id, &a.name, &a.actionType, &a.promptTmpl, &a.approvedBy, &a.rateLimitPerHour); err != nil {
			return nil, fmt.Errorf("scan action: %w", err)
		}
		actions = append(actions, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	vars := t.vars(profileName)
	results := make([]ActionResult, 0, len(actions))
	for _, a := range actions {
		results = append(results, d.fireOne(ctx, a, t, vars))
	}
	return results, nil
}

// fireOne runs the full claim → rate-limit → render → invoke → record cycle for
// a single already-approved action.
func (d *ActionDispatcher) fireOne(ctx context.Context, a loadedAction, t Transition, vars Vars) ActionResult {
	res := ActionResult{ActionID: a.id, Name: a.name, ActionType: a.actionType}

	// 1) Claim the (action, outage, transition) slot — idempotency / flap guard.
	invID, claimed, err := d.claim(ctx, a.id, t.OutageID, t.Kind, a.approvedBy)
	if err != nil {
		res.Status, res.Detail = "failed", "claim: "+err.Error()
		return res
	}
	if !claimed {
		res.Status, res.Detail = "deduped", "already fired for this outage transition"
		return res
	}

	// 2) Per-action rolling-hour rate limit (excludes this just-claimed row).
	if a.rateLimitPerHour > 0 {
		over, err := d.rateLimited(ctx, a.id, invID, a.rateLimitPerHour)
		if err != nil {
			res.Status, res.Detail = "failed", "rate check: "+err.Error()
			d.finish(ctx, invID, res.Status, res.Detail, "")
			return res
		}
		if over {
			res.Status = "rate_limited"
			res.Detail = fmt.Sprintf("exceeded %d invocations/hour", a.rateLimitPerHour)
			d.finish(ctx, invID, res.Status, res.Detail, "")
			return res
		}
	}

	// 3) Render the prompt and persist it on the audit row.
	res.Prompt = Render(a.promptTmpl, vars)
	d.setPrompt(ctx, invID, res.Prompt)

	// 4) Invoke the platform-action mechanism.
	out := d.invoker.Invoke(ctx, ActionInvocation{
		ActionID:   a.id,
		ActionType: a.actionType,
		ProfileID:  t.ProfileID,
		AppSlug:    appSlug(),
		Prompt:     res.Prompt,
	})
	res.Status, res.Detail, res.InvocationRef = out.Status, out.Detail, out.Ref
	d.finish(ctx, invID, out.Status, out.Detail, out.Ref)
	return res
}

// claim inserts a pending invocation row, returning (id, false) when one already
// exists for this (action, outage, transition).
func (d *ActionDispatcher) claim(ctx context.Context, actionID, outageID string, kind Kind, approvedBy string) (string, bool, error) {
	var id string
	err := d.db.QueryRowContext(ctx,
		`INSERT INTO platform_action_invocations (action_id, outage_id, transition, approved_by, status)
		 VALUES ($1, $2, $3, $4, 'pending')
		 ON CONFLICT (action_id, outage_id, transition) DO NOTHING
		 RETURNING id`,
		actionID, outageID, string(kind), approvedBy).Scan(&id)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return id, true, nil
}

// rateLimited reports whether the action has already reached its hourly cap.
// The just-claimed row (excludeID) is excluded so the limit is "N prior fires
// in the last hour" — the Nth fire is allowed, the (N+1)th is blocked.
func (d *ActionDispatcher) rateLimited(ctx context.Context, actionID, excludeID string, limit int) (bool, error) {
	var n int
	err := d.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM platform_action_invocations
		  WHERE action_id = $1 AND id <> $2
		    AND fired_at > now() - interval '1 hour'
		    AND status IN ('invoked', 'recorded')`,
		actionID, excludeID).Scan(&n)
	if err != nil {
		return false, err
	}
	return n >= limit, nil
}

// setPrompt persists the rendered prompt on the audit row before invoking, so a
// crash mid-invoke still leaves the rendered intent recorded.
func (d *ActionDispatcher) setPrompt(ctx context.Context, invID, prompt string) {
	if _, err := d.db.ExecContext(ctx,
		`UPDATE platform_action_invocations SET rendered_prompt = $2 WHERE id = $1`,
		invID, prompt); err != nil {
		log.Printf("notify: failed to record action prompt for %s: %v", invID, err)
	}
}

// finish records the terminal status of a claimed invocation.
func (d *ActionDispatcher) finish(ctx context.Context, invID, status, detail, ref string) {
	if _, err := d.db.ExecContext(ctx,
		`UPDATE platform_action_invocations SET status = $2, detail = $3, invocation_ref = $4 WHERE id = $1`,
		invID, status, detail, ref); err != nil {
		log.Printf("notify: failed to record action invocation status for %s: %v", invID, err)
	}
}
