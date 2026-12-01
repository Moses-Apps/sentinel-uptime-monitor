package notify

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/moses-platform/fullstack-oidc/internal/cred"
	"github.com/moses-platform/fullstack-oidc/internal/ssrf"
)

// DBDispatcher is the production Dispatcher. On each transition it loads the
// profile's enabled notification designs whose trigger_on matches the
// direction, renders their templates, and delivers each via its channel —
// recording one row per (design, outage, transition) in notification_deliveries
// so the work is idempotent and flap-safe.
type DBDispatcher struct {
	db      *sql.DB
	client  *http.Client
	guard   *ssrf.Guard
	cipher  *cred.Cipher
	actions *ActionDispatcher
}

// WithCipher sets the key used to open sealed webhook secrets.
func (d *DBDispatcher) WithCipher(c *cred.Cipher) *DBDispatcher { d.cipher = c; return d }

// parseTarget opens and decodes a stored design target.
func (d *DBDispatcher) parseTarget(raw []byte) (Target, error) {
	opened, err := cred.OpenTarget(d.cipher, raw)
	if err != nil {
		return Target{}, errors.New("credential encryption unavailable")
	}
	var t Target
	if len(opened) > 0 {
		_ = json.Unmarshal(opened, &t)
	}
	return t, nil
}

// NewDBDispatcher builds a DBDispatcher with a bounded-timeout HTTP client for
// webhook / email-provider delivery, plus the Lane D action dispatcher that
// fires admin-approved platform actions on the same transitions.
func NewDBDispatcher(db *sql.DB) *DBDispatcher {
	return NewDBDispatcherWithGuard(db, nil)
}

// NewDBDispatcherWithGuard is NewDBDispatcher with an explicit outbound policy.
func NewDBDispatcherWithGuard(db *sql.DB, g *ssrf.Guard) *DBDispatcher {
	if g == nil {
		g = ssrf.NewFromEnv()
	}
	client := g.Client()
	client.Timeout = 10 * time.Second
	return &DBDispatcher{
		db:      db,
		client:  client,
		guard:   g,
		actions: NewActionDispatcher(db),
	}
}

// Target is the parsed shape of a design's `target` jsonb. Which fields are
// used depends on the channel (documented in the README):
//
//	webhook → URL (+ optional Headers)
//	email   → Address (recipient) + ProviderURL (+ optional Headers)
//	in_app  → none
type Target struct {
	URL         string            `json:"url"`
	Headers     map[string]string `json:"headers"`
	Address     string            `json:"address"`
	ProviderURL string            `json:"provider_url"`
}

// DeliveryResult summarises one design's outcome for a transition, returned by
// Dispatch so the simulate endpoint can report what happened.
type DeliveryResult struct {
	DesignID string `json:"design_id"`
	Name     string `json:"name"`
	Channel  string `json:"channel"`
	Status   string `json:"status"` // delivered | failed | skipped | deduped
	Detail   string `json:"detail,omitempty"`
	Subject  string `json:"subject,omitempty"`
	Body     string `json:"body,omitempty"`
}

// OnTransition implements the Dispatcher contract: it delivers Lane C
// notifications AND fires Lane D platform actions for the transition, discarding
// the per-item summaries. An action-firing error is logged but never masks a
// notification-delivery error — the two lanes are independent.
func (d *DBDispatcher) OnTransition(ctx context.Context, t Transition) error {
	results, derr := d.Dispatch(ctx, t)
	if derr == nil {
		derr = failureSummary(results)
	}
	if d.actions != nil {
		if _, aerr := d.actions.DispatchActions(ctx, t); aerr != nil {
			log.Printf("notify: action dispatch failed for outage %s: %v", t.OutageID, aerr)
		}
	}
	return derr
}

// Dispatch evaluates and delivers every matching enabled design for the
// transition's profile, returning a per-design summary.
func (d *DBDispatcher) Dispatch(ctx context.Context, t Transition) ([]DeliveryResult, error) {
	if t.OutageID == "" {
		return nil, fmt.Errorf("transition missing outage_id")
	}

	var tenant, profileName string
	err := d.db.QueryRowContext(ctx,
		`SELECT tenant_id, name FROM profiles WHERE id = $1`,
		t.ProfileID).Scan(&tenant, &profileName)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("profile %s not found", t.ProfileID)
	}
	if err != nil {
		return nil, fmt.Errorf("load profile: %w", err)
	}

	rows, err := d.db.QueryContext(ctx,
		`SELECT id, name, channel, subject_template, body_template, trigger_on, target
		   FROM notification_designs
		  WHERE profile_id = $1 AND is_enabled = TRUE`,
		t.ProfileID)
	if err != nil {
		return nil, fmt.Errorf("load designs: %w", err)
	}
	defer rows.Close()

	type design struct {
		id, name, channel, subjectTmpl, bodyTmpl, triggerOn string
		targetRaw                                           []byte
	}
	var designs []design
	for rows.Next() {
		var ds design
		if err := rows.Scan(&ds.id, &ds.name, &ds.channel, &ds.subjectTmpl, &ds.bodyTmpl, &ds.triggerOn, &ds.targetRaw); err != nil {
			return nil, fmt.Errorf("scan design: %w", err)
		}
		designs = append(designs, ds)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	vars := t.vars(profileName)
	results := make([]DeliveryResult, 0, len(designs))

	for _, ds := range designs {
		if !t.Kind.Matches(ds.triggerOn) {
			continue // disabled-by-trigger designs don't fire
		}

		res := DeliveryResult{DesignID: ds.id, Name: ds.name, Channel: ds.channel}

		// Claim the (design, outage, transition) slot. A conflict means this
		// transition was already dispatched for this design — dedupe + skip.
		claimed, err := d.claim(ctx, ds.id, t.OutageID, t.Kind, ds.channel)
		if err != nil {
			res.Status, res.Detail = "failed", "claim: "+err.Error()
			results = append(results, res)
			continue
		}
		if !claimed {
			res.Status, res.Detail = "deduped", "already delivered for this outage transition"
			results = append(results, res)
			continue
		}

		res.Subject = Render(ds.subjectTmpl, vars)
		res.Body = Render(ds.bodyTmpl, vars)

		tgt, terr := d.parseTarget(ds.targetRaw)
		if terr != nil {
			res.Status, res.Detail = "failed", terr.Error()
			d.finish(ctx, ds.id, t.OutageID, t.Kind, res.Status, res.Detail)
			results = append(results, res)
			continue
		}

		status, detail := d.deliver(ctx, deliverInput{
			tenant: tenant, profileID: t.ProfileID,
			designID: ds.id, channel: ds.channel, trigger: string(t.Kind),
			endpointName: t.EndpointName, subject: res.Subject, body: res.Body,
			target: tgt,
		})
		res.Status, res.Detail = status, detail
		d.finish(ctx, ds.id, t.OutageID, t.Kind, status, detail)
		results = append(results, res)
	}

	return results, nil
}

// claim inserts a pending delivery row, returning false if one already exists
// for this (design, outage, transition) — the idempotency / flap guard.
func (d *DBDispatcher) claim(ctx context.Context, designID, outageID string, kind Kind, channel string) (bool, error) {
	var id string
	err := d.db.QueryRowContext(ctx,
		`INSERT INTO notification_deliveries (design_id, outage_id, transition, channel, status)
		 VALUES ($1, $2, $3, $4, 'pending')
		 ON CONFLICT (design_id, outage_id, transition) DO NOTHING
		 RETURNING id`,
		designID, outageID, string(kind), channel).Scan(&id)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// finish records the terminal status of a claimed delivery.
func (d *DBDispatcher) finish(ctx context.Context, designID, outageID string, kind Kind, status, detail string) {
	if _, err := d.db.ExecContext(ctx,
		`UPDATE notification_deliveries SET status = $4, detail = $5
		  WHERE design_id = $1 AND outage_id = $2 AND transition = $3`,
		designID, outageID, string(kind), status, detail); err != nil {
		log.Printf("notify: failed to record delivery status for design %s: %v", designID, err)
	}
}

type deliverInput struct {
	tenant, profileID, designID    string
	channel, trigger, endpointName string
	subject, body                  string
	target                         Target
}

// deliver routes a rendered message to its channel and returns (status, detail).
func (d *DBDispatcher) deliver(ctx context.Context, in deliverInput) (string, string) {
	switch in.channel {
	case "in_app":
		if _, err := d.db.ExecContext(ctx,
			`INSERT INTO in_app_notifications
			   (tenant_id, profile_id, design_id, endpoint_name, transition, subject, body)
			 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			in.tenant, in.profileID, in.designID, in.endpointName, in.trigger, in.subject, in.body); err != nil {
			return "failed", "insert in_app: " + err.Error()
		}
		return "delivered", "persisted to in-app feed"

	case "webhook":
		if in.target.URL == "" {
			return "skipped", "no target.url configured"
		}
		payload := map[string]any{
			"subject": in.subject, "body": in.body, "channel": "webhook",
			"endpoint": in.endpointName, "status": in.trigger, "profile_id": in.profileID,
		}
		return d.post(ctx, in.target.URL, in.target.Headers, payload)

	case "email":
		// Platform email is not available to app pods, so email is delivered
		// via a webhook-style email provider: POST {to, subject, body} to the
		// provider URL configured in the design's target. Documented in README.
		if in.target.ProviderURL == "" {
			return "skipped", "no target.provider_url configured for email"
		}
		payload := map[string]any{
			"to": in.target.Address, "subject": in.subject, "body": in.body,
		}
		return d.post(ctx, in.target.ProviderURL, in.target.Headers, payload)

	default:
		return "failed", "unknown channel: " + in.channel
	}
}

// maxDeliveryBody caps how much of a webhook response is read (and discarded).
const maxDeliveryBody = 64 << 10

// post sends a JSON POST and classifies the outcome by status code. The
// returned detail never contains the URL (webhook URLs routinely embed
// tokens) nor any text from the remote side, because it is stored in
// notification_deliveries and shown to users.
func (d *DBDispatcher) post(ctx context.Context, url string, headers map[string]string, payload any) (string, string) {
	if err := d.guard.ValidateURL(url); err != nil {
		if errors.Is(err, ssrf.ErrBlocked) {
			return "failed", ssrf.ErrBlocked.Error()
		}
		return "failed", "invalid target url"
	}
	buf, err := json.Marshal(payload)
	if err != nil {
		return "failed", "marshal: " + err.Error()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(buf))
	if err != nil {
		return "failed", "invalid target url"
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		if err := validOutboundHeader(k, v); err != nil {
			return "failed", "invalid header"
		}
		req.Header.Set(k, v)
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return "failed", ssrf.ClassifyError(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDeliveryBody))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return "delivered", fmt.Sprintf("POST → %d", resp.StatusCode)
	}
	return "failed", fmt.Sprintf("POST → %d", resp.StatusCode)
}

// validOutboundHeader refuses header names/values that would change request
// framing or smuggle a second header (defence in depth; saved targets are
// validated too, but rows predating that validation exist).
func validOutboundHeader(k, v string) error {
	switch strings.ToLower(k) {
	case "host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "trailer", "expect":
		return fmt.Errorf("forbidden header")
	}
	if k == "" || strings.ContainsAny(k, " \t\r\n:") || strings.ContainsAny(v, "\r\n\x00") {
		return fmt.Errorf("invalid header")
	}
	return nil
}

// failureSummary turns failed deliveries into an error naming the designs and
// the (already sanitised) detail, so the engine can surface them to people.
func failureSummary(results []DeliveryResult) error {
	var parts []string
	for _, r := range results {
		if r.Status == "failed" {
			parts = append(parts, fmt.Sprintf("%q (%s): %s", r.Name, r.Channel, r.Detail))
		}
	}
	if len(parts) == 0 {
		return nil
	}
	return fmt.Errorf("%s", strings.Join(parts, "; "))
}
