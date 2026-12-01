package handler

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/moses-platform/fullstack-oidc/internal/config"
	"github.com/moses-platform/fullstack-oidc/internal/notify"
	"github.com/moses-platform/fullstack-oidc/internal/oidcauth"
)

// ActionsHandler serves Lane D: admin-gated platform invocation actions. An
// action is a named chat_prompt automation under a profile that fires on an
// up/down transition — but ONLY after an app admin has explicitly approved it.
//
// Authorization is two-tier:
//   - CRUD is scoped to the shared tenant space (tenant only), exactly like
//     notification designs — every authenticated tenant user and the
//     tenant-acting agent see the same actions, AND
//   - approve / unapprove additionally require the app-admin role (oidc-admin),
//     enforced server-side from the validated token — not trusted from the UI.
//
// The firing approval gate lives in the dispatcher (notify.DispatchActions):
// the SQL predicate refuses to load any action with is_admin_approved = FALSE,
// so an unapproved action can never fire through the transition path.
type ActionsHandler struct {
	db         *sql.DB
	dispatcher *notify.ActionDispatcher
	sim        *rateLimiter
}

// NewActionsHandler builds an ActionsHandler.
func NewActionsHandler(db *sql.DB) *ActionsHandler {
	return &ActionsHandler{db: db, dispatcher: notify.NewActionDispatcher(db), sim: simulateLimiter()}
}

// PlatformAction is the wire shape of a platform action.
type PlatformAction struct {
	ID               string     `json:"id"`
	ProfileID        string     `json:"profile_id"`
	Name             string     `json:"name"`
	ActionType       string     `json:"action_type"`
	PromptTemplate   string     `json:"prompt_template"`
	TriggerOn        string     `json:"trigger_on"`
	IsEnabled        bool       `json:"is_enabled"`
	IsAdminApproved  bool       `json:"is_admin_approved"`
	ApprovedBy       *string    `json:"approved_by"`
	ApprovedAt       *time.Time `json:"approved_at"`
	RateLimitPerHour int        `json:"rate_limit_per_hour"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

var (
	// chat_prompt is the only supported action type. launch_agent is
	// deliberately NOT offered from an app pod (CHAT-bruq exec-agent fan-out
	// deny would block it, and the synchronous chat_prompt is the right shape
	// for a status-change alert).
	validActionTypes    = map[string]bool{"chat_prompt": true}
	validActionTriggers = map[string]bool{"down": true, "up": true}
)

const defaultActionRateLimitPerHour = 5

// adminOwner extracts the authenticated subject AND requires the app-admin
// role. On failure it writes 401/403 and returns ok=false.
func adminOwner(w http.ResponseWriter, r *http.Request) (sub string, ok bool) {
	id := oidcauth.IdentityFrom(r.Context())
	if !id.Authenticated || id.Subject == "" {
		writeError(w, http.StatusUnauthorized, "unauthenticated")
		return "", false
	}
	if id.Source != sourceSession {
		writeError(w, http.StatusForbidden, "agent_forbidden")
		return "", false
	}
	if !id.HasRole(roleAdmin) {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":         "forbidden",
			"required_role": roleAdmin,
			"detail":        "Approving or un-approving a platform action requires the " + roleAdmin + " app role.",
		})
		return "", false
	}
	return id.Subject, true
}

// ownActionProfile returns the action's profile_id if the action belongs to a
// profile in the shared tenant space, else sql.ErrNoRows.
func (h *ActionsHandler) ownActionProfile(r *http.Request, actionID string) (string, error) {
	var profileID string
	err := h.db.QueryRowContext(r.Context(),
		`SELECT a.profile_id
		   FROM platform_actions a
		   JOIN profiles p ON p.id = a.profile_id
		  WHERE a.id = $2 AND p.tenant_id = $1`,
		config.SelfTenantID(), actionID).Scan(&profileID)
	return profileID, err
}

// ownProfile resolves the {id} in /profiles/{id}/actions within the shared
// tenant space.
func (h *ActionsHandler) ownProfile(r *http.Request, profileID string) (string, error) {
	var name string
	err := h.db.QueryRowContext(r.Context(),
		`SELECT name FROM profiles WHERE tenant_id = $1 AND id = $2`,
		config.SelfTenantID(), profileID).Scan(&name)
	return name, err
}

// List returns a profile's platform actions, newest first.
func (h *ActionsHandler) List(w http.ResponseWriter, r *http.Request) {
	if !owner(w, r) {
		return
	}
	profileID := r.PathValue("id")
	if _, err := h.ownProfile(r, profileID); err != nil {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	rows, err := h.db.QueryContext(r.Context(),
		actionSelectCols+` WHERE a.profile_id = $1 ORDER BY a.created_at DESC`, profileID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "query_failed")
		return
	}
	defer rows.Close()

	out := []PlatformAction{}
	for rows.Next() {
		a, err := scanAction(rows)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "scan_failed")
			return
		}
		out = append(out, a)
	}
	writeJSON(w, http.StatusOK, out)
}

type actionInput struct {
	Name             string `json:"name"`
	ActionType       string `json:"action_type"`
	PromptTemplate   string `json:"prompt_template"`
	TriggerOn        string `json:"trigger_on"`
	IsEnabled        *bool  `json:"is_enabled"`
	RateLimitPerHour *int   `json:"rate_limit_per_hour"`
}

func (in actionInput) validate() (name, actionType, trigger string, enabled bool, rate int, code string) {
	name = strings.TrimSpace(in.Name)
	if name == "" {
		return "", "", "", false, 0, "name_required"
	}
	actionType = strings.TrimSpace(in.ActionType)
	if actionType == "" {
		actionType = "chat_prompt"
	}
	if !validActionTypes[actionType] {
		return "", "", "", false, 0, "invalid_action_type"
	}
	trigger = strings.TrimSpace(in.TriggerOn)
	if trigger == "" {
		trigger = "down"
	}
	if !validActionTriggers[trigger] {
		return "", "", "", false, 0, "invalid_trigger_on"
	}
	enabled = true
	if in.IsEnabled != nil {
		enabled = *in.IsEnabled
	}
	rate = defaultActionRateLimitPerHour
	if in.RateLimitPerHour != nil {
		rate = *in.RateLimitPerHour
		if rate < 0 {
			return "", "", "", false, 0, "invalid_rate_limit"
		}
	}
	return name, actionType, trigger, enabled, rate, ""
}

// Create inserts a new platform action under the caller's profile. It is ALWAYS
// created UNAPPROVED (is_admin_approved defaults to FALSE) — a freshly-created
// action cannot fire until an admin approves it. Any approval fields a client
// tries to send are ignored.
func (h *ActionsHandler) Create(w http.ResponseWriter, r *http.Request) {
	if !requireWriter(w, r) {
		return
	}
	profileID := r.PathValue("id")
	if _, err := h.ownProfile(r, profileID); err != nil {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	var in actionInput
	if err := decodeBody(w, r, &in); err != nil {
		return
	}
	name, actionType, trigger, enabled, rate, code := in.validate()
	if code != "" {
		writeError(w, http.StatusBadRequest, code)
		return
	}

	row := h.db.QueryRowContext(r.Context(),
		`INSERT INTO platform_actions
		   (profile_id, name, action_type, prompt_template, trigger_on, is_enabled, rate_limit_per_hour)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)
		 RETURNING `+actionReturnCols,
		profileID, name, actionType, in.PromptTemplate, trigger, enabled, rate)
	a, err := scanAction(row)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "insert_failed")
		return
	}
	writeJSON(w, http.StatusCreated, a)
}

// Get returns one action owned (via its profile) by the caller.
func (h *ActionsHandler) Get(w http.ResponseWriter, r *http.Request) {
	if !owner(w, r) {
		return
	}
	row := h.db.QueryRowContext(r.Context(),
		actionSelectCols+` JOIN profiles p ON p.id = a.profile_id
		 WHERE p.tenant_id = $1 AND a.id = $2`,
		config.SelfTenantID(), r.PathValue("id"))
	a, err := scanAction(row)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "query_failed")
		return
	}
	writeJSON(w, http.StatusOK, a)
}

// Update replaces an action's editable fields. Editing the action's content
// RE-RESETS approval to false: a changed prompt or trigger must be re-approved
// so an admin can never rubber-stamp one prompt and have a different one fire.
func (h *ActionsHandler) Update(w http.ResponseWriter, r *http.Request) {
	if !requireWriter(w, r) {
		return
	}
	var in actionInput
	if err := decodeBody(w, r, &in); err != nil {
		return
	}
	name, actionType, trigger, enabled, rate, code := in.validate()
	if code != "" {
		writeError(w, http.StatusBadRequest, code)
		return
	}
	row := h.db.QueryRowContext(r.Context(),
		`UPDATE platform_actions a
		    SET name = $3, action_type = $4, prompt_template = $5, trigger_on = $6,
		        is_enabled = $7, rate_limit_per_hour = $8,
		        is_admin_approved = FALSE, approved_by = NULL, approved_at = NULL,
		        updated_at = now()
		   FROM profiles p
		  WHERE a.profile_id = p.id AND a.id = $2
		    AND p.tenant_id = $1
		 RETURNING `+actionReturnColsPrefixed,
		config.SelfTenantID(), r.PathValue("id"),
		name, actionType, in.PromptTemplate, trigger, enabled, rate)
	a, err := scanAction(row)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "update_failed")
		return
	}
	writeJSON(w, http.StatusOK, a)
}

// Delete removes an action owned (via its profile) by the caller.
func (h *ActionsHandler) Delete(w http.ResponseWriter, r *http.Request) {
	if !requireWriter(w, r) {
		return
	}
	res, err := h.db.ExecContext(r.Context(),
		`DELETE FROM platform_actions a
		  USING profiles p
		  WHERE a.profile_id = p.id AND a.id = $2
		    AND p.tenant_id = $1`,
		config.SelfTenantID(), r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "delete_failed")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Approve records admin approval on an action. Restricted to app admins
// (adminOwner). The approving subject and timestamp are recorded for the audit
// trail. Only after this does the action become eligible to fire.
func (h *ActionsHandler) Approve(w http.ResponseWriter, r *http.Request) {
	sub, ok := adminOwner(w, r)
	if !ok {
		return
	}
	row := h.db.QueryRowContext(r.Context(),
		`UPDATE platform_actions a
		    SET is_admin_approved = TRUE, approved_by = $3, approved_at = now(), updated_at = now()
		   FROM profiles p
		  WHERE a.profile_id = p.id AND a.id = $2
		    AND p.tenant_id = $1
		 RETURNING `+actionReturnColsPrefixed,
		config.SelfTenantID(), r.PathValue("id"), sub)
	a, err := scanAction(row)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "update_failed")
		return
	}
	writeJSON(w, http.StatusOK, a)
}

// Unapprove revokes approval. Restricted to app admins. Once revoked the action
// can no longer fire.
func (h *ActionsHandler) Unapprove(w http.ResponseWriter, r *http.Request) {
	if _, ok := adminOwner(w, r); !ok {
		return
	}
	row := h.db.QueryRowContext(r.Context(),
		`UPDATE platform_actions a
		    SET is_admin_approved = FALSE, approved_by = NULL, approved_at = NULL, updated_at = now()
		   FROM profiles p
		  WHERE a.profile_id = p.id AND a.id = $2
		    AND p.tenant_id = $1
		 RETURNING `+actionReturnColsPrefixed,
		config.SelfTenantID(), r.PathValue("id"))
	a, err := scanAction(row)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "update_failed")
		return
	}
	writeJSON(w, http.StatusOK, a)
}

// Simulate drives the action dispatcher against a synthetic transition for the
// caller's profile — the Lane D analogue of the notifications simulate. Only
// approved + enabled actions whose trigger matches fire; the dedupe ledger and
// per-action rate limit are exercised exactly as in production.
func (h *ActionsHandler) Simulate(w http.ResponseWriter, r *http.Request) {
	if !requireWriter(w, r) || !allowSimulate(w, r, h.sim) {
		return
	}
	profileID := r.PathValue("id")
	if _, err := h.ownProfile(r, profileID); err != nil {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	var in simulateInput
	if err := decodeBody(w, r, &in); err != nil {
		return
	}
	kind := notify.Kind(strings.TrimSpace(in.Transition))
	if kind != notify.Down && kind != notify.Up {
		writeError(w, http.StatusBadRequest, "invalid_transition")
		return
	}
	outageID := strings.TrimSpace(in.OutageID)
	if outageID == "" {
		if err := h.db.QueryRowContext(r.Context(), `SELECT gen_random_uuid()`).Scan(&outageID); err != nil {
			writeError(w, http.StatusInternalServerError, "id_failed")
			return
		}
	}

	results, err := h.dispatcher.DispatchActions(r.Context(), notify.Transition{
		OutageID:     outageID,
		ProfileID:    profileID,
		Kind:         kind,
		EndpointName: in.EndpointName,
		EndpointURL:  in.EndpointURL,
		Duration:     time.Duration(in.DurationSeconds) * time.Second,
		CheckedAt:    time.Now(),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dispatch_failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"outage_id":  outageID,
		"transition": string(kind),
		"fired":      results,
	})
}

// ActionInvocationRow is the wire shape of an audit-ledger entry.
type ActionInvocationRow struct {
	ID             string    `json:"id"`
	ActionID       string    `json:"action_id"`
	OutageID       string    `json:"outage_id"`
	Transition     string    `json:"transition"`
	ApprovedBy     string    `json:"approved_by"`
	RenderedPrompt string    `json:"rendered_prompt"`
	Status         string    `json:"status"`
	Detail         string    `json:"detail"`
	InvocationRef  string    `json:"invocation_ref"`
	FiredAt        time.Time `json:"fired_at"`
}

// Invocations returns the audit trail for one action, newest first. Scoped to
// the action's owner so one user can't read another's invocation history.
func (h *ActionsHandler) Invocations(w http.ResponseWriter, r *http.Request) {
	if !owner(w, r) {
		return
	}
	actionID := r.PathValue("id")
	if _, err := h.ownActionProfile(r, actionID); err != nil {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	rows, err := h.db.QueryContext(r.Context(),
		`SELECT id, action_id, outage_id, transition, approved_by, rendered_prompt,
		        status, detail, invocation_ref, fired_at
		   FROM platform_action_invocations
		  WHERE action_id = $1
		  ORDER BY fired_at DESC
		  LIMIT 200`, actionID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "query_failed")
		return
	}
	defer rows.Close()

	out := []ActionInvocationRow{}
	for rows.Next() {
		var iv ActionInvocationRow
		if err := rows.Scan(&iv.ID, &iv.ActionID, &iv.OutageID, &iv.Transition, &iv.ApprovedBy,
			&iv.RenderedPrompt, &iv.Status, &iv.Detail, &iv.InvocationRef, &iv.FiredAt); err != nil {
			writeError(w, http.StatusInternalServerError, "scan_failed")
			return
		}
		out = append(out, iv)
	}
	writeJSON(w, http.StatusOK, out)
}

// actionSelectCols / actionReturnCols centralise the column list so every query
// scans into scanAction consistently. The "a." alias matches the joins above.
const actionSelectCols = `
	SELECT a.id, a.profile_id, a.name, a.action_type, a.prompt_template, a.trigger_on,
	       a.is_enabled, a.is_admin_approved, a.approved_by, a.approved_at,
	       a.rate_limit_per_hour, a.created_at, a.updated_at
	  FROM platform_actions a`

const actionReturnCols = `id, profile_id, name, action_type, prompt_template, trigger_on,
	is_enabled, is_admin_approved, approved_by, approved_at, rate_limit_per_hour, created_at, updated_at`

const actionReturnColsPrefixed = `a.id, a.profile_id, a.name, a.action_type, a.prompt_template, a.trigger_on,
	a.is_enabled, a.is_admin_approved, a.approved_by, a.approved_at, a.rate_limit_per_hour, a.created_at, a.updated_at`

func scanAction(s rowScanner) (PlatformAction, error) {
	var a PlatformAction
	if err := s.Scan(&a.ID, &a.ProfileID, &a.Name, &a.ActionType, &a.PromptTemplate, &a.TriggerOn,
		&a.IsEnabled, &a.IsAdminApproved, &a.ApprovedBy, &a.ApprovedAt,
		&a.RateLimitPerHour, &a.CreatedAt, &a.UpdatedAt); err != nil {
		return PlatformAction{}, err
	}
	return a, nil
}
