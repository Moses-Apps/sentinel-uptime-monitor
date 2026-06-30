package handler

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/moses-platform/fullstack-oidc/internal/config"
	"github.com/moses-platform/fullstack-oidc/internal/notify"
)

// NotificationsHandler serves Lane C: the custom notification designer
// (per-channel templates under a profile), the live render-preview, the
// in-app feed, and a simulate endpoint that drives the delivery dispatcher
// against a synthetic transition. Every row is scoped through its profile,
// which is owned by BOTH the deploy-pinned tenant and the OIDC subject.
type NotificationsHandler struct {
	db         *sql.DB
	dispatcher *notify.DBDispatcher
}

// NewNotificationsHandler builds a NotificationsHandler.
func NewNotificationsHandler(db *sql.DB) *NotificationsHandler {
	return &NotificationsHandler{db: db, dispatcher: notify.NewDBDispatcher(db)}
}

// NotificationDesign is the wire shape of a notification design.
type NotificationDesign struct {
	ID              string          `json:"id"`
	ProfileID       string          `json:"profile_id"`
	Name            string          `json:"name"`
	Channel         string          `json:"channel"`
	SubjectTemplate string          `json:"subject_template"`
	BodyTemplate    string          `json:"body_template"`
	TriggerOn       string          `json:"trigger_on"`
	Target          json.RawMessage `json:"target"`
	IsEnabled       bool            `json:"is_enabled"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

var (
	validChannels = map[string]bool{"email": true, "webhook": true, "in_app": true}
	validTriggers = map[string]bool{"down": true, "up": true, "both": true}
)

// ownProfile returns the profile's name if it belongs to the caller, else
// sql.ErrNoRows. Used to authorize the {id} in /profiles/{id}/notifications.
func (h *NotificationsHandler) ownProfile(r *http.Request, sub, profileID string) (string, error) {
	var name string
	err := h.db.QueryRowContext(r.Context(),
		`SELECT name FROM profiles WHERE tenant_id = $1 AND owner_user_id = $2 AND id = $3`,
		config.SelfTenantID(), sub, profileID).Scan(&name)
	return name, err
}

// List returns a profile's notification designs, newest first.
func (h *NotificationsHandler) List(w http.ResponseWriter, r *http.Request) {
	sub, ok := owner(w, r)
	if !ok {
		return
	}
	profileID := r.PathValue("id")
	if _, err := h.ownProfile(r, sub, profileID); err != nil {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	rows, err := h.db.QueryContext(r.Context(),
		`SELECT id, profile_id, name, channel, subject_template, body_template,
		        trigger_on, target, is_enabled, created_at, updated_at
		   FROM notification_designs
		  WHERE profile_id = $1
		  ORDER BY created_at DESC`, profileID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "query_failed")
		return
	}
	defer rows.Close()

	out := []NotificationDesign{}
	for rows.Next() {
		d, err := scanDesign(rows)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "scan_failed")
			return
		}
		out = append(out, d)
	}
	writeJSON(w, http.StatusOK, out)
}

type designInput struct {
	Name            string          `json:"name"`
	Channel         string          `json:"channel"`
	SubjectTemplate string          `json:"subject_template"`
	BodyTemplate    string          `json:"body_template"`
	TriggerOn       string          `json:"trigger_on"`
	Target          json.RawMessage `json:"target"`
	IsEnabled       *bool           `json:"is_enabled"`
}

// validate normalizes and checks a design input, returning a clean copy or an
// error code suitable for a 400.
func (in designInput) validate() (name, channel, trigger string, target []byte, enabled bool, code string) {
	name = strings.TrimSpace(in.Name)
	if name == "" {
		return "", "", "", nil, false, "name_required"
	}
	channel = strings.TrimSpace(in.Channel)
	if channel == "" {
		channel = "in_app"
	}
	if !validChannels[channel] {
		return "", "", "", nil, false, "invalid_channel"
	}
	trigger = strings.TrimSpace(in.TriggerOn)
	if trigger == "" {
		trigger = "both"
	}
	if !validTriggers[trigger] {
		return "", "", "", nil, false, "invalid_trigger_on"
	}
	target = []byte(in.Target)
	if len(target) == 0 || !json.Valid(target) {
		target = []byte("{}")
	}
	enabled = true
	if in.IsEnabled != nil {
		enabled = *in.IsEnabled
	}
	return name, channel, trigger, target, enabled, ""
}

// Create inserts a new notification design under the caller's profile.
func (h *NotificationsHandler) Create(w http.ResponseWriter, r *http.Request) {
	sub, ok := owner(w, r)
	if !ok {
		return
	}
	profileID := r.PathValue("id")
	if _, err := h.ownProfile(r, sub, profileID); err != nil {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	var in designInput
	if err := decodeBody(w, r, &in); err != nil {
		return
	}
	name, channel, trigger, target, enabled, code := in.validate()
	if code != "" {
		writeError(w, http.StatusBadRequest, code)
		return
	}

	row := h.db.QueryRowContext(r.Context(),
		`INSERT INTO notification_designs
		   (profile_id, name, channel, subject_template, body_template, trigger_on, target, is_enabled)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		 RETURNING id, profile_id, name, channel, subject_template, body_template,
		           trigger_on, target, is_enabled, created_at, updated_at`,
		profileID, name, channel, in.SubjectTemplate, in.BodyTemplate, trigger, target, enabled)
	d, err := scanDesign(row)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "insert_failed")
		return
	}
	writeJSON(w, http.StatusCreated, d)
}

// Get returns one design owned (via its profile) by the caller.
func (h *NotificationsHandler) Get(w http.ResponseWriter, r *http.Request) {
	sub, ok := owner(w, r)
	if !ok {
		return
	}
	row := h.db.QueryRowContext(r.Context(), designSelectByID, config.SelfTenantID(), sub, r.PathValue("id"))
	d, err := scanDesign(row)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "query_failed")
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// Update replaces a design's fields (PUT — the UI sends the full object).
func (h *NotificationsHandler) Update(w http.ResponseWriter, r *http.Request) {
	sub, ok := owner(w, r)
	if !ok {
		return
	}
	var in designInput
	if err := decodeBody(w, r, &in); err != nil {
		return
	}
	name, channel, trigger, target, enabled, code := in.validate()
	if code != "" {
		writeError(w, http.StatusBadRequest, code)
		return
	}
	row := h.db.QueryRowContext(r.Context(),
		`UPDATE notification_designs d
		    SET name = $4, channel = $5, subject_template = $6, body_template = $7,
		        trigger_on = $8, target = $9, is_enabled = $10, updated_at = now()
		   FROM profiles p
		  WHERE d.profile_id = p.id AND d.id = $3
		    AND p.tenant_id = $1 AND p.owner_user_id = $2
		 RETURNING d.id, d.profile_id, d.name, d.channel, d.subject_template, d.body_template,
		           d.trigger_on, d.target, d.is_enabled, d.created_at, d.updated_at`,
		config.SelfTenantID(), sub, r.PathValue("id"),
		name, channel, in.SubjectTemplate, in.BodyTemplate, trigger, target, enabled)
	d, err := scanDesign(row)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "update_failed")
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// Delete removes a design owned (via its profile) by the caller.
func (h *NotificationsHandler) Delete(w http.ResponseWriter, r *http.Request) {
	sub, ok := owner(w, r)
	if !ok {
		return
	}
	res, err := h.db.ExecContext(r.Context(),
		`DELETE FROM notification_designs d
		  USING profiles p
		  WHERE d.profile_id = p.id AND d.id = $3
		    AND p.tenant_id = $1 AND p.owner_user_id = $2`,
		config.SelfTenantID(), sub, r.PathValue("id"))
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

type previewInput struct {
	SubjectTemplate string      `json:"subject_template"`
	BodyTemplate    string      `json:"body_template"`
	Vars            *previewVar `json:"vars"`
}

type previewVar struct {
	EndpointName   *string `json:"endpoint_name"`
	EndpointURL    *string `json:"endpoint_url"`
	Status         *string `json:"status"`
	OutageDuration *string `json:"outage_duration"`
	ProfileName    *string `json:"profile_name"`
	CheckedAt      *string `json:"checked_at"`
}

// Preview renders the supplied templates against a sample (or caller-supplied)
// variable set WITHOUT persisting or sending anything — this powers the live
// preview in the designer UI. The profile name in the sample defaults to the
// real profile so the preview feels concrete.
func (h *NotificationsHandler) Preview(w http.ResponseWriter, r *http.Request) {
	sub, ok := owner(w, r)
	if !ok {
		return
	}
	profileName, err := h.ownProfile(r, sub, r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	var in previewInput
	if err := decodeBody(w, r, &in); err != nil {
		return
	}
	v := notify.SampleVars()
	v.ProfileName = profileName
	if in.Vars != nil {
		applyVarOverrides(&v, in.Vars)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"subject":   notify.Render(in.SubjectTemplate, v),
		"body":      notify.Render(in.BodyTemplate, v),
		"variables": notify.KnownVariables,
	})
}

func applyVarOverrides(v *notify.Vars, o *previewVar) {
	set := func(dst *string, src *string) {
		if src != nil {
			*dst = *src
		}
	}
	set(&v.EndpointName, o.EndpointName)
	set(&v.EndpointURL, o.EndpointURL)
	set(&v.Status, o.Status)
	set(&v.OutageDuration, o.OutageDuration)
	set(&v.ProfileName, o.ProfileName)
	set(&v.CheckedAt, o.CheckedAt)
}

type simulateInput struct {
	Transition      string `json:"transition"` // "down" | "up"
	EndpointName    string `json:"endpoint_name"`
	EndpointURL     string `json:"endpoint_url"`
	OutageID        string `json:"outage_id"`
	DurationSeconds int    `json:"duration_seconds"`
}

// Simulate drives the delivery dispatcher against a synthetic transition for
// the caller's profile, exactly as Lane B's engine will once merged. It lets
// the acceptance criteria be exercised without a live monitoring run: matching
// enabled designs render and dispatch; the dedupe ledger prevents duplicates
// when the same outage_id+transition is replayed.
func (h *NotificationsHandler) Simulate(w http.ResponseWriter, r *http.Request) {
	sub, ok := owner(w, r)
	if !ok {
		return
	}
	profileID := r.PathValue("id")
	if _, err := h.ownProfile(r, sub, profileID); err != nil {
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
		// Generate a stable id so repeated calls without one each get a fresh
		// outage (and thus fire), while a caller can pass a fixed id to prove
		// dedupe.
		if err := h.db.QueryRowContext(r.Context(), `SELECT gen_random_uuid()`).Scan(&outageID); err != nil {
			writeError(w, http.StatusInternalServerError, "id_failed")
			return
		}
	}

	results, err := h.dispatcher.Dispatch(r.Context(), notify.Transition{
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
		"dispatched": results,
	})
}

// InAppNotification is the wire shape of a persisted in-app feed entry.
type InAppNotification struct {
	ID           string    `json:"id"`
	ProfileID    *string   `json:"profile_id"`
	DesignID     *string   `json:"design_id"`
	EndpointName string    `json:"endpoint_name"`
	Transition   string    `json:"transition"`
	Subject      string    `json:"subject"`
	Body         string    `json:"body"`
	IsRead       bool      `json:"is_read"`
	CreatedAt    time.Time `json:"created_at"`
}

// Feed returns the caller's in-app notifications, newest first.
func (h *NotificationsHandler) Feed(w http.ResponseWriter, r *http.Request) {
	sub, ok := owner(w, r)
	if !ok {
		return
	}
	rows, err := h.db.QueryContext(r.Context(),
		`SELECT id, profile_id, design_id, endpoint_name, transition, subject, body, is_read, created_at
		   FROM in_app_notifications
		  WHERE tenant_id = $1 AND owner_user_id = $2
		  ORDER BY created_at DESC
		  LIMIT 200`,
		config.SelfTenantID(), sub)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "query_failed")
		return
	}
	defer rows.Close()

	out := []InAppNotification{}
	for rows.Next() {
		var n InAppNotification
		if err := rows.Scan(&n.ID, &n.ProfileID, &n.DesignID, &n.EndpointName,
			&n.Transition, &n.Subject, &n.Body, &n.IsRead, &n.CreatedAt); err != nil {
			writeError(w, http.StatusInternalServerError, "scan_failed")
			return
		}
		out = append(out, n)
	}
	writeJSON(w, http.StatusOK, out)
}

// MarkRead flips an in-app notification's is_read flag to true.
func (h *NotificationsHandler) MarkRead(w http.ResponseWriter, r *http.Request) {
	sub, ok := owner(w, r)
	if !ok {
		return
	}
	res, err := h.db.ExecContext(r.Context(),
		`UPDATE in_app_notifications SET is_read = TRUE
		  WHERE tenant_id = $1 AND owner_user_id = $2 AND id = $3`,
		config.SelfTenantID(), sub, r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "update_failed")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// designSelectByID fetches one design joined to its owning profile for authz.
const designSelectByID = `
	SELECT d.id, d.profile_id, d.name, d.channel, d.subject_template, d.body_template,
	       d.trigger_on, d.target, d.is_enabled, d.created_at, d.updated_at
	  FROM notification_designs d
	  JOIN profiles p ON p.id = d.profile_id
	 WHERE p.tenant_id = $1 AND p.owner_user_id = $2 AND d.id = $3`

// rowScanner is satisfied by both *sql.Row and *sql.Rows.
type rowScanner interface {
	Scan(dest ...any) error
}

func scanDesign(s rowScanner) (NotificationDesign, error) {
	var d NotificationDesign
	var target []byte
	if err := s.Scan(&d.ID, &d.ProfileID, &d.Name, &d.Channel, &d.SubjectTemplate,
		&d.BodyTemplate, &d.TriggerOn, &target, &d.IsEnabled, &d.CreatedAt, &d.UpdatedAt); err != nil {
		return NotificationDesign{}, err
	}
	if len(target) == 0 {
		target = []byte("{}")
	}
	d.Target = json.RawMessage(target)
	return d, nil
}
