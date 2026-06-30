package handler

import (
	"database/sql"
	"net/http"
	"strings"
	"time"

	"github.com/moses-platform/fullstack-oidc/internal/config"
	"github.com/moses-platform/fullstack-oidc/internal/status"
)

// StatusHandler serves the Overview traffic light (altitude 1). It computes
// the single aggregated light from the open outages of the endpoints in the
// caller's SELECTED profiles (or an explicit ?profile_ids= set), using the
// shared status.Aggregate + status.Worst rules so the API and any downstream
// lane agree. With no data it returns GREEN — the intentional empty state.
type StatusHandler struct {
	db *sql.DB
}

// NewStatusHandler builds a StatusHandler.
func NewStatusHandler(db *sql.DB) *StatusHandler {
	return &StatusHandler{db: db}
}

// EndpointStatus is the per-endpoint roll-up: its current light and, when down,
// the age-bearing outage start.
type EndpointStatus struct {
	EndpointID      string       `json:"endpoint_id"`
	Name            string       `json:"name"`
	Status          status.Light `json:"status"`
	OutageStartedAt *time.Time   `json:"outage_started_at"`
}

// ProfileStatus is the per-profile roll-up: the worst of its enabled
// endpoints' lights, plus those endpoints.
type ProfileStatus struct {
	ProfileID string           `json:"profile_id"`
	Name      string           `json:"name"`
	Severity  status.Light     `json:"severity"`
	Endpoints []EndpointStatus `json:"endpoints"`
}

// StatusResponse is the wire shape of GET /api/v1/status. `light` is the
// overall Overview signal (the worst profile severity); the per-profile and
// per-endpoint breakdown powers the drill-down UI. The summary counts are
// retained for the headline stats.
type StatusResponse struct {
	Light            status.Light    `json:"light"`
	SelectedProfiles int             `json:"selected_profiles"`
	TotalEndpoints   int             `json:"total_endpoints"`
	OpenOutages      int             `json:"open_outages"`
	EvaluatedAt      time.Time       `json:"evaluated_at"`
	Profiles         []ProfileStatus `json:"profiles"`
}

// Status returns the aggregated traffic light plus the per-profile /
// per-endpoint breakdown for the caller.
func (h *StatusHandler) Status(w http.ResponseWriter, r *http.Request) {
	sub, ok := owner(w, r)
	if !ok {
		return
	}
	tenant := config.SelfTenantID()
	now := time.Now()

	// Explicit ?profile_ids=a,b,c selects those profiles; otherwise the
	// is_selected set is used.
	var explicitIDs []string
	if raw := r.URL.Query().Get("profile_ids"); strings.TrimSpace(raw) != "" {
		for _, part := range strings.Split(raw, ",") {
			if id := strings.TrimSpace(part); id != "" {
				explicitIDs = append(explicitIDs, id)
			}
		}
	}

	// One query: profiles (filtered) LEFT JOINed to their enabled endpoints
	// and any open outage. A profile with no endpoints still yields a row.
	query := `
		SELECT p.id, p.name, e.id, e.name, o.started_at
		  FROM profiles p
		  LEFT JOIN endpoints e ON e.profile_id = p.id AND e.is_enabled
		  LEFT JOIN outages  o ON o.endpoint_id = e.id AND o.is_open
		 WHERE p.tenant_id = $1 AND p.owner_user_id = $2`
	args := []any{tenant, sub}
	if len(explicitIDs) > 0 {
		query += ` AND p.id::text = ANY($3)`
		args = append(args, pgTextArray(explicitIDs))
	} else {
		query += ` AND p.is_selected`
	}
	query += ` ORDER BY p.created_at, e.created_at`

	rows, err := h.db.QueryContext(r.Context(), query, args...)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "query_failed")
		return
	}
	defer rows.Close()

	// Preserve first-seen order of profiles.
	order := []string{}
	byID := map[string]*ProfileStatus{}
	totalEndpoints, openOutages := 0, 0

	for rows.Next() {
		var (
			pID, pName string
			eID, eName sql.NullString
			startedAt  sql.NullTime
		)
		if err := rows.Scan(&pID, &pName, &eID, &eName, &startedAt); err != nil {
			writeError(w, http.StatusInternalServerError, "scan_failed")
			return
		}
		ps, seen := byID[pID]
		if !seen {
			ps = &ProfileStatus{ProfileID: pID, Name: pName, Endpoints: []EndpointStatus{}}
			byID[pID] = ps
			order = append(order, pID)
		}
		if !eID.Valid {
			continue // profile with no enabled endpoints
		}
		totalEndpoints++

		es := EndpointStatus{EndpointID: eID.String, Name: eName.String, Status: status.Green}
		if startedAt.Valid {
			openOutages++
			t := startedAt.Time
			es.OutageStartedAt = &t
			es.Status = status.Aggregate([]status.OpenOutage{{StartedAt: t}}, now)
		}
		ps.Endpoints = append(ps.Endpoints, es)
	}
	if err := rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "scan_failed")
		return
	}

	profiles := make([]ProfileStatus, 0, len(order))
	profileLights := make([]status.Light, 0, len(order))
	for _, id := range order {
		ps := byID[id]
		lights := make([]status.Light, 0, len(ps.Endpoints))
		for _, e := range ps.Endpoints {
			lights = append(lights, e.Status)
		}
		ps.Severity = status.Worst(lights...)
		profileLights = append(profileLights, ps.Severity)
		profiles = append(profiles, *ps)
	}

	writeJSON(w, http.StatusOK, StatusResponse{
		Light:            status.Worst(profileLights...),
		SelectedProfiles: len(profiles),
		TotalEndpoints:   totalEndpoints,
		OpenOutages:      openOutages,
		EvaluatedAt:      now,
		Profiles:         profiles,
	})
}

// pgTextArray renders a []string as a Postgres text[] literal for `= ANY($n)`.
// IDs are UUIDs from our own rows; we still quote/escape defensively.
func pgTextArray(xs []string) string {
	parts := make([]string, len(xs))
	for i, x := range xs {
		parts[i] = `"` + strings.ReplaceAll(strings.ReplaceAll(x, `\`, `\\`), `"`, `\"`) + `"`
	}
	return "{" + strings.Join(parts, ",") + "}"
}
