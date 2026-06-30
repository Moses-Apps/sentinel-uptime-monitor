package handler

import (
	"database/sql"
	"net/http"
	"time"

	"github.com/moses-platform/fullstack-oidc/internal/config"
	"github.com/moses-platform/fullstack-oidc/internal/status"
)

// StatusHandler serves the Overview traffic light (altitude 1). It computes
// the single aggregated light from the open outages of the endpoints in the
// caller's SELECTED profiles, using the shared status.Aggregate rule. With no
// data yet it returns GREEN — the intentional empty state.
type StatusHandler struct {
	db *sql.DB
}

// NewStatusHandler builds a StatusHandler.
func NewStatusHandler(db *sql.DB) *StatusHandler {
	return &StatusHandler{db: db}
}

// StatusResponse is the wire shape of GET /api/v1/status.
type StatusResponse struct {
	Light            status.Light `json:"light"`
	SelectedProfiles int          `json:"selected_profiles"`
	TotalEndpoints   int          `json:"total_endpoints"`
	OpenOutages      int          `json:"open_outages"`
	EvaluatedAt      time.Time    `json:"evaluated_at"`
}

// Status returns the aggregated traffic light for the caller.
func (h *StatusHandler) Status(w http.ResponseWriter, r *http.Request) {
	sub, ok := owner(w, r)
	if !ok {
		return
	}
	tenant := config.SelfTenantID()
	now := time.Now()

	var selected, endpoints int
	if err := h.db.QueryRowContext(r.Context(),
		`SELECT count(*) FROM profiles
		  WHERE tenant_id = $1 AND owner_user_id = $2 AND is_selected`,
		tenant, sub).Scan(&selected); err != nil {
		writeError(w, http.StatusInternalServerError, "query_failed")
		return
	}
	if err := h.db.QueryRowContext(r.Context(),
		`SELECT count(*) FROM endpoints e
		   JOIN profiles p ON p.id = e.profile_id
		  WHERE p.tenant_id = $1 AND p.owner_user_id = $2 AND p.is_selected AND e.is_enabled`,
		tenant, sub).Scan(&endpoints); err != nil {
		writeError(w, http.StatusInternalServerError, "query_failed")
		return
	}

	// Open outages for endpoints in the caller's selected profiles.
	rows, err := h.db.QueryContext(r.Context(),
		`SELECT o.started_at
		   FROM outages o
		   JOIN endpoints e ON e.id = o.endpoint_id
		   JOIN profiles p  ON p.id = e.profile_id
		  WHERE p.tenant_id = $1 AND p.owner_user_id = $2 AND p.is_selected AND o.is_open`,
		tenant, sub)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "query_failed")
		return
	}
	defer rows.Close()

	open := []status.OpenOutage{}
	for rows.Next() {
		var startedAt time.Time
		if err := rows.Scan(&startedAt); err != nil {
			writeError(w, http.StatusInternalServerError, "scan_failed")
			return
		}
		open = append(open, status.OpenOutage{StartedAt: startedAt})
	}

	writeJSON(w, http.StatusOK, StatusResponse{
		Light:            status.Aggregate(open, now),
		SelectedProfiles: selected,
		TotalEndpoints:   endpoints,
		OpenOutages:      len(open),
		EvaluatedAt:      now,
	})
}
