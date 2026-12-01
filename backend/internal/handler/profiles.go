package handler

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/moses-platform/fullstack-oidc/internal/config"
	"github.com/moses-platform/fullstack-oidc/internal/oidcauth"
)

// ProfilesHandler serves the Notification Profiles CRUD + select-toggle —
// the only fully-implemented Sentinel resource in the foundation. Every row
// is scoped by the deploy-pinned tenant id (config.SelfTenantID) ONLY: all
// authenticated users in the tenant — and the tenant-acting agent — share one
// space, so a profile created by any of them is visible and editable by all.
// Handlers are thin: validate, query, encode.
type ProfilesHandler struct {
	db *sql.DB
}

// NewProfilesHandler builds a ProfilesHandler.
func NewProfilesHandler(db *sql.DB) *ProfilesHandler {
	return &ProfilesHandler{db: db}
}

// Profile is the wire shape of a notification profile.
type Profile struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Color       string    `json:"color"`
	IsSelected  bool      `json:"is_selected"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

const defaultProfileColor = "#5B8DEF"

// owner is the authentication gate for protected routes: it requires an
// authenticated caller (writing 401 and returning ok=false otherwise), but
// ownership / visibility no longer depend on the subject — all authenticated
// tenant users and the tenant-acting agent see the same shared data set.
func owner(w http.ResponseWriter, r *http.Request) (ok bool) {
	id := oidcauth.IdentityFrom(r.Context())
	if !id.Authenticated || id.Subject == "" {
		writeError(w, http.StatusUnauthorized, "unauthenticated")
		return false
	}
	return true
}

// List returns the tenant's profiles, newest first.
func (h *ProfilesHandler) List(w http.ResponseWriter, r *http.Request) {
	if !owner(w, r) {
		return
	}
	rows, err := h.db.QueryContext(r.Context(),
		`SELECT id, name, description, color, is_selected, created_at, updated_at
		   FROM profiles
		  WHERE tenant_id = $1
		  ORDER BY created_at DESC`,
		config.SelfTenantID())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "query_failed")
		return
	}
	defer rows.Close()

	out := []Profile{}
	for rows.Next() {
		var p Profile
		if err := rows.Scan(&p.ID, &p.Name, &p.Description, &p.Color, &p.IsSelected, &p.CreatedAt, &p.UpdatedAt); err != nil {
			writeError(w, http.StatusInternalServerError, "scan_failed")
			return
		}
		out = append(out, p)
	}
	writeJSON(w, http.StatusOK, out)
}

type profileInput struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Color       string `json:"color"`
}

// Create inserts a new profile in the shared tenant space.
func (h *ProfilesHandler) Create(w http.ResponseWriter, r *http.Request) {
	if !requireWriter(w, r) {
		return
	}
	var in profileInput
	if err := decodeBody(w, r, &in); err != nil {
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "name_required")
		return
	}
	color := strings.TrimSpace(in.Color)
	if color == "" {
		color = defaultProfileColor
	}

	var p Profile
	err := h.db.QueryRowContext(r.Context(),
		`INSERT INTO profiles (tenant_id, name, description, color)
		 VALUES ($1, $2, $3, $4)
		 RETURNING id, name, description, color, is_selected, created_at, updated_at`,
		config.SelfTenantID(), name, strings.TrimSpace(in.Description), color).
		Scan(&p.ID, &p.Name, &p.Description, &p.Color, &p.IsSelected, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "insert_failed")
		return
	}
	writeJSON(w, http.StatusCreated, p)
}

// Get returns a single profile in the shared tenant space.
func (h *ProfilesHandler) Get(w http.ResponseWriter, r *http.Request) {
	if !owner(w, r) {
		return
	}
	p, err := h.fetch(r, r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "query_failed")
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// Update renames / re-describes / re-colors a profile. Absent fields are left
// unchanged (a PATCH-like PUT — the UI sends the full object).
func (h *ProfilesHandler) Update(w http.ResponseWriter, r *http.Request) {
	if !requireWriter(w, r) {
		return
	}
	var in profileInput
	if err := decodeBody(w, r, &in); err != nil {
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "name_required")
		return
	}
	color := strings.TrimSpace(in.Color)
	if color == "" {
		color = defaultProfileColor
	}

	var p Profile
	err := h.db.QueryRowContext(r.Context(),
		`UPDATE profiles
		    SET name = $2, description = $3, color = $4, updated_at = now()
		  WHERE tenant_id = $1 AND id = $5
		 RETURNING id, name, description, color, is_selected, created_at, updated_at`,
		config.SelfTenantID(), name, strings.TrimSpace(in.Description), color, r.PathValue("id")).
		Scan(&p.ID, &p.Name, &p.Description, &p.Color, &p.IsSelected, &p.CreatedAt, &p.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "update_failed")
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// Delete removes a profile (cascading to its endpoints/notifications/actions).
func (h *ProfilesHandler) Delete(w http.ResponseWriter, r *http.Request) {
	if !requireWriter(w, r) {
		return
	}
	res, err := h.db.ExecContext(r.Context(),
		`DELETE FROM profiles WHERE tenant_id = $1 AND id = $2`,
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

// Select flips a profile's is_selected flag. The Overview traffic light
// aggregates the endpoints of the currently-selected profiles.
func (h *ProfilesHandler) Select(w http.ResponseWriter, r *http.Request) {
	if !requireWriter(w, r) {
		return
	}
	var p Profile
	err := h.db.QueryRowContext(r.Context(),
		`UPDATE profiles
		    SET is_selected = NOT is_selected, updated_at = now()
		  WHERE tenant_id = $1 AND id = $2
		 RETURNING id, name, description, color, is_selected, created_at, updated_at`,
		config.SelfTenantID(), r.PathValue("id")).
		Scan(&p.ID, &p.Name, &p.Description, &p.Color, &p.IsSelected, &p.CreatedAt, &p.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "update_failed")
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (h *ProfilesHandler) fetch(r *http.Request, id string) (Profile, error) {
	var p Profile
	err := h.db.QueryRowContext(r.Context(),
		`SELECT id, name, description, color, is_selected, created_at, updated_at
		   FROM profiles
		  WHERE tenant_id = $1 AND id = $2`,
		config.SelfTenantID(), id).
		Scan(&p.ID, &p.Name, &p.Description, &p.Color, &p.IsSelected, &p.CreatedAt, &p.UpdatedAt)
	return p, err
}
