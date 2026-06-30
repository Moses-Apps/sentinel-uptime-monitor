package handler

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/moses-platform/fullstack-oidc/internal/config"
	"github.com/moses-platform/fullstack-oidc/internal/cred"
)

// CredentialsHandler manages a PRIVATE endpoint's Keycloak credentials at
// /api/v1/endpoints/{id}/credentials.
//
// The password is the ONLY write-only field in Sentinel: it is sealed with
// AES-256-GCM (key from SENTINEL_CRED_KEY) before it touches the database and
// is NEVER returned — not as plaintext, not as ciphertext. GET returns metadata
// only (issuer, client, username, whether a secret is set). Setting credentials
// promotes the endpoint to `private`; rotating them re-seals the password and
// invalidates any cached bearer token so the next probe logs in afresh.
type CredentialsHandler struct {
	db     *sql.DB
	cipher *cred.Cipher // nil ⇒ no encryption key configured (writes refused)
}

// NewCredentialsHandler builds a CredentialsHandler. cipher may be nil in dev
// (no SENTINEL_CRED_KEY) — in that case credential writes return 503.
func NewCredentialsHandler(db *sql.DB, cipher *cred.Cipher) *CredentialsHandler {
	return &CredentialsHandler{db: db, cipher: cipher}
}

// CredentialView is the metadata-only wire shape. It deliberately has NO field
// that could carry the password (plaintext or ciphertext).
type CredentialView struct {
	Configured       bool       `json:"configured"`
	AuthType         string     `json:"auth_type"`
	KeycloakIssuer   string     `json:"keycloak_issuer"`
	KeycloakClientID string     `json:"keycloak_client_id"`
	Username         string     `json:"username"`
	HasSecret        bool       `json:"has_secret"`
	UpdatedAt        *time.Time `json:"updated_at"`
}

type credentialInput struct {
	KeycloakIssuer   string `json:"keycloak_issuer"`
	KeycloakClientID string `json:"keycloak_client_id"`
	Username         string `json:"username"`
	Password         string `json:"password"`
}

type normalizedCredential struct {
	issuer   string
	clientID string
	username string
	password string
}

// normalizeCredentialInput validates a set/rotate body. All four fields are
// required — a rotation re-supplies the full credential, never a partial one.
func normalizeCredentialInput(in credentialInput) (normalizedCredential, string, bool) {
	var v normalizedCredential
	v.issuer = strings.TrimSpace(in.KeycloakIssuer)
	if v.issuer == "" {
		return v, "issuer_required", false
	}
	if !strings.HasPrefix(v.issuer, "http://") && !strings.HasPrefix(v.issuer, "https://") {
		return v, "issuer_must_be_http", false
	}
	v.clientID = strings.TrimSpace(in.KeycloakClientID)
	if v.clientID == "" {
		return v, "client_id_required", false
	}
	v.username = strings.TrimSpace(in.Username)
	if v.username == "" {
		return v, "username_required", false
	}
	// The password is taken verbatim (not trimmed) but must be non-empty.
	if in.Password == "" {
		return v, "password_required", false
	}
	v.password = in.Password
	return v, "", true
}

// Get returns credential metadata for an endpoint the caller owns. It never
// exposes the secret. A private endpoint with no credentials row yet returns
// configured=false (200), not 404.
func (h *CredentialsHandler) Get(w http.ResponseWriter, r *http.Request) {
	sub, ok := owner(w, r)
	if !ok {
		return
	}
	endpointID := r.PathValue("id")
	if !h.ownsEndpoint(r, sub, endpointID) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}

	var (
		authType, issuer, clientID, username string
		hasCiphertext                        bool
		updatedAt                            time.Time
		found                                bool
	)
	err := h.db.QueryRowContext(r.Context(),
		`SELECT auth_type, keycloak_issuer, keycloak_client_id, username,
		        (secret_ciphertext IS NOT NULL), updated_at
		   FROM endpoint_credentials WHERE endpoint_id = $1`,
		endpointID).Scan(&authType, &issuer, &clientID, &username, &hasCiphertext, &updatedAt)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		found = false
	case err != nil:
		writeError(w, http.StatusInternalServerError, "query_failed")
		return
	default:
		found = true
	}

	view := CredentialView{
		Configured:       found,
		AuthType:         authType,
		KeycloakIssuer:   issuer,
		KeycloakClientID: clientID,
		Username:         username,
		HasSecret:        hasCiphertext,
	}
	if found {
		ua := updatedAt
		view.UpdatedAt = &ua
	}
	writeJSON(w, http.StatusOK, view)
}

// Set creates or rotates the credentials for an endpoint the caller owns. The
// password is encrypted at rest, the endpoint is promoted to `private`, and any
// cached bearer token is invalidated (so a rotation forces a fresh login).
func (h *CredentialsHandler) Set(w http.ResponseWriter, r *http.Request) {
	sub, ok := owner(w, r)
	if !ok {
		return
	}
	endpointID := r.PathValue("id")
	if !h.ownsEndpoint(r, sub, endpointID) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if h.cipher == nil {
		writeError(w, http.StatusServiceUnavailable, "encryption_unavailable")
		return
	}

	var in credentialInput
	if err := decodeBody(w, r, &in); err != nil {
		return
	}
	v, code, ok := normalizeCredentialInput(in)
	if !ok {
		writeError(w, http.StatusBadRequest, code)
		return
	}

	ciphertext, nonce, err := h.cipher.Encrypt([]byte(v.password))
	if err != nil {
		// Do not surface crypto internals.
		writeError(w, http.StatusInternalServerError, "encryption_failed")
		return
	}

	tx, err := h.db.BeginTx(r.Context(), nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "tx_failed")
		return
	}
	defer func() { _ = tx.Rollback() }()

	// Promote the endpoint to private so the scheduler authenticates it.
	if _, err := tx.ExecContext(r.Context(),
		`UPDATE endpoints SET kind = 'private', updated_at = now() WHERE id = $1`,
		endpointID); err != nil {
		writeError(w, http.StatusInternalServerError, "update_failed")
		return
	}

	// Upsert the credential, re-sealing the password and clearing token_cache so
	// the previously cached token (if any) is invalidated on rotation.
	if _, err := tx.ExecContext(r.Context(),
		`INSERT INTO endpoint_credentials
		   (endpoint_id, auth_type, keycloak_issuer, keycloak_client_id, username,
		    secret_ciphertext, secret_nonce, token_cache, updated_at)
		 VALUES ($1, 'keycloak_password', $2, $3, $4, $5, $6, NULL, now())
		 ON CONFLICT (endpoint_id) DO UPDATE
		   SET keycloak_issuer    = EXCLUDED.keycloak_issuer,
		       keycloak_client_id = EXCLUDED.keycloak_client_id,
		       username           = EXCLUDED.username,
		       secret_ciphertext  = EXCLUDED.secret_ciphertext,
		       secret_nonce       = EXCLUDED.secret_nonce,
		       token_cache        = NULL,
		       updated_at         = now()`,
		endpointID, v.issuer, v.clientID, v.username, ciphertext, nonce); err != nil {
		writeError(w, http.StatusInternalServerError, "upsert_failed")
		return
	}
	if err := tx.Commit(); err != nil {
		writeError(w, http.StatusInternalServerError, "commit_failed")
		return
	}

	writeJSON(w, http.StatusOK, CredentialView{
		Configured:       true,
		AuthType:         "keycloak_password",
		KeycloakIssuer:   v.issuer,
		KeycloakClientID: v.clientID,
		Username:         v.username,
		HasSecret:        true,
	})
}

// Delete removes an endpoint's credentials and reverts it to a public endpoint.
func (h *CredentialsHandler) Delete(w http.ResponseWriter, r *http.Request) {
	sub, ok := owner(w, r)
	if !ok {
		return
	}
	endpointID := r.PathValue("id")
	if !h.ownsEndpoint(r, sub, endpointID) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}

	tx, err := h.db.BeginTx(r.Context(), nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "tx_failed")
		return
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(r.Context(),
		`DELETE FROM endpoint_credentials WHERE endpoint_id = $1`, endpointID); err != nil {
		writeError(w, http.StatusInternalServerError, "delete_failed")
		return
	}
	if _, err := tx.ExecContext(r.Context(),
		`UPDATE endpoints SET kind = 'public', updated_at = now() WHERE id = $1`,
		endpointID); err != nil {
		writeError(w, http.StatusInternalServerError, "update_failed")
		return
	}
	if err := tx.Commit(); err != nil {
		writeError(w, http.StatusInternalServerError, "commit_failed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ownsEndpoint reports whether the caller owns the endpoint via its profile.
func (h *CredentialsHandler) ownsEndpoint(r *http.Request, sub, endpointID string) bool {
	var exists bool
	err := h.db.QueryRowContext(r.Context(),
		`SELECT EXISTS(
		   SELECT 1 FROM endpoints e
		     JOIN profiles p ON p.id = e.profile_id
		    WHERE e.id = $1 AND p.tenant_id = $2 AND p.owner_user_id = $3)`,
		endpointID, config.SelfTenantID(), sub).Scan(&exists)
	return err == nil && exists
}
