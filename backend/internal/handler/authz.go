package handler

import (
	"net/http"
	"os"
	"strings"

	"github.com/moses-platform/fullstack-oidc/internal/oidcauth"
)

// sourceSession is the oidcauth Identity.Source of a signed-in person's
// browser session. Every other source (the workspace-tool proxy / header
// trust, inter-app tokens) is an agent or a sibling app.
const sourceSession = "session"

// requireWriter guards every route that creates, changes or triggers an
// OUTBOUND request target (monitors, private-endpoint credentials,
// notification designs and their simulation).
//
// An agent that can create a monitor has an SSRF probe and a place to
// exfiltrate through; therefore these routes accept a signed-in PERSON's
// session only. Agent and inter-app callers are refused even if a tenant
// admin granted them a role (a role grant is not consent to open outbound
// connections). The routes are also not published as App Tools (openapi.json).
//
// SENTINEL_WRITE_ROLE (optional, e.g. "oidc-admin") additionally requires an
// app role; empty means every signed-in tenant member may write.
func requireWriter(w http.ResponseWriter, r *http.Request) bool {
	id := oidcauth.IdentityFrom(r.Context())
	if !id.Authenticated || id.Subject == "" {
		writeError(w, http.StatusUnauthorized, "unauthenticated")
		return false
	}
	if id.Source != sourceSession {
		writeError(w, http.StatusForbidden, "agent_forbidden")
		return false
	}
	if role := strings.TrimSpace(os.Getenv("SENTINEL_WRITE_ROLE")); role != "" && !id.HasRole(role) {
		writeError(w, http.StatusForbidden, "role_required")
		return false
	}
	return true
}
