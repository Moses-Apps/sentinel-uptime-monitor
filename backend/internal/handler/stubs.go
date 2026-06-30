package handler

import "net/http"

// Stub handlers reserve the route contract for Lanes B/C/D. They are
// authenticated (the OIDC middleware gates them like every /api/v1 route) and
// return STABLE shapes so the frontend and downstream lanes can integrate
// before the real logic lands:
//
//   - collection GETs return an empty JSON array `[]` (a valid empty state),
//   - writes / item routes return 501 with {"error":"not_implemented","owner":"<lane>"}.
//
// Replacing a stub means deleting it here and registering the real handler in
// cmd/server/main.go — the route paths and shapes do not change.

// emptyList responds 200 with an empty JSON array.
func emptyList(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, []any{})
}

// notImplemented responds 501 naming the lane that will own the route.
func notImplemented(owner string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusNotImplemented, map[string]string{
			"error": "not_implemented",
			"owner": owner,
		})
	}
}

// --- Lane B: monitoring engine (endpoints + checks) ---------------------

// EndpointsList stubs GET /api/v1/profiles/{id}/endpoints.
func EndpointsList(w http.ResponseWriter, r *http.Request) { emptyList(w, r) }

// EndpointsCreate stubs POST /api/v1/profiles/{id}/endpoints.
var EndpointsCreate = notImplemented("lane-b")

// EndpointItem stubs GET/PUT/DELETE /api/v1/endpoints/{id}.
var EndpointItem = notImplemented("lane-b")

// ChecksList stubs GET /api/v1/endpoints/{id}/checks (append-only series).
func ChecksList(w http.ResponseWriter, r *http.Request) { emptyList(w, r) }

// --- Lane C: notification designs ---------------------------------------

// NotificationsList stubs GET /api/v1/profiles/{id}/notifications.
func NotificationsList(w http.ResponseWriter, r *http.Request) { emptyList(w, r) }

// NotificationsCreate stubs POST /api/v1/profiles/{id}/notifications.
var NotificationsCreate = notImplemented("lane-c")

// --- Lane D: platform actions -------------------------------------------

// ActionsList stubs GET /api/v1/profiles/{id}/actions.
func ActionsList(w http.ResponseWriter, r *http.Request) { emptyList(w, r) }

// ActionsCreate stubs POST /api/v1/profiles/{id}/actions.
var ActionsCreate = notImplemented("lane-d")
