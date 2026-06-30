package handler

import (
	"encoding/json"
	"net/http"
)

// writeJSON encodes v as a JSON response with the given status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeError emits a stable {"error": code} envelope. Every Sentinel handler
// (and stub) uses this so downstream lanes can rely on the shape.
func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

// NotFoundJSON is the catch-all for unmatched /api/* paths. The Go ServeMux
// default 404 is a text/plain "404 page not found"; a browser fetch() that
// then calls .json() on it crashes. Returning the {"error":"not_found"} JSON
// envelope guarantees an /api request NEVER yields a body a fetch can't parse
// (SENT-2). Registered as the `/api/` subtree fallback in buildMux.
func NotFoundJSON(w http.ResponseWriter, _ *http.Request) {
	writeError(w, http.StatusNotFound, "not_found")
}

// decodeBody decodes a JSON request body (capped at 64 KiB) into dst. On
// failure it writes a 400 and returns the error so the caller can return.
func decodeBody(w http.ResponseWriter, r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16))
	if err := dec.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return err
	}
	return nil
}
