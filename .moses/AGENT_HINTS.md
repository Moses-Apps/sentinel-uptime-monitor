# Moses agent hints

This app uses Moses BASE_PATH semantics (templateApiVersion: "moses-manager.eu/v1").

- The runtime BASE_PATH is provided via the **MOSES_BASE_PATH** env var
  (BASE_URL is the deprecated alias kept during the N-2 deprecation
  window — see DEPRECATIONS.md in the platform repo).
- The platform deploys this app at /apps/<tenant>/<slug>/. Your code
  must mount routes under that prefix at runtime.
- Health (/health), OpenAPI (/api/openapi.json), and other K8s probes
  stay at the ROOT — never prefix them.
- The app emits `Content-Security-Policy: frame-ancestors` itself
  (no platform-side X-Frame-Options strip). Edit the embedding block in
  moses-app.config.json to change framing.
- NEVER hardcode absolute paths starting with "/" in HTML or JS — they
  escape the BASE_PATH and hit the Moses platform router.

Read the moses-deployment-guide skill for the full routing contract.
