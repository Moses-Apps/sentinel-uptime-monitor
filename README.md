# Sentinel — OIDC Uptime Monitor

Sentinel watches your HTTP endpoints and rolls their health into **one
traffic light**. It is a full-stack Moses app — React frontend + Go backend
+ PostgreSQL — fronted by Moses as the OIDC relying party (BFF pattern) via
the vendored `oidcauth` middleware.

This document is the **shared contract** for every lane. Ticket **SENT-1**
(this foundation) owns the data model, the base API, the app shell, and the
traffic-light algorithm. Lanes B/C/D extend them **additively** — they add
migrations and fill in the stubbed routes; they do not edit the foundation's
files.

---

## The three altitudes

The product is organized top-down into three altitudes, wired as navigation:

1. **Overview / Traffic light** (`/`) — the user selects profiles; ONE round
   light aggregates the health of every endpoint in the selected profiles.
2. **Notification Profile** (`/profiles`, `/profiles/:id`) — a named container.
   One page per profile holds all its endpoints, per-endpoint config,
   notification designs, and action configs.
3. **Endpoints / Notifications / Actions** — the leaf items, edited in
   slide-in drawers on the profile page.

```
Overview (light)  ──selects──►  Profiles  ──contains──►  Endpoints
                                                          Notifications
                                                          Actions
```

---

## Traffic-light algorithm (authoritative)

The single source of truth lives in `backend/internal/status/trafficlight.go`
(`status.Aggregate`). Given the **open outages** of every endpoint in the
caller's **selected** profiles, evaluated at `now`:

| Light    | Condition                                                        |
|----------|------------------------------------------------------------------|
| 🟢 GREEN  | No open outages.                                                 |
| 🟡 YELLOW | At least one open outage, **all** younger than 5 minutes.        |
| 🔴 RED    | At least one open outage that has lasted **≥ 5 minutes**.        |

- The threshold is `status.RedThreshold = 5 * time.Minute`.
- An empty set is GREEN — the intentional empty state (nothing selected /
  nothing down).
- Only **open** outages (`outages.is_open = true`) and only endpoints in
  **selected** profiles (`profiles.is_selected = true`) contribute.

The engine (Lane B) is responsible for opening an outage when an endpoint goes
down and closing it on recovery; the light is derived from that state.

---

## Data model (PostgreSQL, snake_case)

Owned by SENT-1 via numbered, **idempotent, re-runnable** migrations in
`backend/internal/database/migrations/`. They are tracked in
`schema_migrations` and also written with `IF NOT EXISTS` / guarded
`CREATE TYPE`, so a re-run is a no-op. **Lanes B/C/D add higher-numbered
files; they never edit `0001`–`0004`.**

Every `profiles` row is scoped by `tenant_id` (the deploy-pinned
`MOSES_TENANT_ID`) **and** `owner_user_id` (the OIDC subject). Child tables
inherit that scope through their `profile_id` foreign key.

| Migration | Tables |
|-----------|--------|
| `0001_profiles.sql` | `profiles` |
| `0002_endpoints.sql` | `endpoints`, `endpoint_credentials` |
| `0003_checks_outages.sql` | `checks`, `outages` |
| `0004_notifications_actions.sql` | `notification_designs`, `platform_actions` |

```
profiles(id uuid pk, tenant_id, owner_user_id, name, description, color,
         is_selected bool default false, created_at, updated_at)

endpoints(id, profile_id fk→profiles, name, kind enum[public,private], url,
          method, expected_status_codes int[], expected_body_regex null,
          interval_seconds default 60, timeout_seconds default 10,
          request_headers jsonb, is_enabled bool default true,
          created_at, updated_at)

endpoint_credentials(id, endpoint_id fk→endpoints UNIQUE,
          auth_type enum[keycloak_password], keycloak_issuer,
          keycloak_client_id, username,
          secret_ciphertext bytea, secret_nonce bytea,   -- AES-256-GCM at rest
          token_cache jsonb null, created_at, updated_at)

checks(id, endpoint_id fk→endpoints, checked_at, status enum[up,down],
       status_code, latency_ms, error)                   -- append-only series

outages(id, endpoint_id fk→endpoints, started_at, ended_at null,
        is_open bool)                                     -- derived; one open per endpoint

notification_designs(id, profile_id fk→profiles, name,
        channel enum[email,webhook,in_app], subject_template, body_template,
        trigger_on enum[down,up,both], target jsonb, is_enabled,
        created_at, updated_at)

platform_actions(id, profile_id fk→profiles, name, action_type default chat_prompt,
        prompt_template, trigger_on enum[down,up], is_admin_approved bool default false,
        approved_by, approved_at, is_enabled, created_at, updated_at)
```

Foreign keys cascade on delete: removing a profile removes its endpoints,
credentials, checks, outages, notification designs, and actions.

### Credential encryption

`endpoint_credentials.secret_ciphertext` / `secret_nonce` are sealed with
**AES-256-GCM**. The 32-byte key comes only from the `SENTINEL_CRED_KEY` app
secret (declared in `moses-app.config.json` → `secrets.external[]`, generated
by the platform, injected as an env var — never hardcoded). The helper is
`backend/internal/cred` (`cred.NewCipherFromEnv()`, `Encrypt`, `Decrypt`);
Lane B uses it to seal a private endpoint's Keycloak password before writing
the row, and to open it when minting a token. The backend validates the key at
startup (fatal on a deployed pod when missing).

---

## API contract

All routes are under `/api/v1`, mounted once under `MOSES_BASE_PATH`. **Every
route requires an authenticated OIDC session except `/health`** (and the
always-public `/api/v1/public-info`). Handlers are thin: validate → query →
encode. Errors use a stable `{"error": "<code>"}` envelope; 501 stubs add
`{"owner": "<lane>"}`.

### Implemented now (SENT-1)

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | `/health` | Liveness (public, root + base-path). |
| `GET` | `/api/v1/public-info` | OIDC posture + role vocabulary (public). |
| `GET` | `/api/v1/me` | The authenticated identity. |
| `GET` | `/api/v1/status` | Overview traffic light (see algorithm above). |
| `GET` | `/api/v1/profiles` | List the caller's profiles. |
| `POST` | `/api/v1/profiles` | Create a profile. `{name, description?, color?}` |
| `GET` | `/api/v1/profiles/{id}` | Fetch one profile. |
| `PUT` | `/api/v1/profiles/{id}` | Rename / re-describe / re-color. |
| `DELETE` | `/api/v1/profiles/{id}` | Delete (cascades). |
| `POST` | `/api/v1/profiles/{id}/select` | Toggle `is_selected`. |

### Stubbed for downstream lanes (stable shapes today)

Collection `GET`s return `[]`; writes / item routes return `501
{"error":"not_implemented","owner":"<lane>"}`. Replacing a stub means deleting
it in `backend/internal/handler/stubs.go` and registering the real handler in
`registerSentinelRoutes` (`cmd/server/main.go`) — **the paths and shapes do not
change**.

| Method | Path | Owner | Stub response |
|--------|------|-------|---------------|
| `GET` | `/api/v1/profiles/{id}/endpoints` | Lane B | `[]` |
| `POST` | `/api/v1/profiles/{id}/endpoints` | Lane B | `501` |
| `GET`/`PUT`/`DELETE` | `/api/v1/endpoints/{id}` | Lane B | `501` |
| `GET` | `/api/v1/endpoints/{id}/checks` | Lane B | `[]` |
| `GET` | `/api/v1/profiles/{id}/notifications` | Lane C | `[]` |
| `POST` | `/api/v1/profiles/{id}/notifications` | Lane C | `501` |
| `GET` | `/api/v1/profiles/{id}/actions` | Lane D | `[]` |
| `POST` | `/api/v1/profiles/{id}/actions` | Lane D | `501` |

The OpenAPI document (`backend/api/openapi.json`, served at
`/api/openapi.json`) describes every route above and is the source of truth for
the workspace-tool registration.

---

## Authentication

Sentinel declares `access.oidc.mode: "moses-oidc"` in `moses-app.config.json`.
The platform provisions a per-tenant Keycloak realm + confidential client and
injects `MOSES_OIDC_*`; the vendored `backend/internal/oidcauth` middleware
runs the authorization-code + PKCE BFF flow, holds an HttpOnly session cookie
(the browser never sees a token), and gates `access.oidc.protectedPaths`. An
already-logged-into-Moses user is authenticated silently (`prompt=none`, hidden
iframe — `frontend/src/auth/silentSSO.ts`). The trusted `X-Moses-*` pod-to-pod
header path keeps working in parallel for MCP / workspace-tool calls.

`GET /api/v1/me` exposes the current user; `is_app_admin` (the `oidc-admin`
role) gates admin-only concerns such as approving platform actions.

---

## Frontend

React 19 + Vite + TanStack Query. The design system lives in
`frontend/src/styles/theme.css` — **all color/type/spacing are CSS variables**
(no hardcoded hex in components), with green/amber/red reserved strictly for
the traffic-light semantics. The data layer is canonical Moses: reads are
`useQuery`, writes are `useMutation` + invalidation (`src/api/hooks.ts`), all
fetches use **relative paths** so the subpath proxy works. Reusable building
blocks downstream UI inherits:

- `components/TrafficLight.tsx` — the signature lamp (altitude 1).
- `components/Drawer.tsx` — accessible slide-in for item config (altitude 3).
- `components/Icon.tsx` — the bespoke SVG icon set.

---

## Deploy & develop

Deployment is driven by `moses-app.config.json` (hybrid app: `frontend` +
`backend` images, PostgreSQL dependency, validation commands). Commit + push
triggers build → Helm deploy → `/health` check.

```bash
# Backend
cd backend && go vet ./... && go test ./...

# Frontend
cd frontend && npm install --include=dev && npm run lint && NODE_ENV=test npm test && npm run build
```

Migrations run automatically at backend startup (`database.Migrate`).
