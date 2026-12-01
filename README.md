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
| `0005_notification_feed.sql` | `in_app_notifications`, `notification_deliveries` (Lane C runtime) |
| `0006_platform_action_invocations.sql` | `platform_action_invocations` + `platform_actions.rate_limit_per_hour` (Lane D runtime) |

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
        approved_by, approved_at, is_enabled, rate_limit_per_hour int default 5,
        created_at, updated_at)

platform_action_invocations(id, action_id fk→platform_actions, outage_id uuid,
        transition enum[down,up], approved_by, rendered_prompt, status, detail,
        invocation_ref, fired_at,
        UNIQUE(action_id, outage_id, transition))         -- audit + idempotency/flap dedupe

in_app_notifications(id, tenant_id, owner_user_id, profile_id fk→profiles,
        design_id fk→notification_designs null, endpoint_name,
        transition enum[down,up,both], subject, body, is_read, created_at)

notification_deliveries(id, design_id fk→notification_designs, outage_id uuid,
        transition, channel, status, detail, created_at,
        UNIQUE(design_id, outage_id, transition))         -- idempotency / flap dedupe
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

### Private-endpoint probing (Keycloak login) — SENT-3

A **private** endpoint sits behind an external Keycloak-protected site. Register
it by creating an endpoint and then setting its credentials:

```
PUT /api/v1/endpoints/{id}/credentials
{ "keycloak_issuer": "...", "keycloak_client_id": "...",
  "username": "...", "password": "..." }
```

The password is **write-only**: it is sealed with AES-256-GCM before it touches
the database and is never returned (not plaintext, not ciphertext). `GET` on the
same path returns metadata only (`has_secret`, issuer, client, username).
Setting credentials promotes the endpoint to `kind = private`; rotating them
re-seals the password and clears the cached token so the next probe logs in
afresh. `DELETE` removes the credentials and reverts the endpoint to `public`.

At probe time the scheduler (`backend/internal/engine`):

1. Resolves a bearer token — reusing the cached one in
   `endpoint_credentials.token_cache` while it is still valid (cached for
   `expires_in` minus a 30s skew), otherwise minting a fresh one.
2. Mints via the **Resource Owner Password Credentials (ROPC) grant**:
   `grant_type=password` with `client_id` + `username` + the decrypted password.
   The Keycloak client must be public (no secret) and have *Direct access
   grants* enabled.
3. Probes the protected URL with `Authorization: Bearer <token>` through the
   **exact same** check/outage/traffic-light path as a public endpoint — `up`
   still requires an `expected_status_codes` match on the authenticated
   response.

**Form-login fallback & limitation.** If the client has *Direct access grants*
disabled, Keycloak rejects the password grant (`unauthorized_client`). Sentinel
then attempts a best-effort browser-style form login (authorization-code flow),
driving the Keycloak login form with a cookie jar and exchanging the resulting
code. This requires a `redirect_uri` that is whitelisted on the client; Sentinel
uses the issuer's origin. When that is not whitelisted the fallback cannot
complete and the check is marked **down** with a clear, non-secret reason — the
operator should enable direct access grants on the client for reliable
monitoring.

**Secret hygiene.** Passwords and tokens are never logged and never placed into
errors. Auth failures surface as a `down` check whose `error` carries only
Keycloak's own non-secret `error` / `error_description` (e.g. `authentication
failed: invalid_grant: Invalid user credentials`).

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

### Endpoints & private credentials (SENT-2 / SENT-3, Lane B)

| Method | Path | Purpose |
|--------|------|---------|
| `GET`/`POST` | `/api/v1/profiles/{id}/endpoints` | List / create endpoints. |
| `GET`/`PUT`/`DELETE` | `/api/v1/endpoints/{id}` | Fetch / update / delete one endpoint. |
| `GET` | `/api/v1/endpoints/{id}/checks` | The endpoint's check series (newest first). |
| `GET` | `/api/v1/endpoints/{id}/credentials` | Credential metadata (secret never returned). |
| `PUT` | `/api/v1/endpoints/{id}/credentials` | Set/rotate Keycloak credentials (write-only password; issuer must be https and public); promotes to `private`. |
| `DELETE` | `/api/v1/endpoints/{id}/credentials` | Remove credentials; reverts to `public`. |

See *Private-endpoint probing (Keycloak login)* above for the auth flow and its
documented form-login limitation.

### Custom notifications (SENT-4, Lane C)

The notification designer lets a user attach **per-channel message templates**
to a profile and have them rendered + delivered when an endpoint transitions
up or down.

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | `/api/v1/profiles/{id}/notifications` | List a profile's notification designs. |
| `POST` | `/api/v1/profiles/{id}/notifications` | Create a design. |
| `POST` | `/api/v1/profiles/{id}/notifications/preview` | Render templates against a sample (no send). |
| `POST` | `/api/v1/profiles/{id}/notifications/simulate` | Drive the dispatcher with a synthetic transition. |
| `GET` | `/api/v1/notification-designs/{id}` | Fetch one design. |
| `PUT` | `/api/v1/notification-designs/{id}` | Replace a design's fields. |
| `DELETE` | `/api/v1/notification-designs/{id}` | Delete a design. |
| `GET` | `/api/v1/notifications` | The caller's in-app notification feed (newest first). |
| `POST` | `/api/v1/notifications/{id}/read` | Mark an in-app notification read. |

**A design** = `{name, channel, subject_template, body_template, trigger_on,
target, is_enabled}` where `channel ∈ {email, webhook, in_app}` and
`trigger_on ∈ {down, up, both}`.

#### Template variables

Templates interpolate a fixed, **whitelist-only** set of `{{variable}}`
placeholders (no expressions, no function calls — unknown placeholders render
as the empty string, so a typo never leaks the raw template):

| Variable | Meaning |
|----------|---------|
| `{{endpoint.name}}` | The monitored endpoint's name. |
| `{{endpoint.url}}` | The endpoint's URL. |
| `{{status}}` | `down` or `up` — the transition direction. |
| `{{outage.duration}}` | Human duration of the outage (e.g. `4m12s`, `1h03m`). |
| `{{profile.name}}` | The owning profile's name. |
| `{{checked_at}}` | RFC3339 timestamp of the probe that produced the transition. |

`POST …/notifications/preview` with `{subject_template, body_template, vars?}`
returns `{subject, body, variables}` — the live preview the designer UI renders
as you type. `vars` optionally overrides individual sample values.

#### Channel target shapes (`target` jsonb)

| Channel | `target` fields | Delivery |
|---------|-----------------|----------|
| `in_app` | _(none)_ | Persists a row surfaced at `GET /api/v1/notifications`. |
| `webhook` | `{ "url": "...", "headers": { ... }? }` | `POST`s the rendered payload `{subject, body, channel, endpoint, status, profile_id}` to `url`. |
| `email` | `{ "address": "...", "provider_url": "...", "headers": { ... }? }` | Platform email is **not** available to app pods, so email is delivered via a **webhook-style email provider**: a `POST {to, subject, body}` to `provider_url`. If `provider_url` is unset the delivery is recorded as `skipped`. |

#### Delivery, idempotency & the Lane B contract

The dispatcher (`internal/notify`) consumes a `Transition{OutageID, ProfileID,
Kind, EndpointName, EndpointURL, Duration, CheckedAt}` and, for every **enabled**
design whose `trigger_on` matches the direction, renders and delivers it. It is
**idempotent per outage transition**: a row in `notification_deliveries` keyed
`(design_id, outage_id, transition)` is claimed via `INSERT … ON CONFLICT DO
NOTHING` before delivery, so a flapping endpoint or an at-least-once event
re-firing the same `outage_id` is **deduped** (reported as `deduped`).

**When notifications fire (wired since 1.1.0).** The monitoring engine calls the
dispatcher on exactly two transitions: **up -> down** (an outage opens) and
**down -> up** (the open outage closes, with its duration). Repeated failed
probes, repeated successes and an endpoint that was already down before a
restart do not notify: the outage lives in PostgreSQL, so a process that boots
while an endpoint is DOWN opens nothing and sends nothing, and a failure that
began while the app was down is opened (and notified, once) by the first probe
after boot. Each profile design whose `trigger_on` matches (`down`, `up`,
`both`) is delivered once per `(design, outage, transition)`. There is no
consecutive-failure threshold and no quiet hours: an endpoint's first failed
probe opens the outage. Platform actions (below) fire on the same transitions.

Delivery runs off the probe loop through a bounded queue (256 events, 4 workers,
30 s per dispatch), through the same outbound policy as everything else
(public targets only, no headers across hosts, sealed secrets opened only at
send time). A full queue drops the event with an in-app notice instead of
blocking; a failed delivery is recorded (`notification_deliveries.status =
failed`, sanitised detail) and raised as an in-app notice **"Notification not
delivered"**. There is **no retry**: the delivery ledger makes a re-delivery of
the same outage transition a no-op, so a failed webhook is shown, not repeated.
A flapping endpoint is capped at `SENTINEL_NOTIFY_MAX_PER_HOUR` (default 10)
messages per hour: an outage message is sent only if it fits together with the
recovery it owes, and that recovery is always sent; a recovery whose outage
message was withheld is not sent. When messages were withheld, one "paused:
flapping" notice is raised per window and ONE summary stating the current state
(still down, or back up) is sent when the pause window ends. Webhook bodies, mail payloads
and action prompts carry the monitor URL without query string, fragment or
userinfo. `simulate` is limited to 6 calls per minute per person (429). `POST .../notifications/simulate` still drives the same path with a
synthetic transition (pass a fixed `outage_id` twice to observe the dedupe).

### Platform invocation actions (SENT-5, Lane D)

Admin-gated **chat_prompt automations**: a user attaches a prompt template to a
profile; when an endpoint transitions, an **approved** action opens a Moses
Manager chat with the rendered prompt. Actions fire on the **same transition
dispatcher** as Lane C notifications.

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | `/api/v1/profiles/{id}/actions` | List a profile's platform actions. |
| `POST` | `/api/v1/profiles/{id}/actions` | Create an action — **always created UNAPPROVED**. |
| `POST` | `/api/v1/profiles/{id}/actions/simulate` | Drive the action dispatcher with a synthetic transition. |
| `GET` | `/api/v1/actions/{id}` | Fetch one action. |
| `PUT` | `/api/v1/actions/{id}` | Replace an action's fields (**resets approval to false**). |
| `DELETE` | `/api/v1/actions/{id}` | Delete an action. |
| `POST` | `/api/v1/actions/{id}/approve` | **Admin-only**: approve so the action may fire. |
| `POST` | `/api/v1/actions/{id}/unapprove` | **Admin-only**: revoke approval. |
| `GET` | `/api/v1/actions/{id}/invocations` | The action's audit trail of fire attempts. |

**An action** = `{name, action_type (default chat_prompt), prompt_template,
trigger_on ∈ {down, up}, is_enabled, rate_limit_per_hour}` plus the
server-managed approval fields `{is_admin_approved, approved_by, approved_at}`.
The prompt template uses the **same variable set** as notifications.

**Safety properties (all enforced server-side, not just in the UI):**

- **Approval gate** — `is_admin_approved` defaults to `FALSE`. The dispatcher's
  SQL predicate only loads `is_admin_approved = TRUE AND is_enabled = TRUE`
  actions whose `trigger_on` matches, so an unapproved action **can never fire**,
  even if a fire is requested directly. Editing an action re-resets approval.
- **Admin gate** — `approve`/`unapprove` require the `oidc-admin` app role
  (projected from the validated token); a non-admin gets `403`.
- **Idempotency / flap dedupe** — one invocation per `(action, outage,
  transition)` via `INSERT … ON CONFLICT DO NOTHING` on
  `platform_action_invocations`.
- **Rate limit** — `rate_limit_per_hour` (default 5, `0` = unlimited) caps fires
  per action over a rolling hour; over-limit attempts are recorded as
  `rate_limited`.
- **Audit trail** — every attempt records who approved it, when it fired, the
  rendered prompt, the outcome, and the platform invocation reference.

The invocation itself goes through `notify.ActionInvoker`. In production
(`HTTPInvoker`) it POSTs the rendered chat_prompt to the platform-action
endpoint (`MOSES_PLATFORM_ACTION_URL`, optional consent token); when that env is
unset it degrades to a `RecordingInvoker` that records the rendered intent
without firing — so the approval/audit/rate-limit path stays exercised. Only the
synchronous `chat_prompt` type is used (never `launch_agent`), so the
platform-actions fan-out guardrails do not apply to this app pod.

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

## Security (1.1.0)

Sentinel makes outbound requests to addresses a **user** configures (monitors,
the Keycloak issuer of a private monitor, notification webhooks). From inside
the cluster that is a server-side request forgery surface, so every outbound
request goes through one policy (`backend/internal/ssrf`):

- **Public targets only.** http/https only; no user info in the URL; refused:
  loopback, link-local, private (RFC 1918), CGNAT, multicast, reserved and
  documentation ranges, IPv6 equivalents, IPv4-mapped/NAT64/6to4 forms, cloud
  metadata addresses, `localhost`, single-label names (service names such as
  `moses-backend`) and cluster/internal suffixes (`.svc`, `.cluster.local`,
  `.internal`, `.local`, ...). Numeric host tricks (`2130706433`, `0x7f.1`) are
  refused. A deny list of non-HTTP service ports (databases, caches, mail, SSH,
  Kubernetes/etcd/kubelet, Docker) applies.
- **Checked at save time and at connect time.** On save the name is also
  resolved and refused when any answer is non-public. At request time the
  resolved address is validated and the connection is made to that validated IP
  (never the name again), so DNS rebinding cannot swap in an internal address;
  the socket's real peer address is re-checked as well. Every redirect hop is
  validated; at most 5 hops. Proxy environment variables are ignored.
- **No data echo.** A check reports status code, latency and a fixed error
  class (`timeout`, `dns lookup failed`, `connection refused`, `tls error`,
  `target address not allowed`, ...), never the response body, URL or address.
  Response bodies are read up to 1 MiB only to evaluate the optional body regex.
- **Secrets stay secret.** Request-header values and webhook URLs/headers are
  never returned by the API (names are returned with a masked value; send the
  mask back to keep the stored value). Delivery details no longer contain
  webhook URLs. Private-endpoint passwords are AES-256-GCM encrypted at rest and
  write-only; the issuer must be `https`.
- **Rate and size limits.** Interval floor 30 s, at most 100 monitors
  (`SENTINEL_MAX_ENDPOINTS`), 16 concurrent probes, at most 2 concurrent probes
  per target host, manual "check now" at most every 10 s per monitor, header
  count/size limits, request bodies capped at 1 MiB.
- **Agents cannot create outbound targets.** Creating or changing monitors,
  credentials and notification designs, and simulating notifications, require a
  signed-in **person's** session; calls through the App Tools path (or any
  header-trust/inter-app call) get `403 agent_forbidden`. `api/openapi.json`
  publishes read operations only (status, profiles, monitors, check history), and
  a test fails if anything else is added, because every operation in that file
  becomes an agent tool.
- Browser hardening from the default templates: deny-by-default CORS, a
  cross-site (`Sec-Fetch-Site`) guard on unsafe methods, nginx default content
  policy (report-only; `MOSES_CSP_MODE=enforce` to enforce; `frame-ancestors`
  always enforced from `MOSES_EMBEDDING_*`), no third-party requests, pods run
  non-root with a read-only root filesystem and no service-account token.

### Configuration (operator, chart `globalEnv`)

| Variable | Default | Meaning |
|----------|---------|---------|
| `SENTINEL_ALLOWED_INTERNAL_HOSTS` | empty | Comma-separated **exact** hostnames an admin allows to resolve to private ranges (e.g. one tenant app Service). Loopback, link-local, metadata and reserved ranges stay refused. Not settable by app users. |
| `SENTINEL_WRITE_ROLE` | empty | App role required to change monitors/credentials/designs (e.g. `oidc-admin`); empty = any signed-in tenant member. |
| `SENTINEL_MAX_ENDPOINTS` | 100 | Cap on monitors. |
| `SENTINEL_CRED_KEY` | platform-generated | AES-256-GCM key for private-endpoint passwords. |
| `DB_PASSWORD` | required | From the platform's precreated PostgreSQL Secret (no default). |

### Upgrading to 1.1.0 (behaviour changes, complete list)

1. **Writes need the `oidc-admin` role.** Every state-changing route fails
   closed (a test enumerates the router's registered routes and requires a
   decision for each): profiles (create, rename, delete, **select**: selection
   is tenant-shared and drives everyone's traffic light), monitors, credentials,
   notification designs and their simulation, platform-action create/update/
   delete/simulate, marking in-app notifications read (the feed is tenant-
   shared) and "check now". Only a template-demo note list and the template
   preview stay open. Approving actions needs the admin role AND a person.
   The signed-in person needs the app role in
   `SENTINEL_WRITE_ROLE` (default `oidc-admin`, declared in
   `moses-app.config.json` `access.roles`). Everyone who can open the app can
   still read. A tenant admin grants the role in Moses (app access settings,
   Roles); the UI says so. Setting `SENTINEL_WRITE_ROLE` to an explicitly empty
   value reopens writes to every tenant member (not recommended).
2. **Agents get 403 on every write route** (`agent_forbidden`), whatever roles
   they were granted; `api/openapi.json` lists read operations only.
3. **Internal targets report DOWN** (`target address not allowed`): `localhost`,
   `*.svc`, `*.cluster.local`, private/link-local/metadata addresses. Use the
   public URL, or an operator lists exact hosts in `SENTINEL_ALLOWED_INTERNAL_HOSTS`.
4. **Redirects**: a monitor or webhook that carries request headers or a
   token never follows a redirect to another scheme, host or port, and no
   redirect goes from https to http; the redirect is the result (DOWN
   `redirect not followed`, status 3xx). Header-less requests follow up to 5
   validated hops.
5. **Secrets are bound to their destination.** Changing a monitor's or webhook's
   scheme, host or port clears its stored request headers (and a private
   monitor's sign-in credentials) unless you send new values in the same
   request; the response carries a `notice` and the UI shows it. A path change
   on the same host keeps them.
6. **Header values and webhook URLs are never shown**: names are listed with a
   mask, webhook URLs are reduced to `scheme://host/********`; send the mask back
   to keep the stored value. Delivery details no longer contain webhook URLs.
7. **Encrypted at rest**: request-header values, webhook and mail-provider URLs
   and webhook headers are AES-256-GCM sealed (random nonce per value, key
   `SENTINEL_CRED_KEY`). Existing plaintext rows are sealed at startup
   (idempotent). Without the key the API refuses to store new secrets
   (`503 encryption_unavailable`); it never stores plaintext.
8. **Intervals** below 30 s are run at 30 s and rejected by the API; at most 100
   monitors (`SENTINEL_MAX_ENDPOINTS`); "check now" at most every 10 s.
9. **`DB_PASSWORD` has no default any more**: the backend refuses to start
   without it (the chart injects it from the platform's PostgreSQL Secret).
10. **Private-endpoint issuers must be `https`** and public.
11. **Sessions**: the session cookie is now encrypted (users sign in once more
    after the upgrade) and the sign-in request carries a `nonce` that the ID
    token must echo. The cookie name follows `MOSES_OIDC_COOKIE_NAMESPACE`.
12. **Notifications now fire** on outage transitions (see "When notifications
    fire"); before 1.1.0 only "simulate" delivered anything.
13. Check history written by older versions may contain raw error texts; new
    checks store only fixed classes. Request bodies are capped at 1 MiB.

## Compatibility

- Platform contract: the chart consumes `env.*` / `globalEnv.*`, the platform's
  precreated PostgreSQL Secret (`postgresql.auth.existingSecret`) and the
  `secrets.secretNames` Secrets (including the OIDC values and
  `MOSES_OIDC_COOKIE_SECRET`); it creates no Secrets and emits no `MOSES_OIDC_*`
  env (an explicit env entry would shadow the platform's Secret). The session
  cookie name uses `MOSES_OIDC_COOKIE_NAMESPACE` when the platform provides it.
- Frontend assets and API calls are built from the app's base path; there are no
  third-party requests (system font stack). The nginx image listens as uid 101
  with `/tmp` as the only writable path.
- Toolchain: Go 1.27.4, Node 26, nginx 1.30.8 / alpine 3.24, React 19.3, Vite 8,
  TypeScript 7 (same pins as the default templates). Dependencies are kept
  current by `renovate.json`.

## Known limitations

- **In-namespace header forging.** Identity headers (`X-Moses-User-ID`, ...) are
  only trusted with the platform's gateway secret, which the app verifies in
  constant time; a pod that can read that Secret, or an unprotected path, is not
  covered. Data is scoped by the deploy-pinned tenant id, never by a header.
- **Internal monitoring is off by default** (see the operator allow-list above).
  A tenant cannot monitor its own app's cluster Service without an admin.
- Writers need `SENTINEL_WRITE_ROLE` (default `oidc-admin`); any holder of that
  role may add any public monitor or webhook and may edit any monitor (no
  per-creator ownership).
- The vendored `oidcauth` has the template's nonce check and AES-GCM session
  cookie, but not its roles-snapshot refresh (`rolesStale`) nor
  `MOSES_OIDC_SESSION_MAX_AGE_SECONDS`: the app refreshes at access-token
  expiry and the session is capped at 8 h. A role revocation therefore takes
  effect at the next access-token refresh (minutes), not within ~2 minutes. The
  app's per-state handshake cookies and silent refresh are kept.
- No egress NetworkPolicy ships in the chart (the default templates ship none);
  default-deny egress is owned by the platform's app-egress control.
- Failed notification deliveries are shown, not retried.
- A token response without `expires_in` makes the session refresh on every
  request (roles are never frozen), at the cost of one refresh grant each time.
- Per-host probe limiting keys on the hostname, not the resolved address.
- Unverified in this release: the container images and the Helm chart on a real
  cluster (only `helm template`/`lint` and Go/JS tests were run).
- The template's demo routes (`/api/v1/entries`, `/api/v1/admin-area`) are still
  present and unused by the UI.

---

## Deploy & develop

Deployment is driven by `moses-app.config.json` (hybrid app: `frontend` +
`backend` images, PostgreSQL dependency, validation commands). Commit + push
triggers build → Helm deploy → `/health` check.

```bash
# Backend. Database tests use a real PostgreSQL, each test in its own uniquely named
# schema (dropped afterwards): TEST_DATABASE_URL if set, else a throwaway
# `postgres:17-alpine` container via docker, else they skip. TEST_DATABASE_URL is
# REFUSED (the tests fail with the rule) unless the database name ends in `_test`
# or starts with `test_` / `sentinel_test`, so a mistyped URL cannot touch a real database.
cd backend && go vet ./... && go test ./...

# Frontend
cd frontend && npm ci && npm run typecheck && npm run lint && NODE_ENV=test npm test && npm run build
```

Migrations run automatically at backend startup (`database.Migrate`).
