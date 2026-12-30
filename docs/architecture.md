# django-mcp-sql architecture — MCP read-only SQL surface for an LLM agent

A tightly scoped, read-only SQL endpoint exposed to a remote LLM agent
(Claude Code as the MCP client) over MCP Streamable HTTP. Defense-in-depth
at parser, executor, DB-role, and transport layers.

This is a standalone Django app (import name `mcp_sql`, distribution name
`django-mcp-sql`), not tied to any particular domain model. Every
consumer-specific value, override, and deployment context lives in the
consumer's settings and its own integration notes, **not** here.

Operational runbooks: `docs/role-setup.md` (DB role + grants) and
`docs/oauth.md` (OAuth + MCP transport).

## Architecture

- **Transport**: MCP Streamable HTTP via the official Anthropic `mcp` Python
  SDK (`FastMCP`), mounted at `/mcp/sql/` behind a custom DOT-backed
  bearer-token authenticator. The SDK ships an ASGI app; we bridge it into
  Django's WSGI worker via `a2wsgi.ASGIMiddleware` so the existing Gunicorn
  pool serves it. CSRF excluded; CORS default-deny.
- **Auth**: `django-oauth-toolkit` provides the OAuth 2.1 surface. Single
  Application named `mcp-sql`, single scope `mcp:sql`, `authorization_code` +
  PKCE only. The curated Application's redirect URI is `http://127.0.0.1`
  per RFC 8252 §7.3 (DOT 3.x port-wildcards any port on the loopback IP
  `127.0.0.1`; bare `localhost` can't be port-wildcarded so the curated app
  omits it — but the DCR endpoint DOES accept `localhost` via exact-match,
  see "OAuth surface"). 6h hard cap on access tokens; refresh
  tokens off unless `REFRESH_TOKEN_MAX_AGE_SECONDS` caps them (see "Token
  lifetime" under "OAuth surface"). Tokens are
  stored as hashes only, enforced at boot. Audience binding is implicit: DOT
  checks an RFC 8707 audience only on a token whose client sent `resource`,
  and the package does not require one, so what binds every token is the
  single `mcp:sql` scope plus the auth class being mounted only on
  `/mcp/sql/`. See
  `docs/oauth.md` for the operational profile.
- **Authorization**: layered — issuance gate at `/o/authorize/` (Option D
  session-trust: `is_active AND is_mfa_enabled AND an
  unambiguous single-profile assignment (resolve_profile)`, no fresh-TOTP
  timestamp check — the consumer's `SESSION_COOKIE_AGE` forces re-MFA at the
  boundary naturally), per-request token validation re-running the same gate
  inside `MCPOAuth2Authentication.authenticate` **plus a session-existence
  check** (the user must still hold at least one live Django session;
  see "Watch out" for the runtime half of the session-trust gate), AST table whitelist check,
  Postgres role grants (the actual access boundary), statement-level GUCs.
- **Connection isolation**: dedicated `mcp_readonly` DB alias, `ATOMIC_REQUESTS=False`,
  `CONN_MAX_AGE=0`, small pool (~4). Default alias has `ATOMIC_REQUESTS=True`
  so it must NEVER be used by the executor.

## File map

| Path | Purpose |
|---|---|
| `sql/role_setup.sql` | Idempotent SQL to create `mcp_readonly_role` + role-level GUC defaults + the membership GRANT. The app role name is supplied via the psql variable `app_role` (`-v app_role=<role>`); the GRANT lives inside a `DO $$ ... $$` block (so psql variable substitution does not reach it directly), so the script wraps the GRANT in an explicit `BEGIN ... COMMIT` and uses `SET LOCAL mcp_sql.app_role = :'app_role'` (psql substitutes the variable at the call site, and the DO block reads the value via `current_setting(...)` + `EXECUTE format('GRANT mcp_readonly_role TO %I', target_role)`). `SET LOCAL` (not bare `SET`) keeps the library-wide invariant — no session-scope SET in mcp_sql code, even on bootstrap paths that don't traverse pgbouncer today. Portable across environments whose `POSTGRES_USER` differs (the caller passes the matching value via `-v app_role=<role>`). |
| `sql/10_mcp_role.sh` | Init-dir wrapper for fresh dev clusters. Mounted at `/docker-entrypoint-initdb.d/10_mcp_role.sh`; the Postgres image entrypoint runs it once after `POSTGRES_USER` is created. It `exec`s psql with `-v app_role="$POSTGRES_USER"` against `role_setup.sql` (mounted at `/mcp_sql/role_setup.sql`, deliberately OUTSIDE the init dir so the entrypoint does not also auto-run the SQL without the variable substitution). For long-lived deployments the DBA applies the SQL manually with the matching `-v app_role=<role>` value (see `docs/role-setup.md`). |
| `session.py` | Single source of truth for the `SET LOCAL ROLE` + `SET LOCAL` GUC sequence every read transaction must issue. The executor and the smoke command both call `enter_readonly_session(cursor, role=..., session_context=...)` from here. |
| `db_router.py` | One universal invariant, nothing else: `allow_migrate` returns `False` for `MCP_SQL["DB_ALIAS"]` so **no** app ever builds or tracks schema through the read-only execution alias — it is a lens onto a database `default` owns (or a read replica), which Django can't infer and would otherwise migrate per-alias (a `migrate --database=<alias>`, or the test runner's per-alias setup). Abstains (`None`) on every other decision: audit writes/reads land on `default` via Django's fallback (no explicit pin needed), and the executor reaches the read alias via an explicit `connections[DB_ALIAS]` that routers don't intercept. Deliberately bakes in **no** consumer-topology assumption (no literal `"default"` home for `mcp_sql`'s own tables — a multi-DB consumer manages that with their own routers). Keyed on the `DB_ALIAS` setting, so it holds whether the alias is the same DB via a read-only role or a separate replica. |
| `models.py` | Two audit tables. `MCPQueryLog` — every `executor.run_query` call (parser-reject / executor-misconfig / timeout / execution-error / `limit=0` short-circuit / success). `MCPAuthRejectionLog` — every `MCPOAuth2Authentication.authenticate` rejection (bad-token / bad-application / bad-scope / inactive-or-non-staff / no-MFA / no-perm / no-session). Separate tables by design: auth rejections happen before query evaluation, conflating them in `MCPQueryLog` would pollute the daily-volume "queries per user" aggregation with bot-probe rejection counts. The planned revoked-credential probing alert reads `MCPAuthRejectionLog`. Both tables append-only by convention; admin has no write paths; both have `REVOKE SELECT ... FROM mcp_readonly_role` (migrations 0002 + 0008). |
| `management/commands/mcp_sql_grants.py` | The single grants-pipeline command. Default mode is read-only: prints the drift diff and exits non-zero if any profile role's grants don't match its `MCP_SQL["PROFILES"][...]["ALLOWED_MODELS"]` whitelist (pre-deploy gate). With `--apply`, executes GRANT / REVOKE — intended as the deploy-pipeline step right after `migrate`, and also runnable against an ephemeral CI test cluster to fail PRs that add a model to a profile's `ALLOWED_MODELS` without the migration that creates its table. Strict in both modes: raises if the role is missing, the app role lacks membership, OR any curated MCPxxx view's column list drifts from its unmanaged-model declaration (verified inside `reconcile_grants` via `_verify_view_parity` so the same gate runs on the deploy command + the post_migrate signal). The `post_migrate` signal (see `signals.py`) only DETECTS drift and logs a WARNING; this command is the only code path that mutates. |
| `management/commands/mcp_sql_lint.py` | Walks `git diff <base>...HEAD`, fails on column-add migrations targeting whitelisted models without `# MCP-OK: <reason>` annotation. |
| `management/commands/mcp_sql_smoke.py` | Smoke check, two modes. Default: role/grants contract — opens `mcp_readonly`, enters the read-only session, verifies guard GUCs, runs the executor's column rights check, asserts the audit table is unreadable, asserts a write is rejected. `--run-query "<sql>"`: drives the executor end-to-end (parser → LIMIT N+1 → readonly tx → row caps → audit). |
| `schemas.py` | `QueryResult` dataclass + `OutcomeReason` short-code vocabulary + `HINTS` map (agent-facing text per reason + truncation hint). Reused by the MCP transport layer. |
| `fencing.py` | `fence_query_result(payload)` — wraps `run_query`'s untrusted, DB-sourced fields (`rows`, and `error` when set) in a per-response random-UUID `<untrusted-data-…>` XML fence plus a `data_handling` instruction, so injected DB content (email subjects, contact names, comments, …) can't forge the boundary and be read as agent instructions. Pure-Python / Django-free (travels with the package); called from the `run_query` tool closure in `views/mcp_endpoint.py`. |
| `parser.py` | `parse_and_validate(raw_sql, *, allowed_tables, ban_select_star=True, table_columns=None) -> ParsedQuery` runs every check on the tree of PostgreSQL's own grammar (see "The SQL parser"): one statement, a SELECT-shaped root, no writeable or recursive CTE, no SELECT INTO, OFFSET, `WITH TIES` or locking clause, no function in FROM, only whitelisted tables (schema and name; a CTE hides a table only where it is in scope), no system schema, no denied function (exact names, prefixes, `crosstab<N>`, set-returning ones; also written `x.name` or `(x).name`), no `SELECT *` or whole row. `render_checked(parsed, limit) -> str` is the text to run. Raises `QueryRejectedError(reason, detail)`. |
| `executor.py` | `run_query(*, user, profile, raw_sql, limit=None, token_id="", client_ip=None, client=None) -> QueryResult`. Pipeline: parse → extract user's SQL `LIMIT N` → resolve effective cap as `min(kwarg, sql_LIMIT, HARD_LIMIT)` defaulting to `DEFAULT_LIMIT` (`limit=0` short-circuits without touching DB) → wrap the query with `LIMIT N+1` (`parser.render_checked`) → open `mcp_readonly` tx → `enter_readonly_session` → check column rights (profiles with column rules only) → execute → per-cell + total byte caps → write one `MCPQueryLog` row → return. Every code path (parser reject, executor error, timeout, success, `limit=0` short-circuit, `ExecutorMisconfiguredError`) writes exactly one audit row. The audit row carries `raw_sql`, `normalized_sql`, `wrapped_sql`, `row_count`, `result_bytes`, `duration_ms`, `decision`, and `rejection_reason` — never the rows (privacy / retention). `error` can quote values, so it is cut to 1 KiB. |
| `observability.py` | `record_query_volume(*, user_id, decision, row_count=None, result_bytes=None, user_label="")` — per-(user, measure, window) fixed-window cache counters (mirrors `throttle`'s `cache.add`+`incr` primitive), called from `executor._audit_safely` for every query, also when its audit row could not be written. Measures: `allowed` / `rejected` queries, returned `rows` / `bytes`. `record_tool_call(*, user_id, user_label="")`, called from `surfaces._record_call`, does the same for `tool_calls`. Emits ONE `logger.error` (Sentry event) at each crossing of `MCP_SQL["VOLUME_ALERT_THRESHOLDS"][measure][window]`; on by default (`conf.volume_alert_thresholds`). Needs Redis or Memcached: the database and file caches do not keep the window. ALERTS, never blocks; fail-open on cache trouble. The alert names the user (pk + `get_username()`); it never logs SQL. |
| `oauth.py` | `MCPOAuth2Validator` — rejects any client_id that isn't the `mcp-sql` Application and any scope set that isn't `{"mcp:sql"}` or one tool surface's scope. Refuses the password grant for MCP clients (DOT's answer told whether a password is right) and any code challenge but `S256`. Also issues, rotates, caps and refuses refresh tokens (see "Token lifetime"). |
| `auth.py` | `MCPOAuth2Authentication` — DRF auth class subclassing DOT's `OAuth2Authentication` with per-request re-validation of `is_active`, `is_mfa_enabled`, and an unambiguous single-profile assignment via `resolve_profile` (binds `request.mcp_profile`; a revoked assignment, ambiguity, or removed MFA device invalidates outstanding tokens immediately, without waiting for the 6h hard cap). The view layers `@permission_classes([IsAuthenticated])` on top of this so the package's "you must be authenticated" contract is self-contained — anonymous fall-through is rejected by the view's own decorator, never by the consumer's `REST_FRAMEWORK["DEFAULT_PERMISSION_CLASSES"]` (stock DRF defaults to `AllowAny`, which would silently let probes reach the bridge and break OAuth bootstrap). **Mounted only on `/mcp/sql/`**; never added to `REST_FRAMEWORK["DEFAULT_AUTHENTICATION_CLASSES"]`. |
| `views/oauth_authorize.py` | `MCPAuthorizationView` — subclasses DOT's `AuthorizationView` and runs the issuance gate (`is_active + is_mfa_enabled` + an unambiguous single-profile binding via `resolve_profile`, denying `NO_PERM` / `AMBIGUOUS_PROFILE`) before delegating to upstream `dispatch`. Failed gates raise `PermissionDenied` (HTTP 403); unauthenticated requests fall through to DOT's `LoginRequiredMixin` (redirect to login). Renders a **package-owned** consent template, `template_name = "mcp_sql/authorize.html"` (uniquely named so it is never shadowed by DOT's bundled `oauth2_provider/authorize.html` regardless of `INSTALLED_APPS` order, and so a consumer can re-theme it by overriding `mcp_sql/authorize.html` in their own template dir). `render_to_response` injects `resource_name = RESOURCE_NAME` so the consent page shows the configured server name (the same identity in the RFC 9728 metadata), `client_label` (who asks: the operator's name for a cloud client, `mcp-sql`, or "an app that registered itself"; never the name a client claims) and `client_destination` (scheme, host and port of the validated redirect). `render_to_response` is the single chokepoint for the view's only two template renders — the consent page (`get`) and the fatal-client-error page (`error_response` when oauthlib refuses to redirect: unknown `client_id` / untrusted `redirect_uri`); recoverable OAuth errors 302 back to the client, success 302s with the code, and the gate's `PermissionDenied` renders the consumer's `403.html` — none of those go through here. The error branch ignores `resource_name`; `setdefault` leaves a preset value untouched. |
| `views/mcp_endpoint.py` | `/mcp/sql/` view. Per-request `FastMCP` instantiation with three tool callables (`list_tables`, `describe_table`, `run_query`) closed over the authenticated `user`/`token_id`/`client_ip`. Mounted via `a2wsgi.ASGIMiddleware`; the DRF auth class decorator runs first, so anonymous / wrong-scope requests are rejected before the bridge runs. Only `POST`: the SDK answers a `GET` with a stream that never ends. CSRF exempt (bearer auth, not cookies). The `FastMCP` carries `instructions=_SERVER_INSTRUCTIONS` (the standing untrusted-data + human-in-the-loop security posture, delivered once in the `initialize` response — see "Watch out") and each tool carries honest `readOnlyHint=True` / `openWorldHint=False` `ToolAnnotations`. **Routed (`urls.py`) at BOTH `/mcp/sql/` (canonical — named, what `reverse()` + the RFC 9728 `resource` advertise) and the slash-less alias `/mcp/sql`**: Claude.ai's web connector normalises the trailing slash off and POSTs to `/mcp/sql`, and `APPEND_SLASH` can't 301-redirect a POST without dropping the body, so a slash-only route 500s the instant the transport opens (`docs/oauth.md` → "Cloud clients" → Troubleshooting; pinned by `test_mcp_endpoint.py::TestEndpointRouting`). |
| `surfaces.py` | Tool surfaces (opt-in, `MCP_SQL["TOOL_SURFACES"]`) — the consumer-facing API for a separate MCP endpoint carrying the consumer's own tools. `SurfaceServer.tool(...)` is the only way to register one: the four MCP behaviour annotations (`read_only` / `destructive` / `idempotent` / `open_world`) are mandatory bools (`read_only` + `destructive` refused), the function must be `async def`, the name fits `MCPQueryLog.tool` (≤ 32 chars) and is unique. Each registered tool is wrapped: one `MCPQueryLog` row BEFORE it runs (the surface as `profile`, the JSON arguments as `raw_sql`; fail-closed — a call whose row cannot be written is refused and the tool does not run), the per-user `CALL_LIMIT` budget (cache fixed window, fail-open), and an error screen (a `ToolError` reaches the agent; anything else, including a return value that does not fit the output schema, is logged and answered generically). `SurfaceContext` carries the authenticated principal and `run_sync` (`sync_to_async(..., thread_sensitive=False)` + `close_old_connections`). `build_surface_server` builds the per-request `FastMCP` whose `instructions` always open with the package preamble. See "Tool surfaces". |
| `views/surface_endpoint.py` | `build_surface_endpoint(name)` — one transport view per configured surface, mounted by `urls.py` at the surface's `PATH` (plus a slash-less alias). POST only (405 before DRF), non-atomic on every alias, `SurfaceOAuth2Authentication` + `IsAuthenticated`, then the same a2wsgi bridge as `/mcp/sql/` (`_invoke_wsgi_app` with the surface's `SCRIPT_NAME`). |
| `views/discovery.py` | OAuth 2.0 discovery surface. `protected_resource_metadata` (RFC 9728) at `/.well-known/oauth-protected-resource/mcp/sql` advertises the MCP endpoint's `resource`, the env's `resource_name` (sourced from `MCP_SQL["RESOURCE_NAME"]`; consuming projects typically override this to an env-distinct value), and the AS URL. `authorization_server_metadata` (RFC 8414) at `/.well-known/oauth-authorization-server/o` (path-suffix per RFC 8414 §3.1, matching the `https://<host>/o` issuer) advertises `issuer`, the three OAuth endpoints, the `registration_endpoint`, scopes, grant types, `code_challenge_methods_supported=["S256"]`, and `token_endpoint_auth_methods_supported=["none"]` (public client). Both anonymous-GET, CSRF-exempt. Referenced by `MCPOAuth2Authentication.authenticate_header()` via the `resource_metadata` parameter in `WWW-Authenticate` so MCP clients can bootstrap the OAuth dance off a 401. |
| `throttle.py` | Shared per-IP fixed-window block backed by the Django cache (use a SHARED backend — Redis, Memcached — in production: with a per-process backend like LocMem the counters, and therefore the block, are per-worker). One primitive, two surfaces: `auth` (`bad_token` scope, silent 401) and `views/registration` (`register` scope, silent inert 201). Both share `MCP_SQL["BAD_TOKEN_IP_THRESHOLD"]` / `["BAD_TOKEN_IP_WINDOW_SECONDS"]`; keys are scope-namespaced so one surface never depletes the other's budget. Keys on `REMOTE_ADDR` — sound only behind a hardened edge proxy (see "Watch out: the per-IP throttle trusts the proxy's IP handling"). |
| `decorators.py` | `refuse_malformed` — a 400 for what makes the three DOT views fail with a 500: a NUL character or text that is not Unicode in the parameters or Basic credentials, a bad `%` escape in the query, a `resource` that cannot be parsed; on the consent view itself, so that a consumer's own route to a subclass has it too. `cap_request_body(max_bytes)` — the body-size cap on the OAuth endpoints, applied in `urls.py` (64 KiB; `OAUTH_REQUEST_BODY_MAX_BYTES`). Header-only `CONTENT_LENGTH` check (Django's `LimitedStream` truncates an under-declared body to the lie, so the header is the only gate needed), returning a plain 413 before the view reads the body; `functools.wraps` preserves each view's `csrf_exempt` flag. `/mcp/sql/` is capped separately and higher (1 MiB) in `auth.py`, since its body carries the SQL query. |
| `views/oauth_token.py` | `MCPTokenView` — DOT's `TokenView`, answering `invalid_grant` instead of a 500 when a logout deletes the new access token before DOT reads it back, and refusing the `device_code` and `openid` grants for every client. |
| `views/registration.py` | RFC 7591 OAuth 2.0 Dynamic Client Registration endpoint at `/o/register`. Anonymous JSON POST that creates a new `Application` row with the curated public-client / PKCE-required posture and a `mcp-sql-<token>[.<claimed name>]` name (so the prefix-based validator/auth/signal recognise it). Enforces RFC 8252 §7.3 loopback-only `redirect_uris` server-side and applies a **silent** per-IP block via `throttle` — once an IP crosses the threshold it gets an inert 201 (no `Application` row persisted) indistinguishable from success. Request-body size is capped at 64 KiB by `decorators.cap_request_body`, applied to all four OAuth endpoints in `urls.py`; periodic cleanup of stale dynamically-registered Applications is deferred until a concrete abuse pattern names the threat. |
| `signals.py` | Receivers. (1) `user_logged_out`, and `pre_save` + `post_save` of the user model when its password changed → deletes the user's pending codes, refresh tokens, their chain records and access tokens (see "Logout revocation") scoped to BOTH the canonical `mcp-sql` Application AND every dynamically-registered `mcp-sql-*` Application (`Q \| Q`) — the `mcp-sql-` prefix also covers settings-declared `mcp-sql-cloud.<name>` clients. (2) `post_migrate` `provision_mcp_profiles` → idempotently `get_or_create`s one Permission (content_type `mcpquerylog`) + one Group per `MCP_SQL["PROFILES"]` entry (config-derived, replaces static `Meta.permissions` + migration 0004). (2b) `post_migrate` `provision_mcp_cloud_clients` → idempotently `update_or_create`s one curated `Application` (`mcp-sql-cloud.<name>`, public/PKCE, no secret, `skip_authorization=False`, per-entry `redirect_uris`) per `MCP_SQL["CLOUD_CLIENTS"]` entry; create/update only (never deletes — settings-gated recognition is the off-switch). (3) `post_migrate` `audit_grants_drift_after_migrate` → calls `reconcile_grants(strict=False, apply=False)` and logs a WARNING when any profile's grants drift from its whitelist. **Read-only on the signal path.** Apply happens explicitly via `python manage.py mcp_sql_grants --apply` (`reconcile_grants(strict=True, apply=True)`) as a deploy step. Lenient mode: a fresh env whose DBA has not yet created the roles logs a WARNING and skips. (4) `m2m_changed` on `User.groups.through` → `logger.error` (Sentry event) when a user is ADDED to ANY MCP profile group; layered on top, a second ERROR when the addition leaves the user in >1 MCP profile group (ambiguous → denied until fixed). Gain-only, group-only by design (no defense without a named threat): losing a group, direct `user_permissions` grants, and group-permission-set changes are deliberately out of scope. Names the affected user(s) + profile(s); None-safe before provisioning (fresh DB). |
| `admin.py` | Unregisters django-oauth-toolkit's ModelAdmins (single-Application invariant), AND registers READ-ONLY admins for `MCPQueryLog` / `MCPAuthRejectionLog` (browse-only — `has_add/change/delete_permission` all False, via a LOCAL mixin, deliberately not a consumer-provided read-only mixin) plus a per-user **usage-summary** view at `/admin/mcp_sql/mcpquerylog/usage-summary/` aggregating allowed/rejected queries, tool-surface calls (a column only where `TOOL_SURFACES` is set), returned rows and bytes, and auth-rejections over 1h/24h/7d and over one calendar month (`?month=2026-12`) — the `VOLUME_ALERT_THRESHOLDS` tuning instrument. `search_fields`/`ordering`/summary labels traverse the consumer user model's `USERNAME_FIELD`; the `user_email` display stays `get_username()`-generic — no email-keyed assumption. |
| `migrations/0004_create_mcp_sql_users_group.py` | Retained **no-op**. Originally created the `mcp_sql_users` group + `mcp_sql.use_mcp_session` permission; provisioning moved to the config-derived `provision_mcp_profiles` `post_migrate` receiver (signals.py) because the package can't enumerate consumer profile names in a migration. Kept so the graph stays intact for environments that already applied it. |
| `management/commands/mcp_sql_role_setup.py` | `--emit-sql`: generates the N-role bootstrap SQL (one `CREATE ROLE … NOLOGIN` + GUC defaults + membership `GRANT … TO <app_role>` per distinct profile role) from `MCP_SQL["PROFILES"]`, mirroring `sql/role_setup.sql`. Read-only — prints to stdout for a DBA to review/run (`… --emit-sql \| psql … -v app_role=<role>`); never connects or applies. |
| `migrations/0005_create_mcp_sql_application.py` | Hand-written data migration creating the curated `mcp-sql` OAuth Application: public client, PKCE, `skip_authorization=True` (turned off again by 0014), RFC 8252 loopback redirect URI `http://127.0.0.1` (only — DOT 3.x doesn't treat `localhost` as loopback). |
| `migrations/0013_refresh_token_family.py`, `0014_mcp_applications_require_consent.py` | `MCPRefreshTokenFamily` (SELECT revoked from `mcp_readonly_role`); consent page for every MCP client. |
| `migrations/0015_audit_client_and_password_change.py` | `MCPQueryLog.application_name`, nullable on purpose: with a NOT NULL column, the version before it, still running during a deploy, could not write its audit rows. |

## Settings shape

A single nested dict `MCP_SQL`, validated on startup by
`McpSqlConfig.ready()` against the `McpSqlSettings` TypedDict in
`mcp_sql/validation.py`. Validation enforces structural shape, positive
numerics, `DEFAULT_LIMIT <= HARD_LIMIT`, at-least-one profile with
non-empty + cross-profile-unique ROLE / PERMISSION_CODENAME / GROUP_NAME,
and the `app_label.ModelName` format on every profile's `ALLOWED_MODELS`
entry (with the shape of its column rule, if any, and no model listed twice).
Model and field resolution itself is deferred to runtime so optional installs
and load-order edge cases don't crash boot.

```python
MCP_SQL = {
    "PROFILES": {                         # one entry per access tier
        "default": {                      # ships in-package; reproduces flat behaviour
            "ROLE": "mcp_readonly_role",  # NOLOGIN PG role entered via SET LOCAL ROLE
            "PERMISSION_CODENAME": "use_mcp_session",   # mcp_sql.<codename>
            "GROUP_NAME": "mcp_sql_users",
            # "app.Model", or to limit its columns
            # ("app.Model", {"fields": ["id", "name"]}) — see "Column rights".
            "ALLOWED_MODELS": [...],
            # "SESSION_CONTEXT": "dotted.path",  # optional dormant per-row hook
        },
        # more tiers: each its own ROLE / codename / group / whitelist
    },
    "BAN_SELECT_STAR": True,
    "LIMITS": {"DEFAULT_LIMIT": ..., "HARD_LIMIT": ..., "BYTES_LIMIT": ...},
    # {measure: {window_seconds: threshold}}. Optional: these are the defaults,
    # also for a measure left out. {"rows": {}} turns that one off; no alerts at
    # all takes {} for each of the five.
    "VOLUME_ALERT_THRESHOLDS": {
        "allowed": {3600: 50, 86400: 150},
        "rejected": {3600: 50, 86400: 150},
        "rows": {3600: 2_000, 86400: 6_000},
        "bytes": {3600: 128 * 1024, 86400: 384 * 1024},
        "tool_calls": {3600: 100, 86400: 300},
    },
    "REFRESH_TOKEN_MAX_AGE_SECONDS": 0,   # opt-in; 0 (the default) = off
    "TOOL_SURFACES": {                    # opt-in; {} (the default) = off
        "pricing": {                      # surface name (audit `profile`)
            "PATH": "mcp/pricing/",
            "SCOPE": "mcp:pricing",       # also in OAUTH2_PROVIDER["SCOPES"]
            "RESOURCE_NAME": "Pricing",
            "PERMISSION_CODENAME": "use_mcp_pricing",
            "GROUP_NAME": "mcp_pricing_users",
            "TOOLS": "myapp.mcp.register_tools",   # register(server, ctx)
            # "INSTRUCTIONS": "...",                # appended to the preamble
            # "CALL_LIMIT": {"CALLS": 60, "WINDOW_SECONDS": 3600},
        },
    },
}
```

`TOOL_SURFACES` validation (`validation._validate_tool_surfaces`): the name
is a slug that is not a profile name; `PATH` is lowercase segments ending in
`/`, outside `o/`, and neither equal to, nor nested in or around, `mcp/sql/`
or another surface's path; `SCOPE` is one scope token, unique, not
`MCP_SQL["SCOPE"]`, and listed in `OAUTH2_PROVIDER["SCOPES"]` (unless a
custom `SCOPES_BACKEND_CLASS` owns the list); `PERMISSION_CODENAME` /
`GROUP_NAME` are unique across profiles and surfaces (and not a Django
default codename); `TOOLS` imports and is callable; `CALL_LIMIT` members are
positive ints; unknown keys are refused.

## Profiles (access tiers)

`MCP_SQL["PROFILES"]` defines N access tiers. Each profile is one
Postgres read-only role + its own `ALLOWED_MODELS` whitelist + the Django
permission/group that bind a user to it + an optional dormant per-row hook.
The in-package default ships a single `default` profile reproducing the
original flat behaviour, so `django-mcp-sql` works out of the box
and a single-tier consumer is a behaviour-preserving config.

- **Binding — one profile per user, by EXPLICIT assignment.** `conf.resolve_profile(user)`
  (shared by `auth.py` and `views/oauth_authorize.py`) queries the user's
  permission *assignments directly* (`Permission.objects.filter(Q(group__user=user)
  | Q(user=user), content_type__app_label="mcp_sql", codename__in=<profile codenames>)`),
  NOT `has_perm`. That is the only superuser-blind path: `has_perm` /
  `get_*_permissions` return every permission for an active superuser, so a
  superuser would otherwise be ambiguous AND gain access never explicitly
  granted. **Superuser confers nothing** — it reads every table via the shell
  anyway, so this is clean resolution + honest audit, not a confidentiality
  boundary. Fail-closed: 0 matches → `NO_PERM` deny; >1 distinct codename →
  `AMBIGUOUS_PROFILE` deny (never guess). A codename held via BOTH a group and
  a direct grant collapses to one (distinct), so it is not falsely ambiguous.
- **One alias, N roles.** Still one `mcp_readonly` Django alias; tiers are
  separated by role. `session.enter_readonly_session(cursor, *, role=...)` does
  `SET LOCAL ROLE`. The app login role needs membership in every profile role.
- **Per-profile groups/permissions are config-derived**, not static. The
  package can't enumerate consumer profile codenames at model-definition time,
  so `MCPQueryLog.Meta.permissions` is empty and the `provision_mcp_profiles`
  `post_migrate` receiver (signals.py) idempotently `get_or_create`s one
  Permission (content_type `mcpquerylog`) + one Group per profile after every
  `migrate`. Migration 0004 is a retained no-op (provisioning moved here);
  existing `default` rows are found and left untouched (zero data migration).
- **Per-role row limiting = static curated views** (no new mechanism — the
  same curated-view pattern below, granted to a specific profile's role with a
  static `WHERE`). A universal table shared across tiers can be exposed to a
  narrower tier as a `WHERE <discriminator> = '<value>'` view; the role gets
  SELECT on the view only. RLS is deferred (role-keyed RLS only enforces *through* a
  view on PG15+ `security_invoker`; the CI/test image is PG14).
- **Per-user scoping = the dormant `SESSION_CONTEXT` hook, NOT a feature.** A
  profile may set `SESSION_CONTEXT` to a dotted path
  `callable(user, profile) -> Mapping[str, str] | None` (default `None`;
  import-checked by the startup validator so a typo'd path fails every
  process at boot, and resolved eagerly at the first `profiles()` call).
  When set, `enter_readonly_session` applies
  each returned GUC via parameterized `set_config(name, value, true)` —
  transaction-local, values bound as params, names restricted to the
  `mcp_sql.*` namespace. Per-user row scoping is then "write a hook + a
  GUC-aware view" entirely in consumer code — a docs recipe, not core
  machinery. **The recipe carries a hardened contract**: the view's
  predicate must be a STRICT EQUALITY against a NOT-NULL column —
  `WHERE <not_null_col> = current_setting('mcp_sql.<x>', true)` — because
  that is the only shape whose fail-closed property (hook unset →
  `current_setting(..., true)` returns NULL → comparison is NULL → 0 rows)
  survives. Explicitly forbidden in scoping views: `OR` fallbacks
  (`WHERE current_setting(...) = 'all' OR col = ...` turns unset-context
  into an author-didn't-think-about-it branch), `IS NULL` branches
  (`OR col IS NULL` leaks NULL-column rows to every tenant), `LIKE`/pattern
  predicates (a `'%'` context value matches everything), and sentinel
  values. One correct example:
  `CREATE VIEW orders_scoped AS SELECT id, total FROM orders WHERE tenant_id = current_setting('mcp_sql.tenant', true);`
  — and its incorrect twin adds `OR tenant_id IS NULL`. Ship the hook now
  (retrofitting the executor seam later is the expensive part); nothing
  speculative hangs off it.
- **Alert split** (aggregate-alert convention): a request-time
  `AMBIGUOUS_PROFILE` denial logs a deduped WARNING + one `MCPAuthRejectionLog`
  row (no per-request Sentry); the paging Sentry ERROR fires once at
  ASSIGNMENT time, in the `m2m_changed` group-add receiver, when a user lands
  in >1 MCP profile group.
- **Roles bootstrap**: `manage.py mcp_sql_role_setup --emit-sql` generates the
  N-role `CREATE ROLE` + GUC + membership SQL from `PROFILES` (read-only;
  prints for a DBA). `sql/role_setup.sql` remains the single-role file for the
  package default.

Per-token / per-minute / concurrent rate limits and token-lifetime settings
are out of scope for this subsystem. The DB-role and per-statement guards
(`statement_timeout`, `idle_in_transaction_session_timeout`, `lock_timeout`,
`default_transaction_read_only`) plus the per-user volume tripwires
(`VOLUME_ALERT_THRESHOLDS`) are the only enforcement/alerting layers — and
the tripwire alerts, it does not block. Revisit only if abuse patterns appear.

## The SQL parser

`parser.py` reads SQL with [postgast](https://github.com/eddieland/postgast), a
binding of [libpg_query](https://github.com/pganalyze/libpg_query): PostgreSQL
18's own scanner and grammar, compiled as a C library. The gate decides on
PostgreSQL's reading of the query, not on another project's.

- **The query is never rewritten.** What runs is the agent's text as written,
  inside `SELECT * FROM (…) AS mcp_sql_query LIMIT n`. That text is parsed again
  and must give exactly this wrapper around the checked tree.
- **String literals end where the parser ended them.** Every read transaction
  sets `standard_conforming_strings = on`. Off, the server would read `\'` as a
  quote inside the string and run what follows as SQL.
- **`x.name` can be a call.** PostgreSQL reads it as `name(x)` when `x` has no
  column `name`. A denied name is let through only if `x` surely has that column
  (every FROM item called `x`, anywhere in the query, has it, going by the query
  itself and the model's fields), or if the function cannot take `x` as its only
  argument (`version`, `has_*`).
- **`(x).name` always counts as that call**, so a denied name is refused there even
  if `x` is a row that has the column. The reason: `x` may also be a column, with
  text that the query chose, and then the function gets that text. To rule this out,
  the gate would have to know every place a column can come from; in review, two
  missed ones (a column behind `(r).*`, with `BAN_SELECT_STAR` off, and `column1` of
  a bare `VALUES`) each let a query run `current_setting`. `x.name` can only pass a whole row: write that where
  `x` is a table or subquery. For a composite column there is no other form.
- **Names are protected too, not only rows.** PostgreSQL shows its catalog to every
  role through types and functions, whatever its grants say, so the gate refuses:
  - types and functions that turn an internal number into a name or a comment
    (`regclass`, `regrole`, `aclitem`, `to_regclass()`, `col_description()`, ...):
    counting numbers listed every table, view and role. `regconfig` and
    `regdictionary` stay, for full-text search;
  - a table or view used as a type, also an allowed one:
    `json_populate_record(NULL::t, '{}')` gives all its columns, hidden ones too.
    So does a type that contains one: an array, domain, composite type or range.

  Only the catalog knows what a type is, so the executor asks it before the query
  runs, in the same transaction. It also asks about each `f(x)` and `(x).f`: they can
  be casts if `f` is a type, and every table `t` has the array type `_t`. So a
  function or field of your own called `_t`, next to a table `t`, is refused: with
  some arguments PostgreSQL takes it for the cast. Other enums,
  domains, composite types and extension types pass. In a cast, a type that does not
  exist gets the same answer as a table.

  Not covered: a right guess of a name can still be confirmed, for example by
  `_t('{}')` or `f(1)` in a schema the role cannot use; the names of
  text-search configurations and dictionaries, with their schema; the fields of a
  composite type whose name is guessed; an allowed table with a `regclass` or similar
  column, whose type a query can borrow; functions of extensions, or your own, that
  look up names.
- **PostgreSQL's error text can tell names too.** The agent gets it without `CONTEXT`
  and `QUERY`, which show the remote query of a foreign table and the SQL inside a
  function, and a failed connection without host and login. For a profile with
  `fields` / `exclude`, three errors come without the names of columns: a misspelt
  column (only the hint is dropped), an ambiguous one, and one missing from
  `GROUP BY`. The audit row keeps these names. Not covered: the type of an excluded
  column, as in `operator does not exist: my_enum + integer`; the table or schema at
  which a query inside a function of your own fails.
- **PostgreSQL's error texts are cut to 1 KiB**, for the agent and in the audit row. PostgreSQL
  quotes the value it could not cast, however long: `string_agg(name, ',')::int`
  returned a whole column, past `HARD_LIMIT` and `BYTES_LIMIT`. A failed query can
  still tell up to 1 KiB of data, so its size is in `result_bytes` and counts toward
  the volume alerts.
- **An unqualified table counts as the one in `public`.** With a `db_table` in
  another schema (`analytics"."widget`), queries must name the schema. With tables
  found through a `search_path`, only the unqualified name is accepted. The gate does
  not set `search_path`: by PostgreSQL's default, a table in a schema named like the
  read role would come before the one in `public`, so create no such schema.
- **Very deep queries are refused** by libpg_query's own check, which depends on the
  thread's stack: `1+1+…` may have about 5,000 terms at 8 MiB and 2,000 at 1 MiB.
  protobuf's limit of 100 messages would stop a chain of about 45 operators. Only
  when a query hits it, the module lifts it through a private protobuf call, parses
  again and restores it. The call works on the whole process: in that moment, other
  protobuf data decoded in another thread is not protected either. Where the call is
  missing (Alpine, whose protobuf is pure Python; or a later release), such queries
  are refused too. All get a `parse_error` that asks for a simpler query. Lifted, deep input can crash protobuf in threads with a small
  stack: before 7.34 at 1 MiB, hence the floor; since then below about 192 KiB.
- **More than 255 operator characters in a row are refused**, before parsing, also in a
  comment or string (a long `-----` line). PostgreSQL's scanner reads the rest of
  such a run again at each comment or sign in it: 1 MiB of `/**/` would take minutes
  here, and again on the server, where `statement_timeout` does not interrupt it.
- **Other server versions read a few texts differently.** A newer one may know
  syntax the gate refuses; PostgreSQL 14 reads `1_000` as `1 AS _000`.
- **UTF-8 databases are assumed.** Another encoding cuts names longer than 63 bytes
  at another place, so such a name may mean another table; the role's grants still
  apply.

Why postgast 0.5, and not:

- **sqlglot** (used up to 0.2.0b1) is its own parser for many dialects, and writes
  the query back from its tree. It changed the meaning of some valid queries, could
  turn a string into SQL, and each gap needed a rule of its own.
- **pglast** wraps the same library, but builds its tree with recursive code that
  crashes the process on a long expression (`1+1+…`, well within the size
  cap), and is GPL-3.0-or-later. postgast is BSD-2-Clause.
- **PostgreSQL itself** gives no parse tree to a client.

### Why postgast is pinned to one version

`postgast==0.5.0`, not a range, as a precaution against a supply-chain attack:

- **What a bad release could do.** postgast loads a compiled library into the
  server process. Malicious code there has everything the app has: its secrets and
  its main database connection, not only the read-only one. It is also the part that
  decides which SQL is allowed.
- **Why it is a risk here.** postgast is young (first release in February 2026), one
  person publishes it, and its files carry no build attestations, so nothing on PyPI
  proves that they were built from the public source. With a range, a release from a
  hijacked account would be installed at the next deploy, unseen.

0.5.0 was audited in December 2026:

- Its Python code is that of the tag `v0.5.0`, and uses no network, no other
  processes and no environment variables.
- Its C source is libpg_query 18.1.0 as pganalyze published it. Both x86_64 Linux
  libraries, rebuilt from that source, came out byte for byte the same.
- The arm Linux, macOS and Windows libraries were **not** rebuilt. The arm Linux and
  macOS ones import nothing for network, processes or opening files, and hold no
  function that the source does not explain. The Windows ones link only to
  `KERNEL32`; nothing more was checked there.
- GuardDog 3.2.0 found no risks in any of the ten wheels. Its one low-level match in
  them is `platform.system()`, which starts no process.

The price: a fix in postgast reaches you only through a release of this package.
Before raising the pin, repeat the audit: compare the wheel with the tag, the C source
with pganalyze's, and rebuild the library. Then scan every wheel with
[GuardDog](https://github.com/DataDog/guarddog), which looks for code typical of
malware:

```sh
for wheel in ./postgast-*.whl; do
    uvx --python /usr/bin/python3 guarddog pypi scan "$wheel" --output-format=json
done
```

- Scan the downloaded files, as above. Given only a name, GuardDog picks one file of
  the release and skips the rest.
- `errors` must be empty. A scan that failed still says "No risks found" and exits
  with 0; the JSON shows the error. (It failed that way with a Python installed by
  uv, hence the system one.)
- Read every match under `results`; the plain output leaves some out.
- It reads the Python code, not what the compiled library does. It adds to the
  steps above and replaces none of them.

The pin does not cover everything. It names a version, not the files: for those,
install from a lock file with hashes (`uv.lock`, or `pip install --require-hashes`).
`protobuf`, which also runs native code, keeps a range, because other packages need it
too.

## Whitelist contract

Each profile's `MCP_SQL["PROFILES"][<name>]["ALLOWED_MODELS"]` is the
**code-reviewed, env-shared** list of dotted model names that the tier's
read-only surface exposes. Define it once in the consumer's base settings so every environment inherits
the same list by default — one diff to review when adding or removing
an entry. Env-specific settings files should override only when they
need a narrower (test suites typically wipe to `[]` and stub per-case)
or genuinely-broader list. **If you ever need a per-env override, the
security review of the override diff matters more than the review of
the base diff** — env-specific entries are the highest-risk place to
widen the surface.

Each entry resolves at apply / check time to its `Model._meta.db_table`.
A plain entry gets a **table-level** SELECT grant: every column, including
ones added later. Where exposing the full table would leak passwords,
encrypted credentials, or other PII, restrict the entry's columns
(**Column rights**) or use the **curated-PG-view pattern**, both below.
Annotate sensitive whitelisted
models with `# MCP-EXPOSED: review carefully when adding fields` so
column-add reviewers see the cue. The `mcp_sql_lint` management
command is a **local pre-commit aid**, not a CI gate — run it manually
before opening a PR that adds columns to a whitelisted model.
It may be wired into the pipelines once the gate's signal-to-noise
is proven on real PRs; until then "I forgot to run it" is recoverable
on review, not at merge time.

## Column rights

An `ALLOWED_MODELS` entry may be a pair that limits the readable columns:

```python
"ALLOWED_MODELS": [
    "app.Plain",                                    # the whole table
    ("app.Sensitive", {"fields": ["id", "name"]}),  # only these columns
]
```

`{"exclude": ["secret"]}` (every column but these) also works but is **not
recommended**. A column added to the model later becomes readable at the next
`--apply`, with no settings change for anyone to review. It is unsafe for a table
that holds sensitive data; use it at your own risk. With `fields` a new column
stays closed until it is listed.

Names are Django **field** names (`owner`, not `owner_id`) with a column in the
model's own table: a many-to-many field or one inherited from a parent model
with its own table belongs to another table, which is exposed only by its own
entry. `grants.readable_columns` is the one place the names become columns; the
grants step, drift, `describe_table` and the executor all use it. A name that
does not resolve stops the grants step, and every query of the profile. So does a
column rule on a table whose `db_table` contains a double quote (the
`schema"."table` form).

**PostgreSQL enforces it.** `mcp_sql_grants --apply` issues
`GRANT SELECT (col, ...)`, so `t.*`, whole-row references, `to_jsonb(t)`,
`WHERE secret ...`, joins and functions that run SQL text are all denied by the
database. The parser uses column names only to tell a column from a call. When a table changes from
whole to restricted, the table right is revoked first, in the same transaction:
while a role holds SELECT on the table, column rights change nothing. The
apply then re-reads the rights and rolls back if any table still differs, for
example because another role made a grant, which our REVOKE cannot remove.

`describe_table` lists every table by database column name (`owner_id`), the name
a query must use, and only the table's own columns: a field inherited from a
parent model with its own table is listed under the parent's table.

**It fails closed.** Changing the setting alone changes no right. So before
every query of a profile with column rules the executor asks PostgreSQL, inside
the read transaction, whether the role can read any other column of any
restricted table (`grants.tables_open_beyond`: effective rights, so grants
through PUBLIC or another role count, and same-named tables in other schemas
too). If so, the query is refused as `misconfigured`; the table is named in the
audit row and the ERROR log. This holds for ALL queries of the profile, also on
its unrestricted tables: a function, a view or an operator can read a table the
query does not name, so its text cannot tell which tables it reads. The cost is
one catalog query per `run_query` (well under a millisecond on a small
database). Profiles without column rules pay nothing. The check and the query
are two statements: a right widened by hand in the instant between them can
still serve that one query.

**Deploy order.** The check compares the live grants with the settings and models
of the running code, so while they disagree every query of the profile may be
refused. `--apply` is needed in every deploy that changes a rule, or the fields of
a model under `exclude`. For a deploy that:

- **opens a column**: restart the workers first, then run `--apply`. The other way
  round, workers on the old code see one readable column too many and refuse. With
  `exclude`, this includes every new field on the model.
- **closes a column** (or adds the first rule on a table, or removes a field
  whose column still exists): run `--apply` with the new code first, then restart
  the workers.
- **renames a readable column**: expect refusals until code, settings and grants
  agree.

`mcp_sql_smoke` runs the same check and fails while queries are refused.

**Column rights or a view?** Column rights need no view, model or migration, and joins and
the ORM model stay as they are: right when some columns of a table must stay
hidden. A curated view can also filter rows, rename, and compute (`has_token`
instead of the token), and leaves the base table wholly closed.

**What column rights do not protect against:**

- The same value stored elsewhere: copied to another column, a JSON field, a
  history table, or read with its owner's rights by a view on the whitelist or
  by a `SECURITY DEFINER` function.
- New columns under `exclude`: they become readable at the next
  `mcp_sql_grants --apply` (see above).
- The column's existence. PostgreSQL error messages may confirm or suggest a
  column name; values are what is protected.
- Rows. Every row of the readable columns is visible.

## Curated-view pattern

When the agent needs to read *some* columns of a table but the table also
carries sensitive ones (passwords, encrypted credentials, URLs that may
embed secrets), expose a column-projecting PostgreSQL VIEW instead of
granting SELECT on the whole table.

The pattern is **two artifacts working together**, neither sufficient
alone:

1. **The PG VIEW** is the DB-level access boundary. `mcp_readonly_role`
   gets SELECT on the view; PG resolves that into SELECT on the underlying
   table only for the projected columns. The agent literally cannot SELECT
   the hidden columns. Created by a `RunSQL` migration; `mcp_sql` does NOT
   own the migration — it lives in the **owning app** alongside the
   underlying model. That keeps `mcp_sql` decoupled from the consumer's
   table schemas: when someone modifies the underlying table and the
   view's column list goes stale, the broken migration is in the same
   app as the table.

2. **The unmanaged Django model** is a Python handle that
   `apps.get_model("<owning_app>.MCPXxx")` resolves to a model whose
   `_meta.db_table` is the view name. `Meta.managed = False` so Django
   does not try to manage the schema (the migration's
   `CREATE OR REPLACE VIEW` holds the source of truth). The model is
   declared in the owning app's `models.py`, next to the underlying
   model. The migration registers the model in Django's state graph via
   `RunSQL(..., state_operations=[migrations.CreateModel(..., managed=False)])`;
   without that, `makemigrations` auto-generates a noisy state-only
   migration on every run and `make check-migrations` (CI gate) fails.

   **Why the model is needed at all** — `ALLOWED_MODELS` entries use
   the dotted `app_label.ModelName` notation, not raw `db_table` strings.
   That format is the project's chosen security-policy language:

   - **Reviewable**: code reviewers see Python types, not SQL identifiers.
   - **Refactor-safe**: renaming a `db_table` (e.g. via `Meta.db_table`)
     leaves the whitelist entry valid as long as the Python class stays put.
   - **Validated at startup**: `validate_mcp_sql_settings` regex-checks
     the `app_label.ModelName` shape, and `apps.get_model(entry)` raises
     `LookupError` immediately on a typo — vs a typo in a raw table name
     that would silently fail at GRANT time.
   - **One layer of indirection**: the view name is internal DB jargon;
     the model name is the consumer-facing identifier the whitelist
     advertises.

   The unmanaged-model + view pair bridges PG view ↔ Django-style policy
   notation. Without the model, the grants tooling has no Python handle
   to resolve `<owning_app>.MCPXxx` into its underlying table at
   `apps.get_model(entry)._meta.db_table` lookup time, and the whitelist
   validator at startup would reject the entry as not pointing at a real
   model class.

The whitelist entry uses the **owning-app dotted path**, never the
underlying table — e.g. `"users.MCPUserSummary"` (view) rather than
`"users.User"` (full table with `password`).

To add a new curated view (e.g. for a table whose body text or other
columns should stay hidden), follow the **two invariants** every
view migration must uphold:

- **Forward SQL uses `CREATE OR REPLACE VIEW`** (not bare `CREATE VIEW`)
  **when the change only adds columns**. Long-lived deployments with a
  no-destructive-DB-recovery posture (typical of stage / prod environments)
  would otherwise stall the deploy until a DBA manually `DROP VIEW`s an
  orphaned half-applied view. `CREATE OR REPLACE VIEW` makes the forward
  step idempotent on retry. The reverse SQL is always `DROP VIEW IF EXISTS`
  (views own no data, dropping is safe).
  **Exception — removing or reordering columns:** Postgres's
  `CREATE OR REPLACE VIEW` may only *append* columns to the end; it cannot
  drop, rename, or reorder existing ones, and fails on any DB that already
  has the old view. For those changes the forward SQL must be
  `DROP VIEW IF EXISTS <view>;` + `CREATE VIEW <view> AS ...`, which is
  equally retry-idempotent and still drops no data. See a consumer's
  column-removal view migration for a working example.

- **`RunSQL` carries `state_operations=[migrations.CreateModel(...)]`**
  registering the unmanaged model. Without it, Django's migration state
  graph doesn't know the model exists, `makemigrations` emits a spurious
  state-only migration on every run, and `check-migrations` (CI gate)
  fails. The `CreateModel` mirrors the model's fields and sets
  `options={"managed": False, "db_table": "<view_name>"}` so Django
  records "model in state, no DB schema managed". See the consumer's
  existing curated-view migrations for a working example.

Steps:

1. **Migration** in the owning app (e.g. `<owning_app>/migrations/000X_mcp_<view>_view.py`):
   ```python
   migrations.RunSQL(
       sql="CREATE OR REPLACE VIEW mcp_<view> AS SELECT col_a, col_b, ... FROM <table>;",
       reverse_sql="DROP VIEW IF EXISTS mcp_<view>;",
       state_operations=[
           migrations.CreateModel(
               name="MCP<View>",
               fields=[("id", models.AutoField(auto_created=True, primary_key=True, ...)), ...],
               options={"managed": False, "db_table": "mcp_<view>", ...},
           ),
       ],
   )
   ```
2. **Unmanaged model** in the owning app's `models.py`: `class MCP<View>(models.Model): ... ; class Meta: managed = False; db_table = "mcp_<view>"`. Field set must match the migration's `state_operations` `CreateModel` exactly.
3. **Whitelist entry** in the exposing profile's `MCP_SQL["PROFILES"][<name>]["ALLOWED_MODELS"]`: `"<owning_app>.MCP<View>"`. Remove the underlying `<owning_app>.<Model>` if it was there.
4. **Run `check-migrations`** to confirm the state graph is in sync ("No changes detected" — not "Would create migrations for ..."). Then **run `mcp_sql_grants --apply`** so `mcp_readonly_role` gets SELECT on the new view.

When only some columns must stay hidden, **Column rights** above does it without
a view or a model. The view is the choice when rows must be filtered or values
derived, or when one reviewed migration should show the exact exposed shape.

## OAuth surface

- **Application identity**: three recognised shapes — the exact name `mcp-sql` (the canonical row from migration 0005), the prefix `mcp-sql-` (every RFC 7591 dynamically-registered client, named `mcp-sql-<22 url-safe chars>`, then `.` and the name it claims, if any), and — only when `MCP_SQL["CLOUD_CLIENTS"]` is non-empty — one settings-declared `mcp-sql-cloud.<name>` per operator-blessed cloud client. The first two come from `mcp_sql_settings.APPLICATION_NAME` / `APPLICATION_NAME_PREFIX` (defaults `"mcp-sql"` / `"mcp-sql-"` — note the trailing dash, see "Watch out" for why); the third is a **settings-gated** branch in `consts.is_mcp_application_name(name)` that matches against `mcp_sql_settings.cloud_clients()` (drop the entry from settings → denied at the next request, tokens included). The `.` after `cloud` keeps the id disjoint from the DCR `<22 url-safe chars>` shape. `MCPOAuth2Validator` / `MCPOAuth2Authentication` use `consts.is_mcp_application(application)`, which also refuses a self-registered client that has any address outside the user's own computer: older versions registered those; the logout signal uses `Q(name=APPLICATION_NAME) | Q(name__startswith=APPLICATION_NAME_PREFIX)` (the prefix covers the cloud shape too). All MCP-purpose Applications carry `client_type=public` (no `client_secret`), `authorization_grant_type=authorization_code`, PKCE-required.
- **Consent on every authorization**: the package creates every Application with `skip_authorization=False`, the curated one included (migration 0014; 0005 created it with `True`), and `MCPAuthorizationView.dispatch` forces `approval_prompt=force` over both the query string and `REQUEST_APPROVAL_PROMPT`, because DOT's `auto` skips the page while the user holds an unexpired token for that client and scope. `create_authorization_response` refuses (403) anything but the page's POST, so a row set to `skip_authorization=True` gets an error, not a code. Without the page, a crafted `/o/authorize/` link opened by a signed-in user sends a code straight to a loopback port its author chose (any port for the curated client, the registered one for a DCR client); the page is a CSRF-protected POST a link cannot submit. The cost is one click per token lifetime.
- **One scope per token**: `mcp:sql`, or — with tool surfaces configured — exactly one surface's scope. `MCPOAuth2Validator` refuses to mint anything else (two scopes included), and `MCPOAuth2Authentication` / `SurfaceOAuth2Authentication` re-check the endpoint's own scope on every request. See "Tool surfaces".
- **Redirect URI**: RFC 8252 §7.3 loopback — `http://127.0.0.1`, `http://[::1]`, or `http://localhost`, any port, with or without path. The registration endpoint enforces this server-side (`consts.is_loopback_redirect`) with one strict pattern: no whitespace (DOT splits the stored string on it, so an address with a space in it is two), no userinfo (`http://user:pass@127.0.0.1/cb`), no backslash, no fragment, ASCII only. **The two surfaces treat `localhost` differently, and both are correct:** the curated migration-0005 Application registers bare `http://127.0.0.1` and leans on DOT's *port-wildcarding* — DOT accepts any port on a registered loopback **IP** (`127.0.0.1`/`::1`) at a path-exact match, but it does NOT port-wildcard `localhost`, so a bare `http://localhost` there would match only a literal port-less `http://localhost` (useless) and is omitted. Dynamically-registered (DCR) clients instead store the **exact** URI they provided (e.g. `http://localhost:62064/callback`), which DOT matches exactly — no port-wildcarding needed — so the DCR endpoint *does* accept `localhost`. It must: Anthropic's MCP SDK (and Google/GitHub native-app OAuth) use `http://localhost:<port>/callback` despite RFC 8252 §7.3's SHOULD-NOT, and interop wins. **Non-loopback (`https`) redirects are admitted only for operator-declared cloud clients** (`MCP_SQL["CLOUD_CLIENTS"]`, see the "OAuth surface" cloud-clients note below): exact-match entries ride DOT's stock exact matching, and the single `MCPOAuth2Validator.validate_redirect_uri` prefix override (`_redirect_under_prefix`) admits a per-instance callback under an allowlisted `https` host+path prefix (host-exact never `endswith`, no userinfo, no `..`, no backslash, port-exact). `/o/register` itself is **unchanged — still loopback-only**; the cloud path never touches it.
- **Token lifetime**: 6 h access (`ACCESS_TOKEN_EXPIRE_SECONDS=21600`); authorization code 60 s. **Refresh tokens are off by default**, enforced in `MCPOAuth2Validator` (`save_bearer_token` drops them, `validate_refresh_token` refuses them) because no DOT setting does it: DOT reads `REFRESH_TOKEN_EXPIRE_SECONDS=0` as "no age limit". `MCP_SQL["REFRESH_TOKEN_MAX_AGE_SECONDS"]` turns them on with a hard cap from the consent, recorded per chain in `MCPRefreshTokenFamily`; a chain without a record is refused, a refresh by a user who is inactive or no longer entitled to the scope is refused and revokes the chain, and an access token's lifetime is cut to what is left of the cap. Boot then requires `REFRESH_TOKEN_REUSE_PROTECTION=True` and a zero grace period, and every refresh rotates. See `docs/oauth.md` → "Refresh tokens (opt-in)".
- **Bearer tokens in the `Authorization` header only**: `MCPOAuth2Authentication.authenticate` returns before calling DOT when the header is absent, on `/mcp/sql/` and every tool surface. DOT alone would accept `?access_token=`.
- **URLs**: only `/o/authorize/`, `/o/token/`, `/o/revoke_token/`, and `/o/register` are exposed (curated subset of DOT's URLs plus our RFC 7591 view). `/o/applications/`, `/o/authorized_tokens/`, `/o/introspect/`, `/o/userinfo/` are deliberately absent — no admin/introspection/userinfo surface is reachable.
- **Issuance gate** at `/o/authorize/` (for `mcp:sql`; a tool surface's scope swaps the profile check for the surface's permission, see "Tool surfaces"): `is_active AND is_mfa_enabled(user) AND resolve_profile(user) binds exactly one profile` (NO_PERM / AMBIGUOUS_PROFILE → `PermissionDenied`). No `is_staff` requirement (up to 0.1.0b5 there was one): the explicit profile assignment is the access gate, so a staff flag would only duplicate it. **Option D session-trust** — no fresh-TOTP timestamp check. The consumer's `SESSION_COOKIE_AGE` forces re-MFA at the boundary naturally; an active session is therefore proof of recent-enough MFA. Revisit if the threat model ever requires re-challenging TOTP at every token issuance.
- **Runtime gate** in `MCPOAuth2Authentication.authenticate` (every MCP request): the same issuance checks PLUS an **opt-in** session-existence check. When `MCP_SQL["SESSION_MODEL"]` is set to a session-with-user model, the gate runs `<model>.objects.filter(user=user, expire_date__gt=now()).exists()` and rejects on miss. When `SESSION_MODEL` is unset (`None`, the in-package default), the gate is skipped — stock `django.contrib.sessions.Session` has no `user` FK, so defaulting to it would crash with `FieldError`; making the gate opt-in is the honest contract. Consumers who DO enable the gate get the runtime half of Option D — without it, a Django session can die (cookie cleared, admin deletes the row, `clearsessions` sweeps an expired row, a restart wipes a cache-only session store) while the OAuth bearer outlives it for up to the token's 6h TTL. With the gate enabled, the consumer's `SESSION_COOKIE_AGE` becomes the *real* upper bound on token usefulness rather than just an issuance-time freshness proxy. Explicit logout still has its own fast path via the `user_logged_out` signal regardless of gate setting (revokes tokens immediately so the next request 401s on missing-token, not on missing-session).
- **Per-request re-validation** in `MCPOAuth2Authentication.authenticate`: same gate, every call. A revoked permission, removed MFA device, or deactivated account invalidates outstanding tokens immediately, without waiting for the 6 h expiry.
- **Logout revocation**: `user_logged_out` deletes the user's MCP-purpose pending codes, refresh-chain records, access tokens and refresh tokens (curated, dynamically-registered and `mcp-sql-cloud.<name>` clients), in that order in one transaction. `save_bearer_token` first locks the code or chain record it mints from (`oauth._lock_token_source`), so a token request in flight either commits before the token deletes or is refused (at PostgreSQL's default READ COMMITTED isolation; stricter levels are not covered). Keep both orders. Not covered: a consent POST in progress during the logout, whose code is written after the deletes (Django ends the session only after `user_logged_out`). A password change does the same (`signals.note_password_change` compares the stored hash before the save), and there such a consent is covered: `save_authorization_code` locks the user's row and refuses when the hash is no longer the one the request signed in with (`oauth._password_unchanged`). Both find the user's row with `models.user_key_if_passwords`: a project can have a second model of people with passwords, a user model without a password column, or a subclass of it with a key of its own.
- **Cloud clients (opt-in)**: `MCP_SQL["CLOUD_CLIENTS"]` (empty default → off) admits operator-blessed cloud-brokered clients (Claude.ai web/desktop/mobile/Cowork, ChatGPT/Codex-cloud) that vault the token in the provider's cloud behind an `https` callback. Each entry provisions one curated `Application` (`mcp-sql-cloud.<name>`, public/PKCE, no secret, `skip_authorization=False`) via the `post_migrate` receiver `provision_mcp_cloud_clients` (mirrors `provision_mcp_profiles`; create/update only — never deletes, recognition is what gates). Redirect matching is per-entry `"exact"` (DOT stock) or `"prefix"` (one override). Cloud users re-consent every 6 h like everyone else, unless refresh tokens are on. CIMD (Client ID Metadata Documents) is deferred — see `docs/oauth.md` → "Roadmap". Full onboarding + the `SESSION_MODEL` recommendation: `docs/oauth.md` → "Cloud clients".
- **Validator class**: `validation._validate_oauth_validator` refuses to boot unless `OAUTH2_PROVIDER["OAUTH2_VALIDATOR_CLASS"]` is `MCPOAuth2Validator` or a subclass. DOT falls back to its stock validator without a word, and then none of the rules here apply.
- **Token storage**: hashes only. `validation._validate_token_storage` refuses to boot unless `OAUTH2_PROVIDER["COMPLIANT_BCP_RFC9700_TOKEN_STORAGE"]` is exactly `True` (hence the DOT 3.4.1 dependency floor: 3.4.0 has the setting but ignored it for its own client-registration tokens). DOT then leaves the `token` column of issued access and refresh tokens blank and looks them up by `token_checksum` (SHA-256), so look up a token row by checksum, never by `token`. Upgrade steps and limits: `docs/oauth.md` → "Token storage".
- **Audience binding**: implicit. DOT checks an RFC 8707 audience only on a token whose client sent `resource`, and the package does not require one; what binds every token is the single `mcp:sql` scope plus the auth class being mounted only on `/mcp/sql/`.

## Tool surfaces

`/mcp/sql/` is closed: its three read-only tools are pinned by
`test_mcp_endpoint.py` (`test_three_tools_registered`,
`test_tools_are_annotated_read_only`) and nothing can be added to it. A
consumer whose agents need a tool that does something else — compute a
value through another service, write a record — declares a **tool
surface** (`MCP_SQL["TOOL_SURFACES"]`, none by default): a separate MCP
endpoint with its own scope, permission, route and discovery document,
served by the same authorization server, gates, audit table and transport.
The read-only SQL context and an acting tool then never share a token or an
MCP connection.

### Isolation, layer by layer

- **Scope.** One MCP scope per token: `MCPOAuth2Validator.validate_scopes`
  admits exactly `{MCP_SQL["SCOPE"]}` or exactly one surface's `{SCOPE}`.
  `/mcp/sql/` requires exactly `mcp:sql`, a surface's transport exactly its
  own scope (`SurfaceOAuth2Authentication._required_scope`); a token
  presented anywhere else — or carrying a second scope, which only a token
  minted outside the OAuth flow can — is a `bad_scope` denial with its
  `MCPAuthRejectionLog` row. Each endpoint's 401 challenge names its scope
  (RFC 6750 `scope=`), so a client never builds its request from the
  authorization server's `scopes_supported`, which lists them all.
- **Permission.** A surface is granted by explicit assignment of its own
  permission (`PERMISSION_CODENAME`, normally via `GROUP_NAME`; both
  provisioned by the `provision_mcp_tool_surfaces` `post_migrate` receiver on
  the `mcpquerylog` content type), read by `MCPSQLSettings.holds_surface`
  with the same superuser-blind assignment query `resolve_profile` uses.
  Surfaces are independent of profiles and of each other — a user may hold
  a surface and no SQL profile — so there is no ambiguity rule. Adding a
  user to a surface group pages like a profile grant (`ERROR`, "GAINED MCP
  tool surface access"); surface groups never count toward profile
  ambiguity.
- **Issuance.** `/o/authorize/` gates on the REQUESTED scope
  (`views/oauth_authorize._requested_scopes`: the consent POST's `scope`
  field, else the GET's, else the scopes backend's defaults; a repeated
  `scope` is a 403): an active account and MFA as for SQL, then the
  surface's permission in place of a profile; the consent page shows the
  surface's `RESOURCE_NAME`. Backstop: `MCPOAuth2Validator`'s
  `save_authorization_code` — the one place every code is created —
  refuses to store a code whose user is not entitled to its scope
  (`MCPSQLSettings.entitled_to_scopes`), answering `access_denied`; so a
  scope that differs from what the view gate read (a tampered consent form,
  a future DOT code path) is never minted.
- **Per request.** `SurfaceOAuth2Authentication` subclasses
  `MCPOAuth2Authentication` and overrides only the scope, the binding
  (`_bind`: the surface's permission, `NO_PERM` on loss) and the challenge;
  the body cap, the silent bad-token IP block (one `bad_token` budget shared
  by every endpoint), the application, active-account and MFA gates, the
  session gate and the rejection rows are inherited.
- **Discovery.** Each surface serves its own RFC 9728 document at
  `.well-known/oauth-protected-resource/<PATH without the slash>`,
  advertising only its scope; its 401 challenge points there and carries
  RFC 6750's `scope` attribute, so an MCP client asks for the surface's
  scope rather than the authorization server's default. The RFC 8414
  document lists every scope. A client that ignores both gets the default
  (`mcp:sql`): a 403 at consent for a surface-only user, never a token that
  works on the surface.
- **Audience.** As for `/mcp/sql/`, RFC 8707 is not relied on; the scope is
  the binding. Paths are kept disjoint and never nested (boot validation),
  so DOT's URL-prefix audience check of a resource-bound token cannot span
  two endpoints either.
- **Routes** are built from settings when `mcp_sql.urls` is imported
  (`surface_urlpatterns`): a surface added to settings needs a restart.
- **Revocation.** Logout deletes tokens per Application, so a user's
  surface tokens go with their SQL tokens; a revoked permission denies the
  next request.

### Registration API

`TOOLS` names `register(server, ctx)`, called once per request with a
`surfaces.SurfaceServer` and the authenticated `surfaces.SurfaceContext`
(user, surface, token id, client IP); the tools close over `ctx`, as the SQL
tools close over the user. `SurfaceServer` exposes `tool(...)` and nothing
else — the per-request `FastMCP` is never handed to the consumer, so no tool
can skip the checks below:

- `title`, `read_only`, `destructive`, `idempotent`, `open_world` are
  mandatory keyword arguments, the four hints real bools, and
  `read_only=True, destructive=True` is refused. They become the tool's MCP
  `ToolAnnotations`, from which a client decides whether to ask the user
  before calling it — an omitted hint must never default silently.
- The function must be `async def`: the bridge runs every MCP request of the
  worker on ONE shared event loop (`_get_asgi_loop`), so a blocking tool
  would stall all of them. Blocking work and every ORM call go through
  `ctx.run_sync`, the `sync_to_async(..., thread_sensitive=False)` +
  `close_old_connections` shape of the SQL tools (see "MCP transport & tool
  dispatch").
- The name (default: the function's) matches `[A-Za-z][A-Za-z0-9_-]{0,31}`
  — it is stored in `MCPQueryLog.tool` (32 chars) — and is unique.
- Every call that reaches the tool writes one `MCPQueryLog` row BEFORE the
  tool runs: `profile` = the surface name, `tool` = the tool name, `raw_sql`
  = the call's arguments as the tool received them, in JSON
  (`to_jsonable_python`: a pydantic-model argument as its fields; sorted
  keys, NUL and lone surrogates replaced, ≤ 8 KiB), `client_ip` = one valid
  address or NULL (a forwarded list or an IPv6 zone in `REMOTE_ADDR` is not
  stored, and does not refuse the call). Fail-closed, unlike the SQL tools'
  best-effort audit (`_audit_safely`, whose row follows a read-only query
  that already ran): if the insert fails for any reason — a database error
  or a value the driver cannot adapt — the call is refused with a generic
  `ToolError` and the tool does not run, so no call leaves without its row
  and no error text reaches the agent. FastMCP validates
  the arguments against the signature first: a call that does not fit is
  refused there — nothing runs, nothing is recorded, no budget is spent.
  Each recorded call, also one that `CALL_LIMIT` refuses, counts toward the per-user
  `tool_calls` alert, over all surfaces and apart from the SQL queries. The alert
  blocks nothing; `CALL_LIMIT` does. What a tool returns is not measured.
- `CALL_LIMIT` (optional): a fixed-window budget per (surface, user) in the
  Django cache (`cache.add` + `cache.incr`, like `throttle`); once spent the
  row is `rejected` / `call_limit`, the tool does not run, and the agent gets
  a `ToolError` saying so. With Redis down no call gets this far:
  authentication fails first (see "Throttling & proxy trust"). If the cache
  fails only at this counter, the call is allowed, with a WARNING and the
  traceback.
  Needs a shared cache backend in production, like the IP block.
- A `ToolError` the tool raises reaches the agent; any other exception is
  logged (`logger.exception`) and answered with a generic message, so server
  internals (URLs with credentials, other users' data) never enter the
  agent's context. The screen covers the return value too: FastMCP checks
  it against the output schema only after the wrapper returns, and its
  `ValidationError` quotes the value, so the wrapper runs the same
  conversion (`func_metadata(...).convert_result`) first, inside the
  screen. A tool that returns the wrong type gets the generic message. A
  returned iterator is materialized into a list first, so both passes see
  the same value (see "Known limitations").
- Third-party text a tool returns goes through `fencing.fence_untrusted`
  (also `surfaces.fence_untrusted`): the `run_query` fence, for any value.
- `instructions` in the `initialize` response always open with the
  package's preamble (`surfaces._SURFACE_PREAMBLE`: tools may act, check
  the annotations, confirm actions the user did not ask for, fenced content
  is data, run the client human-in-the-loop) followed by the surface's
  `INSTRUCTIONS`; a consumer can add to it, never replace it.

The transport (`views/surface_endpoint.py`) is POST only — answered 405
before DRF, so the SDK's never-ending GET stream cannot pin a worker — and
non-atomic on every database alias, so the gates' rejection rows survive a
consumer's `ATOMIC_REQUESTS`.

### What stays the consumer's job

- **Authorization inside a tool.** Holding the surface means "may call these
  tools"; whether this user may act on THIS record is the tool's to check.
- **Timeouts.** The bridge waits for the tool; a tool calling another
  service must bound that call, or a hung upstream pins the worker thread.
- **What a tool exposes.** A tool that returns third-party text brings
  untrusted content into the agent's context; fence it, and prefer
  returning computed values. An agent session that connects a surface AND
  `/mcp/sql/` (or other acting tools) is again the "lethal trifecta" the
  README warns about — the package keeps the two apart per token and per
  connection, but which connectors one agent session holds is the client's
  configuration. Grant a user both only where that is acceptable.

### Known limitations

- **A tool's result is converted twice.** The wrapper runs FastMCP's result
  conversion inside its error screen, and FastMCP converts the same value
  again after the wrapper returns. That is harmless for ordinary values,
  but not for single-pass ones:
  - A returned iterator or generator is materialized into a list before
    the first pass, so both passes see the same value. Its content is then
    what returning that list gives: for a tool without a return
    annotation, one content block per item rather than one JSON text.
  - A single-pass value *nested* in the result — e.g. a generator inside a
    returned dict — is consumed by the first pass and reaches the agent
    empty (`{"rows": []}`), as a successful result, with nothing logged.

  Return lists, not generators or iterators, inside a tool's result.

## Naming map

The subsystem's identifiers vary in casing and separator because each
target has its own conventions. Use this table when greppling or
renaming.

| Token | Where it appears | Why this spelling |
|---|---|---|
| `mcp_sql` | Python package, Django app label, settings dict key, GUC namespace (`mcp_sql.app_role`), permission's `content_type__app_label`, migration `app_label` | Python / Django identifier — underscore. |
| `mcp-sql` | OAuth Application `name` and `client_id`, URL host path (`mcp/sql/` not `mcp_sql/`) | OAuth client identifiers and URL slugs follow kebab-case convention. |
| `<slug-of-RESOURCE_NAME>` (e.g. `local-my-app`) | `<name>` arg to `claude mcp add --transport http <name> <URL>` — developer-local identifier in `~/.claude.json` | Reuses the env's RFC 9728 `resource_name` (sourced from `MCP_SQL["RESOURCE_NAME"]`) so a developer connected to multiple envs doesn't conflate them. Local-only; never reaches the server. |
| `mcp_readonly_role` | Postgres role name | Postgres identifier — underscore (quoted via `%I` so case is preserved). |
| `mcp_readonly` | Django DB alias | Python dict key for `DATABASES`; underscore for consistency with Python. |
| `mcp_sql_users` | Django Group name | Django group naming — readable underscore form, mirrors `mcp_sql` app. |
| `use_mcp_session` | Permission codename | Note: no `_sql` suffix. The codename is intentionally short — Django concatenates `<app_label>.<codename>` (`mcp_sql.use_mcp_session`) for the dotted permission string, so a `use_mcp_sql_session` codename would read awkwardly. |
| `mcp:sql` | OAuth scope | OAuth scope convention is `category:resource`; the colon is meaningful. |
| `MCP_SQL` | Settings dict key; env-var prefix (`MCP_SQL_*`) for ops-tunable knobs only (`MCP_SQL_DEFAULT_LIMIT`, `MCP_SQL_HARD_LIMIT`, `MCP_SQL_BYTES_LIMIT`). The security/alerting policy fields (per-profile `ALLOWED_MODELS` inside `PROFILES`, `BAN_SELECT_STAR`, `VOLUME_ALERT_THRESHOLDS`) are committed in `settings/<env>.py`, never env-driven. | Python settings constants — uppercase underscore. |
| `MCPQueryLog`, `MCPOAuth2Authentication`, etc. | Python class names | `MCP` is treated as an initialism (uppercase, no underscore inside). |

## Watch out

The load-bearing invariants and footguns, grouped by layer:

- [DB role, connections & `SET LOCAL`](#db-role-connections--set-local)
- [Parser & executor](#parser--executor)
- [Auth & permission gating](#auth--permission-gating)
- [MCP transport & tool dispatch](#mcp-transport--tool-dispatch)
- [Throttling & proxy trust](#throttling--proxy-trust)
- [OAuth tokens & client identity](#oauth-tokens--client-identity)
- [Curated-view migrations](#curated-view-migrations)

### DB role, connections & `SET LOCAL`

- **Role-level GUCs are inert under `SET ROLE`.** `ALTER ROLE r SET param`
  in `role_setup.sql` only fires when something **logs in** as that role.
  `mcp_readonly_role` is `NOLOGIN` and the executor enters via
  `SET LOCAL ROLE` from the app's login session, so those defaults never apply.
  Every transaction that uses the readonly path **must** explicitly
  `SET LOCAL` each guard. `session.enter_readonly_session(cursor, role=...)` is the
  single helper that does this; do not inline a partial copy. The role-level
  defaults are kept in `role_setup.sql` as defense-in-depth in case the role
  is ever switched to `LOGIN`, not as active enforcement today.
- **The query's transaction is read-only.** The helper also issues
  `SET LOCAL transaction_read_only = on`; `default_transaction_read_only` only
  affects transactions started later. It is the second layer behind the role's
  SELECT-only rights, and the only one that stops a `SECURITY DEFINER` function
  (which runs with its owner's rights, and which every role may call by
  default) from writing to tables. PostgreSQL's read-only mode is about tables
  and sequences: a function can still write to temporary tables that already
  exist, send a `NOTIFY`, act outside the transaction (e.g. through `dblink`)
  and, before PostgreSQL 16, write large objects.
- **`standard_conforming_strings` is set to `on` in the same place**; see
  "The SQL parser".
- **Only `SET LOCAL`, never bare `SET`.** Library-wide invariant: every SQL
  `SET` issued by `mcp_sql` code (runtime read path AND bootstrap script)
  uses `SET LOCAL` inside an explicit transaction. Deployments commonly
  front the readonly alias with **transaction-mode pgbouncer**, which
  pins a backend to a client for the duration of a transaction and
  returns it to the pool on `COMMIT`/`ROLLBACK`. `SET LOCAL` is scoped
  to the transaction GUC stack and is popped by PG's `AtEOXact_GUC` at
  commit/abort — strictly before pgbouncer emits the backend as
  releasable (the protocol gate is `ReadyForQuery 'I'`, which PG only
  sends after the revert). A bare `SET` modifies session scope, is NOT
  popped at commit, and would persist on the reused backend as pgbouncer
  hands it to the next client. The only SQL `SET`s in the library are:
  `session.py` (`SET LOCAL ROLE` + five `SET LOCAL <guc>` lines — the
  runtime read path), and `sql/role_setup.sql` (`SET LOCAL
  mcp_sql.app_role` inside an explicit `BEGIN ... COMMIT` — the
  bootstrap path). The four `ALTER ROLE mcp_readonly_role SET …` lines
  in `role_setup.sql` are *not* session SETs — they write to
  `pg_db_role_setting` and apply only at LOGIN, so the pgbouncer
  contamination model doesn't reach them. When grepping for compliance:
  `grep -nE '\bSET\b'` over the package tree should match nothing
  outside `SET LOCAL` (or `ALTER ROLE ... SET`).
- **The membership grant** lives in `role_setup.sql` and is parametrised
  via the psql variable `app_role`. Callers pass `-v app_role=<role>`:
  the local/test init wrapper (`sql/10_mcp_role.sh`) supplies
  `$POSTGRES_USER`; the DBA passes the matching value by hand on
  stage / prod. Because psql variables are NOT substituted inside
  `DO $$ ... $$` blocks,
  the script wraps the GRANT in an explicit `BEGIN ... COMMIT` and uses
  `SET LOCAL mcp_sql.app_role = :'app_role'` (which psql does substitute
  at the call site); the DO block, running inside that same transaction,
  reads the value via `current_setting('mcp_sql.app_role')` + `EXECUTE
  format('GRANT mcp_readonly_role TO %I', target_role)` for proper
  identifier quoting, and `COMMIT` reverts the LOCAL GUC. `SET LOCAL` (not
  bare `SET`) is the library-wide invariant — see the dedicated "Only `SET
  LOCAL`, never bare `SET`" bullet below for the threat model. The app
  role cannot issue this GRANT itself because membership grants require
  the admin option, which only superuser holds. Forgetting
  `-v app_role=<role>` makes the `SET LOCAL` fail with "unrecognized
  parameter" / "syntax error at or near :" — the role is still created,
  but membership is skipped and the executor's `SET ROLE` will fail later.
  The `EXCEPTION WHEN undefined_object` block raises a NOTICE rather than
  swallowing so a bootstrap-order issue (app role not yet created)
  surfaces in the DBA's output. `mcp_sql_grants --apply` also verifies
  membership via `pg_has_role` upfront.
- **Default DB alias must never serve MCP read queries**: it has
  `ATOMIC_REQUESTS=True` and would join the request transaction. The
  executor calls `connections["mcp_readonly"]` directly and asserts
  `connection.alias == "mcp_readonly"` before issuing the SELECT — a
  misconfigured `DATABASES` that remapped `mcp_readonly` to the default
  alias would raise `ExecutorMisconfiguredError` loudly. The read-path
  guarantee is that `assert`, **not** the router: routers can't intercept
  explicit `using=` / `connections[...]` calls, which is exactly how the
  executor reaches `mcp_readonly`. `db_router.McpSqlRouter` owns only the
  migration side — `allow_migrate` refuses to build schema on `mcp_readonly`
  (a lens onto the DB `default` owns) — and abstains from everything else;
  audit writes reach `default` via Django's fallback, not a router pin.
### Parser & executor

- **Parser-check ordering matters for audit fidelity.** Security-relevant
  reasons fire before ergonomic ones so the audit row names the actual
  problem: SYSTEM_SCHEMA before SELECT_STAR, so
  `SELECT * FROM pg_class` attributes to the catalog. Reorder with care —
  `test_parser.TestCheckOrdering` pins the contract.
- **An unexpected error in the parser is audited, logged and raised.** `run_query`
  records it as `parse_error` with `Unexpected error: …`, logs the traceback at
  ERROR, and raises it: a bug must neither run the query nor pass unnoticed.
- **So is any other error of the driver**, as `execution_error`. psycopg raises
  `ValueError`, not a `DatabaseError`, for a value that Python cannot hold, such as a
  JSON number of 5,000 digits.
- **The audit row stores NUL as `␀` and a lone UTF-16 surrogate as `U+FFFD`**, in
  every text field: PostgreSQL refuses both, and the row would be lost.
- **Row cap is most-restrictive-wins across three sources.** `run_query`'s
  effective row cap is `min(tool_kwarg, sql_LIMIT_N, HARD_LIMIT)`, falling
  back to `DEFAULT_LIMIT` when neither tool kwarg nor SQL LIMIT is set.
  `parser.extract_limit` reads the query's own `LIMIT N`, so that it can exceed
  `DEFAULT_LIMIT` (up to `HARD_LIMIT`); `parser.render_checked` wraps the query with
  `clamped+1`, to see whether there was a row more. The query keeps its own LIMIT
  inside the wrapper, so nothing can raise it.
  `test_executor.TestExecutorLimitClamp` pins each ordering combination.
- **Truncation has two axes, one flag — but row-count truncation only
  fires when the SERVER capped.** Byte truncation (`BYTES_LIMIT`) always
  sets `truncated=True` because it's server-side regardless of caller
  intent. Row-count truncation only sets `truncated=True` when the
  server's cap was the binding constraint — either `DEFAULT_LIMIT`
  (caller supplied no row cap at all) or `HARD_LIMIT` (caller's value
  exceeded the ceiling). If the caller explicitly asked for `LIMIT 3`
  and we returned 3 of N matching rows, `truncated` stays `False`: the
  caller chose their cap, the aggregation hint would be wrong. The LIMIT
  N+1 trick still runs in both cases — we just suppress the flag when
  the caller's intent was honored. `test_executor.TestExecutorLimitClamp`
  pins both directions.
- **First row always lands even if it exceeds `BYTES_LIMIT`, but cut.** Without
  it the agent sees `rows=0, truncated=true` and has no idea what was
  returned. From the limit on, each cell of that row that is not NULL is only
  `…[truncated]`; an aggregate sliced into columns
  (`substr(string_agg(name, ','), 1, 4000), …`) could otherwise return a whole
  table in one row. The marks come on top of `BYTES_LIMIT`, about 30 KB for the
  1,664 columns that PostgreSQL allows, and so do JSON escapes in the one cell
  that is cut in the middle.
- **Non-primitive cell types are coerced to `str()` in the row pipeline.**
  Decimal, datetime, UUID, bytes all become JSON-storable strings before
  they hit `QueryResult.rows`. Byte accounting uses `json.dumps(default=str)`
  to mirror this.
- **Pagination is intentionally absent.** OFFSET and any
  cursor/fetch_next/stream tool would push the agent toward unstable
  pagination. The truncation hint steers toward keyset pagination
  (`WHERE id > <last_seen_id> ORDER BY id LIMIT N`) or aggregation.
  The parser refuses OFFSET, and `FOR UPDATE` / `FOR SHARE` for a clearer audit
  reason than the server's error. `FETCH FIRST n ROWS ONLY` is `LIMIT n`.
- **`limit=0` is a valid "metadata only" request, not a footgun.** The
  executor short-circuits without touching the DB: zero-row `QueryResult`,
  audit row with `decision='allowed'`, `wrapped_sql=''`, `duration_ms=0`,
  `row_count=0`. `limit=-N` is clamped to 0 via `max(0, min(limit, HARD))`.
- **Misconfig vs execution-error audit distinction.** An operator-level
  `ExecutorMisconfiguredError` (alias absent or alias-resolves-wrong) writes an
  audit row with `rejection_reason='misconfigured'`. So does a query refused
  because the role can read more of a column-restricted table than declared.
  Real PG errors use
  `'execution_error'`. The per-user volume tripwire (`observability.py`)
  reads `decision`, `row_count` and `result_bytes`, not `error` text.
- **Hint vocabulary stays Django-free.** `schemas.py` does NOT import
  `session.py` (would pull `grants.py` → Django). The timeout text in
  `HINTS[TIMEOUT]` is hardcoded to `5s` and pinned to the actual GUC value
  by `tests/test_executor.py::TestHintConstants`.
- **Audit append-only is convention, not a trigger.** Revisit
  if abuse appears.
- **`grants_apply` / `grants_check` refuse `mcp_sql.*` whitelist entries.**
  Letting the agent read its own audit trail defeats the audit. The
  refusal is a code-level guard in addition to the migration-level REVOKE.
### Auth & permission gating

- **`MCPOAuth2Authentication` is mounted on `/mcp/sql/` only.** It is
  **never** added to `REST_FRAMEWORK["DEFAULT_AUTHENTICATION_CLASSES"]`.
  A token presented to any other DRF endpoint receives no special
  handling — DRF's default `SessionAuthentication + TokenAuthentication`
  doesn't recognise the `Bearer` prefix and yields anonymous. The
  negative test in
  `tests/test_auth_class.py::TestOAuthTokenIsolationFromGlobalDRF` pins
  this contract against `/api/users/` and `/api/global-search/`, with a
  positive-control assertion on the same token via the MCP auth class.
- **The view self-declares its permission contract.**
  `@permission_classes([IsAuthenticated])` sits directly on
  `mcp_endpoint` so the 401 + RFC 9728 `WWW-Authenticate` response for
  anonymous probes does not depend on the consumer's
  `REST_FRAMEWORK["DEFAULT_PERMISSION_CLASSES"]`. Stock DRF defaults to
  `AllowAny` — without the explicit decorator the anonymous request
  would reach the FastMCP bridge, return 200 with a JSON-RPC error, and
  MCP clients (Claude Code) would never receive the challenge they
  need to bootstrap OAuth. The regression is pinned by
  `tests/test_mcp_endpoint.py::TestStockDRFDefaultsDoNotPiercePackage`.
### MCP transport & tool dispatch

- **The endpoint is non-atomic on every database alias.**
  `mcp_endpoint._non_atomic_requests` is `_EveryAlias()`: inside a
  consumer's `ATOMIC_REQUESTS` transaction, DRF's exception handler
  (`set_rollback`) rolls the request transaction back when it turns an
  `AuthenticationFailed` into the 401 — and with it the gate's
  `MCPAuthRejectionLog` row (up to 0.1.0b6 the denial trail stayed empty for
  every consumer with `ATOMIC_REQUESTS=True`). Nothing else writes on the
  request thread: the tools and the executor run on pool threads in
  autocommit. Pinned by
  `test_mcp_endpoint.py::test_gate_denial_row_survives_atomic_requests`.
- **`run_query` results are fenced; `rows` is a string, not a list.** The
  `run_query` tool passes `asdict(QueryResult)` through
  `fencing.fence_query_result` before returning, so `rows` (and `error`,
  when set) come back as a per-response random-UUID `<untrusted-data-…>`
  string with a sibling `data_handling` instruction — the agent's defence
  against prompt-injection carried in DB content. The random suffix is the
  point: an attacker who controls a cell value cannot guess it to forge a
  closing tag and "break out". Anything consuming the tool result must
  parse the JSON *inside* the fence; do not assume `rows` is still a list.
  `list_tables` / `describe_table` are NOT fenced (their output is package
  metadata, not DB content). Pinned by `tests/test_fencing.py` and the
  closure assertion in `test_mcp_endpoint.py`.
- **The standing security warning lives in `instructions`, not in tool
  results.** `_SERVER_INSTRUCTIONS` is passed to `FastMCP(instructions=...)`
  and returned once in the MCP `initialize` response — out-of-band from any
  row content, before the agent has fetched a single byte of untrusted data.
  That is deliberate: a warning carried in a tool *result* would share the
  channel with the very injected content it warns about (the fence's
  per-response `data_handling` note is the correct *per-result* granularity;
  the connect-time posture is `instructions`). It warns that `run_query`
  content is untrusted AND that the server cannot constrain the agent's
  OTHER tools, recommending the operator run the client human-in-the-loop
  (not blanket auto-accept) — see `docs/oauth.md` "Run the connecting client
  safely". This is **advisory**: a server cannot force a client's UI or
  permission mode. The honest `readOnlyHint=True` annotations may make a
  client auto-approve the three SQL tools themselves — fine, they only read
  whitelisted tables; the residual risk is the agent's other tools, which is
  why the `instructions` warning targets them. Pinned by
  `test_mcp_endpoint.py::TestBuildMcpServer::test_server_advertises_security_instructions`
  and `::test_tools_are_annotated_read_only`.
- **Per-request `FastMCP` instantiation is deliberate.** Tool callables
  close over the authenticated `user` / `token_id` / `client_ip`. A
  module-level `FastMCP` referencing `request.user` would risk
  cross-request bleed-through or thread-local subtlety. The SDK eagerly
  builds Pydantic schemas for the registered tools, so the construction
  cost is single-digit milliseconds — small relative to the executor's
  tx + SELECT, and the alternative (thread-local-juggled shared FastMCP)
  is one refactor away from cross-request leakage.
- **All three tools are `async def`; each dispatches its ORM work via
  `sync_to_async`.** FastMCP dispatches sync tool callables directly inside
  its asyncio event loop (no auto-thread), and every tool now touches the
  ORM: `run_query` opens the readonly cursor + writes an audit row, and
  `list_tables` / `describe_table` write a metadata audit row via
  `executor.audit_tool_call` (tool-attribution audit). A sync ORM call
  from inside the running loop trips Django's `SynchronousOnlyOperation`.
  So each tool is `async def` and dispatches its ORM work via
  `sync_to_async(...)(...)` with **`thread_sensitive=False`** — the audit
  write goes through the unrelated `default` alias and `run_query` opens
  its own `mcp_readonly` connection per call, so there's no per-thread
  connection state to preserve, and the default (`True`) would serialise
  concurrent `/mcp/sql/` requests through one shared executor thread (one
  slow query head-of-line-blocking every other agent). If a future tool
  also hits the ORM, give it the same shape — never silently call sync ORM
  from a sync FastMCP tool. **Each dispatch is wrapped in
  `_close_conns_after`** so the asgiref pool thread runs
  `close_old_connections()` when the call returns: Django's
  request-boundary connection cleanup is wired to `request_started` /
  `request_finished` on the main worker thread and never fires on these
  `thread_sensitive=False` pool threads, so without it a connection opened
  there (the readonly alias, and the `default` alias for the audit write)
  would linger idle for the worker's life, ignoring its `CONN_MAX_AGE`.
  `close_old_connections` (not `close_all`) **respects** `CONN_MAX_AGE` —
  it closes the `CONN_MAX_AGE=0` readonly alias and leaves a consumer's
  pooled `default` alone.
- **DRF pre-reads `request.body` for content negotiation.** By the time
  we hand the WSGI environ to `a2wsgi.ASGIMiddleware`, `wsgi.input` is at
  EOF. `_invoke_wsgi_app` re-seeds `environ["wsgi.input"]` with
  `io.BytesIO(request.body)` before invoking the bridge. Anyone touching
  the MCP view must preserve the re-seed.
- **Two-tier request-body cap.** `/mcp/sql/` is capped at 1 MiB in
  `auth.MCPOAuth2Authentication` — its body carries the agent's SQL, so even
  a large literal `IN (...)` list must fit. The OAuth endpoints
  (`/o/authorize/`, `/o/token/`, `/o/revoke_token/`, `/o/register`) get a
  tighter 64 KiB cap via `decorators.cap_request_body` in `urls.py`;
  `/o/token/` and `/o/register` are anonymous, so the cap closes a
  memory-amplification vector that would otherwise be bounded only by the
  consumer's global `DATA_UPLOAD_MAX_MEMORY_SIZE`. Both are header-only
  checks — sound because Django wraps `wsgi.input` in
  `LimitedStream(CONTENT_LENGTH)`, which truncates an under-declared body to
  its lie, so a request can only get N bytes read by declaring `>= N` (which
  the cap rejects). Tune either knob without touching the other:
  `MCP_REQUEST_BODY_MAX_BYTES` (`auth.py`) and `OAUTH_REQUEST_BODY_MAX_BYTES`
  (`decorators.py`). Note the `/mcp/sql/` cap doubles as the only bound on
  parser *input* size — SQL is parsed in-worker, before the DB
  `statement_timeout` — so it is the knob to revisit if adversarial large
  queries ever warrant a parse-time guard.
- **CSRF is exempt; CORS is default-deny.** Bearer-token auth, not
  session cookies, so CSRF is structurally inapplicable. CORS is not
  added to `CORS_URLS_REGEX`; the endpoint is server-to-server only.
### Throttling & proxy trust

- **Silent IP block on bad-token probing — observability is one log line per trip.**
  `throttle.is_ip_blocked` (called by `MCPOAuth2Authentication`)
  short-circuits with a generic
  401 once an IP exceeds `MCP_SQL["BAD_TOKEN_IP_THRESHOLD"]` (default 100)
  within `BAD_TOKEN_IP_WINDOW_SECONDS` (default 21600 = 6 h). The wire
  response is deliberately indistinguishable from "bad token" / "no auth"
  so a probing attacker on the guessable `/mcp/sql/` URL cannot
  fingerprint the block and gets no `Retry-After` to optimise against.
  The **same primitive and the same threshold/window** also guard
  `/o/register` under the `register` scope (silent inert 201 there — see
  the `views/registration.py` file-map row); the two scopes keep
  independent per-IP keys so a flood on one never depletes the other's
  budget.
  Operator-visible signal at the threshold-crossing moment only: one
  `logger.warning("MCP bad-token silent IP block engaged: ip=… count=…")`
  per IP per window. No admin UI, no per-request log noise. **Operator
  override**: `cache.delete('mcp_sql:bad_token:ip:<ip>')` from a Django
  shell, or wait the 6 h TTL. **Threat-model scope**: single-host probing
  only. A botnet driving fewer-than-threshold probes per IP bypasses the
  block entirely — that pattern is deliberately accepted (the guessable but
  value-free `/mcp/sql/` URL is a low-value target), and there is no global
  per-minute cross-IP counter to feed a dedicated botnet alert, since
  maintaining that counter is not worth it for this target.
  NAT-collateral risk (multiple
  cohort users sharing one egress IP) is acknowledged but not mitigated
  here — the MCP cohort is small (active users with MFA + the perm), so
  the bar to silently block a legitimate user is `THRESHOLD` failed
  probes from the shared egress within the window; if it ever materialises
  raise `BAD_TOKEN_IP_THRESHOLD`. Cache-outage posture: **with Redis down, requests
  fail.** A Redis client raises exceptions of its own, which `throttle` does
  not catch (only Python's `ConnectionError`, and then it lets the request
  through), so a request with a token and a client registration end in a 500
  until Redis is back. A request without a token still gets its 401. Do not
  "fix" this by letting them through: without the cache there is no IP block,
  no `CALL_LIMIT` and no volume alert.

- **Discovery views trust `ALLOWED_HOSTS` + `SECURE_PROXY_SSL_HEADER`.**
  `views/discovery.py` builds absolute URLs from `request.scheme` and
  `request.get_host()`. Two Django-level layers must be sound for the
  metadata + `WWW-Authenticate` URLs to stay honest: `ALLOWED_HOSTS` is
  pinned per env (no wildcards), and `SECURE_PROXY_SSL_HEADER` is set
  whenever a reverse proxy terminates TLS so `request.scheme` reflects
  the real outer scheme. The proxy itself must also strip
  client-supplied `X-Forwarded-*` and emit its own. If any of those
  layers ever loosens — a wildcard `ALLOWED_HOSTS`, a proxy that stops
  rewriting forwarded headers — the absolute URLs become
  attacker-influenceable. The `DEBUG=False` branch of `_issuer()` is the
  structural defense in depth: even if the scheme ever lies, non-dev
  envs advertise `https://` by construction.
- **The per-IP throttle trusts YOUR deployment's IP handling — you must
  harden it.** Both silent blocks (`bad_token` on `/mcp/sql/`, `register`
  on `/o/register`) key on `request.META["REMOTE_ADDR"]`. The package does
  nothing to derive the real client IP — behind a reverse proxy,
  `REMOTE_ADDR` is the proxy's address for every request, collapsing the
  whole cohort onto one counter (one burst locks everyone out). A consumer
  behind a proxy therefore needs a real-IP middleware (e.g. ipware-based)
  that rewrites `REMOTE_ADDR` from `X-Forwarded-For` — **and that value is
  only the genuine client IP if the edge proxy discards client-supplied
  `X-Forwarded-*` headers and emits its own, and nothing can reach the app
  port bypassing the proxy** (for Traefik: `forwardedHeaders.insecure:
  false` with no `trustedIPs`, app port never published past the proxy;
  other proxies have equivalents). If either half is missing, `REMOTE_ADDR`
  becomes attacker-controllable: an attacker can both evade their own block
  (rotate fake IPs) and weaponise it (spoof a victim's IP to lock them
  out). **Keying on the raw TCP peer is NOT the fix** — that's the
  one-counter-for-everyone failure above. If the proxy guarantee weakens,
  pin the real-IP middleware's trust boundary (ipware `proxy_count` /
  trusted-proxy list) instead. The same proxy invariant underpins the
  discovery-views bullet above (`ALLOWED_HOSTS` +
  `SECURE_PROXY_SSL_HEADER`).
### OAuth tokens & client identity

- **Logout revokes the user's MCP tokens** — scoped via
  `Q(application__name=mcp_sql_settings.APPLICATION_NAME) |
  Q(application__name__startswith=mcp_sql_settings.APPLICATION_NAME_PREFIX)`.
  Both shapes are required since the trailing dash on the prefix means a
  plain `startswith` no longer matches the canonical row.
- **Trailing dash on `APPLICATION_NAME_PREFIX` is structural, and the DCR
  suffix shape is checked.** Without the dash `startswith("mcp-sql")` would
  match BOTH the canonical `mcp-sql` row AND every DCR-minted
  `mcp-sql-<token>` row, with no identifier-layer distinction between
  curated and dynamically-registered clients. The trailing dash makes the
  two shapes disjoint: the canonical name is matched by exact equality, the
  prefix matches only DCR-minted ones. `consts.is_mcp_application_name`
  further requires the prefix's suffix to match the DCR token shape (22
  url-safe-base64 chars from `secrets.token_urlsafe(16)`, optionally `.` and a
  name of at most 32 characters), so a hand-crafted
  `mcp-sql-<anything>` Application is **not** recognised as MCP-purpose —
  recognition stays bounded to the canonical name and genuinely DCR-minted
  names. Use the helper for the OR; never inline a `startswith` that drops
  the canonical case. The logout signal intentionally matches a looser set
  at the DB layer (`Q(name=...) | Q(name__startswith=...)` — SQL can't run
  the suffix regex); the asymmetry is safe *by direction* — auth **accepts**
  with the strict check, the signal **revokes** with the loose one, so both
  err toward least privilege.
### Curated-view migrations

- **Curated-view migrations have two mandatory invariants** that any new
  view migration MUST uphold (see the "Curated-view pattern" section
  above for the full recipe):
  1. Forward SQL is `CREATE OR REPLACE VIEW`, not bare `CREATE VIEW`, for
     column-*additive* changes. Deployments with a no-destructive-DB-recovery
     posture mean a half-applied view that already exists on retry would stall
     the deploy until a DBA manually drops it. `CREATE OR REPLACE VIEW` is
     retry-idempotent; reverse is always `DROP VIEW IF EXISTS` (views
     own no data). **To remove or reorder columns, `CREATE OR REPLACE VIEW`
     fails (it may only append) — use `DROP VIEW IF EXISTS <view>;` +
     `CREATE VIEW ...` instead, equally retry-idempotent.**
  2. `RunSQL` carries `state_operations=[migrations.CreateModel(..., managed=False)]`
     registering the unmanaged model. Without it Django's state graph
     doesn't know the model exists, `makemigrations` emits a noisy
     state-only migration on every run, and `check-migrations` (CI gate)
     fails. The CreateModel mirrors the model's fields and
     `options={"managed": False, "db_table": ...}`.
