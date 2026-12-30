# Changelog

All notable changes to `django-mcp-sql` are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project adheres to [Semantic Versioning](https://semver.org/).

## 0.3.0 - 2026-12-30

The first release that is not a beta. It closes security holes that 0.2.0b1 and
earlier have, so please upgrade; they are under "Fixed". Until 1.0, a new minor version
may still change the settings or the API. Such changes are listed here with the steps to
take.

### Upgrading from 0.2.0b1

From 0.1.0b6 or earlier, follow "Upgrading from 0.1.0b6" below as well.

1. Update your lock file: `sqlglot` goes, `postgast==0.5.0` and `protobuf>=7.34,<8` come.
2. Check `VOLUME_ALERT_THRESHOLDS`: alerts on returned rows, returned bytes and tool calls
   are on by default, and so is every measure that you leave out. `{"rows": {}}` turns one
   off.
3. If your tables are outside the schema `public`, check how your `db_table` and your
   queries name them: the whitelist matches the schema too.
4. If you override `mcp_sql/authorize.html`, add `{{ client_label }}` and
   `{{ client_destination }}`.
5. If your code uses `ctx.client_redirect` in a surface tool, write `ctx.client.redirect`.
   If it calls `executor.run_query()`, pass `client=AuditedClient(...)` instead of
   `client_redirect=`.
6. If an OAuth client of your own uses the device-code grant at `/o/token/`, give it a
   token URL of its own.
7. Upgrade, run `migrate` (it adds `0015`) and restart every process.
8. Run the two checks under "Fixed" in the Django shell. They look for clients that
   registered an address on another computer, and for failed queries that returned a lot
   of data.

### Added

- **Alerts on returned data, on by default.** `VOLUME_ALERT_THRESHOLDS` has two more
  measures per user, `"rows"` (2,000 an hour, 6,000 a day) and `"bytes"` (128 KiB an hour,
  384 KiB a day). Alert only. If your users read long texts, or your `LIMITS` are higher
  than those in the README, raise them, or a few normal queries will alert. Alerts need
  Redis or Memcached as the cache. 2,000 rows are 20 queries with `LIMIT 100`.
- **An alert on tool-surface calls, on by default**: `"tool_calls"` in the same setting,
  100 an hour and 300 a day per user, over all surfaces. It also counts calls that
  `CALL_LIMIT` refused. Alert only; what a tool returns is not measured.
- **Django 6.1 and Python 3.14 and 3.15 are supported.** Django 6.1 itself needs
  PostgreSQL 15 and Django REST framework 3.18. Django 6.2's
  pre-releases may be installed too, to try them: the tests run on its development
  branch. The final 6.2 will need a later release of this package. Its new password-hash
  iterations will cost each user one reconnect (see "Changed").
- **Audit rows name the OAuth client**: `MCPQueryLog.application_name`, shown and
  searchable in the admin (`MCPAuthRejectionLog` had it already). Migration `0015`; rows
  from before it have NULL. A client that registers itself with a name gets it at the end
  of its id, `mcp-sql-<22 characters>.claude-code`: lower case, letters, digits and `-`, at
  most 32 characters, only when the name is ASCII. **The name is what the client says, not
  proof of who it is**; the part before the `.` identifies the registration, and any
  program can use the id of another. An older version refuses clients with a name: after
  going back to one they must register again, and while old processes still run next to
  new ones, such a client may fail.
- **The consent page shows which client asks and where the access will be sent.** If you
  override `mcp_sql/authorize.html`, add `{{ client_label }}` and
  `{{ client_destination }}` to your template, or your users will not see them.
- The admin usage summary shows returned rows and bytes per user, and has a
  second table for a calendar month. Below them: the alert limits, and how many rows or
  pages of text they are. With tool surfaces, their calls have a column of their own and
  no longer count as allowed or rejected queries there. Queries that failed before this release have no byte count.

### Changed

- **A password change ends the user's MCP access**, as a logout does: tokens, refresh
  tokens and pending codes are deleted, with a `password_changed` row in
  `MCPAuthRejectionLog`. A login that upgrades the stored password hash counts as a change,
  so expect one reconnect per user after you change the hasher or a Django release raises
  its iterations. Not noticed: `QuerySet.update()`, `bulk_update()`, `loaddata` and raw SQL.
  Neither is `set_unusable_password()` for a user whose password is unusable already.
  Saving a user costs one more query, or two when the password changes, unless
  `update_fields` leaves the password out.
- **Breaking, if you call these**: a tool of yours finds the client's redirect in
  `ctx.client.redirect` (it was `ctx.client_redirect`), and `executor.run_query()` takes
  `client=AuditedClient(...)` instead of `client_redirect=`.
- **`/o/token/` refuses the device-code grant**, for every OAuth client in the project. The
  package never offered it; if you use django-oauth-toolkit's device sign-in for clients of
  your own, give them a token URL of their own.
- `/o/register` accepts at most 10 `redirect_uris`, of 1,024 characters in all.
- `VOLUME_ALERT_THRESHOLDS` is optional, and **a measure that you leave out now has its
  default instead of being off**. To turn one off, set it to `{}`: `{"rows": {}}`. An
  empty `VOLUME_ALERT_THRESHOLDS` used to mean no alerts and now means all defaults; for
  no alerts, set all five measures to `{}`. The message says `measure=` where it said
  `decision=`, and has it in the message template: Sentry groups by that, so each measure
  should be an issue of its own.
- A query counts toward the alerts also when its audit row could not be written.
- When the alert counters cannot reach the cache, a query logs one WARNING, not an
  ERROR with a traceback.
- **The parser is now PostgreSQL's own grammar**, through `postgast` (which
  bundles libpg_query), instead of sqlglot. Queries run as written, inside
  `SELECT * FROM (…) AS mcp_sql_query LIMIT n`, no longer rewritten: valid ones
  that sqlglot refused, broke or changed now work. The audit row's
  `normalized_sql` is the query as written, without a final `;`. New requirements:
  `postgast==0.5.0`, one audited version as a supply-chain precaution, and
  `protobuf>=7.34,<8`; Google, gRPC and OpenTelemetry libraries pinned to releases of
  late 2025 may need an upgrade for it. See `docs/architecture.md` "The SQL parser"
  for the reasons and the limits.
- **Breaking: the whitelist matches the schema too.** `other.t` no longer passes
  for a declared `t`, which means `public.t`. If your tables are found in another
  schema through `search_path`, queries must not name that schema.
- `FETCH FIRST n ROWS ONLY` is accepted, as another spelling of `LIMIT n`.
- More than 255 operator characters in a row are refused, also in a comment or string,
  such as a long `-----` line: PostgreSQL's scanner needs minutes for a very long run.
- **A table or view can no longer be used as a type**, not even an allowed one:
  `NULL::t`, `json_populate_record(NULL::t, …)`, nor a type that contains one. Other
  enums, domains, composite types and extension types still can. `regclass`, `regtype`, `regrole` and the like are refused
  too, except `regconfig` and `regdictionary`. The reason is the first entry under
  "Fixed".

### Fixed

- **A self-registered client could add an address on another computer.** `/o/register`
  accepts only addresses on the user's own computer, but took
  `"http://127.0.0.1/cb http://evil.example/"` for one address, and django-oauth-toolkit
  then read it as two. Anyone could register such a client; a user who approved it on the
  consent page would have sent their access there. 0.2.0b1 and earlier are affected. Such
  clients are refused now, those registered before included, and their tokens too
  (`bad_application`). To look for them, in the Django shell:

  ```python
  from mcp_sql.consts import is_mcp_application, is_self_registered_name
  from mcp_sql.models import MCPQueryLog
  from oauth2_provider.models import AccessToken, Application

  bad = [
      app
      for app in Application.objects.filter(name__startswith="mcp-sql-")
      if is_self_registered_name(app.name) and not is_mcp_application(app)
  ]
  [(app.name, app.redirect_uris) for app in bad]
  AccessToken.objects.filter(application__in=bad).values("user_id", "created")
  MCPQueryLog.objects.filter(client_redirect__in=[app.redirect_uris for app in bad])
  ```

  An empty first list means that none is stored. The last query cannot show calls of a
  client whose addresses are longer than 1,024 characters: those left no row (see below).
- **`/o/token/` told anyone whether a user's password is right**, without signing in and
  past your login protection: with `grant_type=password`, a right and a wrong password got
  different answers. No token was issued. 0.2.0b1 and earlier are affected. Every client
  now gets the same answer for both, except password clients of your own, which work as
  before.
- **A client could hide its calls from the audit log** by registering more than 1,024
  characters of addresses: its rows did not fit, and queries ran without one. The text is
  cut now.
- **Audit rows were lost, or the request failed, when `REMOTE_ADDR` was not one address**,
  such as a forwarded list. The row now has an empty `client_ip`.
- A `GET` on `/mcp/sql/` opened a stream that never ended and kept a worker busy. The
  endpoint takes only `POST` now.
- Malformed requests to `/o/authorize/`, `/o/token/`, `/o/revoke_token/` and `/o/register`
  that ended in a 500, most of them possible without signing in, now get a 400: a NUL
  character, a bad `%` escape, text that is not Unicode, a `resource` that cannot be
  parsed, deeply nested JSON, wrong types.
- Only `S256` PKCE is accepted, as the discovery document says. `plain` was accepted too.
- A "prefix" cloud client no longer accepts a backslash in the path of its redirect.
- **A query could list the names of every table, view, column, type and role in the
  database**, with their comments, whatever the whitelist and the grants said. No rows
  or values. 0.2.0b1 and earlier are affected. The types and functions that did it are
  refused now; see "Names are protected too" in `docs/architecture.md`.
- **With `standard_conforming_strings` off on the server, database or role, a
  crafted string literal ran as SQL past every parser check.** Each read
  transaction now sets it to `on`. It is PostgreSQL's default; only installs that
  turned it off were affected.
- Refused now: `system_user` (the login, PostgreSQL 16+), every `crosstab<N>`, and
  denied functions called as `x.name` where `x` has no such column.
- `(x).name` with a denied name stays refused, even for a real column: `x` may be a
  column with text chosen by the query, and the function would get it. Where `x` is
  a table or subquery, write `x.name`.
- With `BAN_SELECT_STAR` on, a table's whole row inside `VALUES` is refused, as in
  `SELECT v.column1 FROM t, LATERAL (VALUES (t)) v`: it returned every column that the
  role may read.
- **PostgreSQL's error text could name a column excluded with `fields` / `exclude`**:
  in the hint for a misspelt column, for a `NATURAL JOIN`, and for `GROUP BY` with
  `BAN_SELECT_STAR` off. The agent no longer gets those names, nor the login when the
  connection fails, nor the remote query of a foreign table, nor the SQL inside a
  function; the audit row does.
- **A failed query could return any amount of data, uncounted.** PostgreSQL quotes the
  value it cannot cast, so `string_agg(name, ',')::int` returned a whole column in the
  error text, past `HARD_LIMIT` and `BYTES_LIMIT`, and left a copy in the audit row. Only
  columns that the role may read. 0.2.0b1 and earlier are affected. PostgreSQL's error
  texts are cut to 1 KiB now, in both places, and their size is in `result_bytes`. Old
  rows are not changed; to look for such queries, in the Django shell:

  ```python
  from django.db.models import Count
  from django.db.models.functions import Length
  from mcp_sql.models import MCPQueryLog

  long_errors = (
      MCPQueryLog.objects.filter(rejection_reason="execution_error")
      .annotate(size=Length("error"))
      .filter(size__gt=2000)
  )
  long_errors.values("user_id").annotate(n=Count("id")).order_by("-n")
  ```

  Those rows still hold the data. After your investigation, cut them; this cannot be
  undone, and their first 1,024 characters stay:

  ```python
  from django.db.models.functions import Left

  long_errors.update(error=Left("error", 1024))
  ```
- **One row could be of any size.** The first row was always returned whole, so an
  aggregate sliced into columns, `substr(string_agg(name, ','), 1, 4000), …`, returned a
  whole column of a table past `HARD_LIMIT` and `BYTES_LIMIT`, with `truncated` false.
  Only columns that the role may read. 0.2.0b1 and earlier are affected; `result_bytes`
  did count it. The first row is now cut at `BYTES_LIMIT`: after that, each cell that is
  not NULL is only `…[truncated]`.
- `result_bytes` and `BYTES_LIMIT` counted a non-ASCII letter as 6 bytes or more. They
  count UTF-8 now, as sent, so such results are cut a little later than before.
- A cell of up to 4,096 characters but more than 4 KiB was marked `…[truncated]` with
  nothing missing. Cells are cut at 4 KiB now.
- An unexpected error in the parser or the driver, such as for a JSON number of 5,000
  digits, now leaves an audit row and an ERROR log entry before it is raised.
- A query containing NUL or a lone UTF-16 surrogate now leaves an audit row.

### Known issues

The three issues that 0.2.0b1 carried over from 0.1.0b6 are fixed. Still open:

- A consent form submitted while the same user is logging out can still leave a
  working authorization code. For a password change this is closed.
- **When Redis is down, MCP requests with a token and client registrations end in a
  500.** `docs/architecture.md` used to say that they continue without the IP block.
- With `BAN_SELECT_STAR` on, a query can still return whole rows through the alias of a
  join in parentheses and, on PostgreSQL 18, through `x.max` or `x.min`. It gets only
  columns that the role may read.
- With refresh tokens on: a user removed and added back continues an old sign-in
  if no client tried to refresh it in between. Two refreshes sent at once with
  the same token end that sign-in. If `cleartokens` runs on a schedule, a stolen
  refresh token is only noticed within `REFRESH_TOKEN_EXPIRE_SECONDS`.
- The read-only transaction covers tables and sequences. A function can still
  act outside it (for example through `dblink`), send a `NOTIFY` and, before
  PostgreSQL 16, write large objects.
- Logout and a password change end all access only at PostgreSQL's default READ
  COMMITTED isolation.
- A signed-in user who changes the consent form by hand can get a 500 or, with Cancel, a
  redirect to an address of their choice. It needs their own CSRF token.
- Anonymous requests to `/o/register` and `/o/token/` can make the server hash a client
  secret, which costs about as much as a login attempt.
- What a query can still learn about names is listed in `docs/architecture.md`, "Names are
  protected too".

## 0.2.0b1 - 2026-12-29

### Upgrading from 0.1.0b6

1. In `OAUTH2_PROVIDER`, add `"COMPLIANT_BCP_RFC9700_TOKEN_STORAGE": True` and
   check that `OAUTH2_VALIDATOR_CLASS` is `mcp_sql.oauth.MCPOAuth2Validator` or
   a subclass of it. The app does not start otherwise. The storage setting
   affects every OAuth client in the project, and
   `REFRESH_TOKEN_GRACE_PERIOD_SECONDS` must stay 0 with it.
2. To keep refresh tokens, set `MCP_SQL["REFRESH_TOKEN_MAX_AGE_SECONDS"]` and
   `OAUTH2_PROVIDER["REFRESH_TOKEN_REUSE_PROTECTION"] = True`. They are off
   otherwise.
3. Upgrade, run `migrate` and restart every process: sign-in fails on one still
   running django-oauth-toolkit 3.2 against the migrated database.
4. Delete all stored access and refresh tokens: those issued before the switch
   stay readable in the database, and the access tokens keep working until they
   expire. Users sign in again. The commands are in `docs/oauth.md` → "Token
   storage".
5. Run `mcp_sql_grants` and `mcp_sql_smoke`: both check more than before.

### Changed

- **Breaking: the app refuses to start unless OAuth tokens are stored as
  hashes.** `OAUTH2_PROVIDER["COMPLIANT_BCP_RFC9700_TOKEN_STORAGE"]` must be
  `True`, otherwise startup raises `ImproperlyConfigured` naming the setting.
  django-oauth-toolkit's default stores access and refresh tokens in
  cleartext, usable by anyone who can read its tables.
- The minimum `django-oauth-toolkit` is now 3.4.1 (was 3.2): 3.4.0 added that
  setting but did not apply it to every token it stores. From 3.4 on, a token
  whose client sent a `resource` parameter (RFC 8707) is accepted only at that
  URL, so behind a TLS proxy Django must see the public scheme and host (e.g.
  via `SECURE_PROXY_SSL_HEADER`), or such tokens get a 401.
- **Breaking: refresh tokens are off by default.** They used to be issued and
  accepted with no age limit, although the docs said they were disabled. Now
  none are issued and all existing ones are refused, for every OAuth client in
  the project, so users consent once per `ACCESS_TOKEN_EXPIRE_SECONDS` (6 h).
- **Breaking: the app refuses to start unless
  `OAUTH2_PROVIDER["OAUTH2_VALIDATOR_CLASS"]` is
  `mcp_sql.oauth.MCPOAuth2Validator` or a subclass of it.** The documented setup
  already sets it. Without it django-oauth-toolkit's own validator ran and none
  of this package's OAuth rules applied.
- **The curated `mcp-sql` client now shows the consent page** (migration
  `0014`), like every other client.
- **Breaking:** a model listed twice in one profile's `ALLOWED_MODELS` now stops
  startup with an error naming it. Remove the duplicate before upgrading.
- `describe_table` lists database column names (`owner_id`), not Django field
  names (`owner`), and no longer lists fields inherited from a parent model with
  its own table: a query on the table cannot use those names.
- `mcp_sql_grants` also reports and revokes column-level SELECT grants made by
  hand to a profile's role on an undeclared table, or on a hidden column of a
  restricted one. On a table declared as a whole they add no right and are left
  alone. REVOKE statements are printed before GRANTs.
- `run_query` now applies all parser checks to the exact SQL it sends to
  PostgreSQL, not only to the SQL it received.
- More functions that run SQL text given to them, or read tables the query does
  not name, are on the deny list: `ts_stat`, `ts_rewrite`, `schema_to_xml*`,
  `database_to_xml*`, `crosstab` / `crosstabN` / `crosstab_*`, `connectby` and
  `xpath_table`.
- The deny list also covers a function called on a value in parentheses,
  `(value).name`, which PostgreSQL reads as `name(value)`.
- The `SELECT *` ban also covers built-in functions that return the whole row when
  written `alias.name`, such as `t.to_jsonb`. `alias.pg_*` is refused too.
- A table named with its schema, one read inside a `WITH` query of the same name,
  and one whose quoted name differs only in case are no longer taken for that
  `WITH` query, so the table whitelist applies to them.

### Added

- `MCP_SQL["REFRESH_TOKEN_MAX_AGE_SECONDS"]` (default 0 = off) turns refresh
  tokens on with a hard cap counted from the consent. It requires
  `OAUTH2_PROVIDER["REFRESH_TOKEN_REUSE_PROTECTION"] = True`. Migration `0013`
  adds the table that records each consent. A refresh by a user who is inactive
  or no longer assigned is refused and ends that sign-in. See `docs/oauth.md` →
  "Refresh tokens (opt-in)".
- **Column rights.** An `ALLOWED_MODELS` entry may limit the readable columns
  of its table by Django field name: `("app.Model", {"fields": ["id", "name"]})`.
  Plain entries behave as before.
  - `{"exclude": ["secret"]}` is also accepted but not recommended: a column added
    later becomes readable at the next `--apply`. It is unsafe for tables holding
    sensitive data and used at the operator's own risk.
  - `mcp_sql_grants --apply` issues `GRANT SELECT (col, ...)`, so PostgreSQL
    itself refuses every other column. Drift is reported per column, and a
    whole-table grant on a restricted table is drift.
  - Until the grants step has run, `run_query` refuses every query of a profile
    whose role can still read more of a restricted table than declared
    (`misconfigured`, audited). Run `--apply` in every deploy that changes a rule
    or the fields of a model under `exclude`; the order matters, see "Deploy order"
    in `docs/architecture.md`. `mcp_sql_smoke` runs the same check.
  - `describe_table` lists only the readable columns of a restricted table.
  - See `docs/architecture.md` "Column rights" for what this does not protect
    against.

### Fixed

- `approval_prompt=auto` no longer skips the consent page, nor does
  `OAUTH2_PROVIDER["REQUEST_APPROVAL_PROMPT"] = "auto"`; an Application row set
  to `skip_authorization=True` gets a 403.
- `/mcp/sql/` and tool surfaces accept a token only in the `Authorization`
  header. They also took it from a form body or the URL (`?access_token=…`),
  where it ends up in access logs.
- Logout also deletes the user's refresh tokens and pending authorization
  codes, and a code exchange or refresh in progress at that moment no longer
  leaves a working token behind.
- **MCP queries now run in a read-only transaction.** The package set only
  `default_transaction_read_only`, which affects later transactions, so a
  `SELECT` calling a `SECURITY DEFINER` function that writes could change data
  and commit it. Such a call now fails with "cannot execute … in a read-only
  transaction", as does any function that writes to tables or advances a
  sequence. Large objects are covered from PostgreSQL 16 on. `mcp_sql_smoke`
  used to pass without this; it now checks the read-only transaction and the
  role's write rights on every declared table separately.
- **`MCPAuthRejectionLog` rows of `/mcp/sql/` were lost under
  `ATOMIC_REQUESTS`.** With `ATOMIC_REQUESTS=True` on the alias holding the
  audit tables, every denial of a known user (removed MFA, revoked profile,
  dead session, wrong scope or application, inactive account) was rolled back
  together with the 401. The endpoint is now non-atomic on every alias, like
  the tool surfaces.
- `mcp_sql_grants` sees grants on materialized views: they were granted again on
  every `--apply` and never revoked. It also sees tables that the search path
  finds outside the schema `public`.
- `mcp_sql_grants --apply` is all or nothing: when one profile fails, no
  profile's grants change. Earlier profiles used to stay changed, unreported. It
  also fails, instead of reporting success, when a right is still there after the
  REVOKE, for example because another role granted it.
- A query with an unfinished quote, or one sqlglot fails to read or write back, is
  now a `parse_error` with an audit row instead of an unaudited server error.

### Known issues

Still open from 0.1.0b6, whose notes said they would be fixed in this release:

- **"prefix" cloud-client redirects** accept a backslash in the path, which
  browsers read as `/`, so a redirect can leave the configured path prefix.
  It stays on the configured https host.
- **Some `/mcp/sql/` calls leave no audit row:** a call whose client redirect
  URI is longer than 1024 characters, and a call whose arguments contain a lone
  UTF-16 surrogate (the agent then gets the encoder's error text). Tool surfaces
  are not affected.
- **`/mcp/sql/` needs `REMOTE_ADDR` to be one address.** Under psycopg 3, any
  other value (e.g. a forwarded list) makes every tool call fail with an error,
  with no audit row. Make sure your proxy setup sets `REMOTE_ADDR` to the
  client's address alone. Tool surfaces are not affected.

Also known:

- A consent form submitted while the same user is logging out can still leave a
  working authorization code.
- A password change does not revoke access or refresh tokens. See
  `docs/oauth.md` → "Revoking access".
- With refresh tokens on: a user removed and added back continues an old sign-in
  if no client tried to refresh it in between. Two refreshes sent at once with
  the same token end that sign-in. If `cleartokens` runs on a schedule, a stolen
  refresh token is only noticed within `REFRESH_TOKEN_EXPIRE_SECONDS`.
- The read-only transaction covers tables and sequences. A function can still
  act outside it (for example through `dblink`), send a `NOTIFY` and, before
  PostgreSQL 16, write large objects.
- The logout guarantee assumes PostgreSQL's default READ COMMITTED isolation.

## 0.1.0b6 - 2026-11-09

### Added

- **Opt-in tool surfaces** (`MCP_SQL["TOOL_SURFACES"]`, empty default =
  feature off). A tool surface is a separate MCP endpoint for the consumer's
  OWN tools (e.g. `/mcp/pricing/`), so an agent can call an action tool
  without that tool ever sitting next to `run_query` — `/mcp/sql/` keeps
  exactly its three read-only tools.
  - Each surface has its own `PATH`, OAuth `SCOPE` (also listed in
    `OAUTH2_PROVIDER["SCOPES"]`), `RESOURCE_NAME`, `PERMISSION_CODENAME` /
    `GROUP_NAME` (provisioned at `migrate`, like a profile's; explicit
    assignment only, superuser-blind; independent of SQL profiles) and RFC
    9728 document at `.well-known/oauth-protected-resource/<PATH>`. The 401
    challenge names the surface's scope.
  - One MCP scope per token: `MCPOAuth2Validator.validate_scopes` admits
    exactly `mcp:sql` or exactly one surface's scope, `/o/authorize/` gates on
    the requested scope (the surface's permission instead of a profile), and
    `save_authorization_code` refuses to store a code for a scope its user is
    not entitled to (`access_denied`). Every endpoint refuses another's token
    (`bad_scope`, audited), as does every endpoint a token carrying a second
    scope besides its own.
  - `SurfaceOAuth2Authentication` runs the same per-request gates as
    `/mcp/sql/` (application, scope, active account, MFA, permission,
    session); the transport is POST-only and non-atomic on every alias.
  - Tools are registered by the consumer's `TOOLS` callable,
    `register(server, ctx)`, through `mcp_sql.surfaces.SurfaceServer.tool`:
    the four MCP behaviour annotations are mandatory, tools must be `async`
    (blocking work via `ctx.run_sync`), names fit `MCPQueryLog.tool`. Every
    call that passes FastMCP's argument validation writes one `MCPQueryLog`
    row before the tool runs (`profile` = the surface, `raw_sql` = the JSON
    arguments as the tool received them, pydantic models as their fields),
    outside the SQL query-volume tripwire. The write fails closed: a call
    whose row cannot be written, for any reason, is refused and the tool does
    not run. An optional `CALL_LIMIT` budgets calls per user
    (`rejection_reason="call_limit"`, fail-open on any cache error); an
    unexpected exception, or a return value that does not fit the tool's
    output schema, is logged and answered generically. The
    `initialize` instructions always open with the package's security
    preamble.
  - `fencing.fence_untrusted` fences third-party text in a tool result.
  - Boot validation keeps everything a surface owns disjoint from the SQL
    surface, the profiles and other surfaces (paths never nested).

### Changed

- **`is_staff` is no longer required** — neither at `/o/authorize/` nor per
  request on `/mcp/sql/` (or a tool surface). The explicit profile (or
  surface) assignment is the access grant, so the staff flag only
  duplicated it; an active account, MFA and the assignment remain. An
  inactive account is still refused (401 `"User account is inactive."`); its
  audit rows keep the `inactive_or_non_staff` reason code. Operators who
  relied on the staff flag as a second gate should review their profile
  groups' membership.
- `/mcp/sql/` accepts a token carrying exactly `mcp:sql`: one carrying a
  further scope is refused (`bad_scope`, `"Token carries scopes other than
  mcp:sql."`). Tokens from `/o/token/` always carried exactly `mcp:sql`; only
  a token minted another way (admin, shell) is affected.
- The `/mcp/sql/` 401 challenge names its scope: `WWW-Authenticate: Bearer
  realm="api", resource_metadata="…", scope="mcp:sql"` (RFC 6750), so a
  client requests it rather than every scope the authorization server
  lists.

### Known issues

Fixed in the next release; listed here so operators can plan around them.

- **Refresh tokens are usable.** `OAUTH2_PROVIDER["REFRESH_TOKEN_EXPIRE_SECONDS"]
  = 0`, as the README and `docs/oauth.md` recommend, does not disable them:
  django-oauth-toolkit treats `0` as "no age expiry", so a client can keep
  exchanging its refresh token for new access tokens past the documented
  6-hour cap. Every request still re-checks the account (active, MFA, the
  profile or surface assignment, the opt-in session gate), so revoking any
  of those still cuts the client off.
- **The consent screen can be skipped.** A client that sends
  `approval_prompt=auto` while it holds an unexpired token for the same user
  and scope gets a code without the consent page (django-oauth-toolkit's
  stock behaviour). The curated `mcp-sql` application never shows the page
  (`skip_authorization=True`), and that now includes tool-surface scopes.
- **"prefix" cloud-client redirects** accept a backslash in the path, which
  browsers read as `/`, so a redirect can leave the configured path prefix.
  It stays on the configured https host.
- **Some `/mcp/sql/` calls leave no audit row** (the best-effort SQL audit;
  the tool-surface audit is fail-closed and not affected): a call whose
  client redirect URI is longer than 1024 characters, and a call whose
  arguments contain a lone UTF-16 surrogate (the agent then gets the
  encoder's error text).
- **`/mcp/sql/` needs `REMOTE_ADDR` to be one address.** Under psycopg 3, a
  `REMOTE_ADDR` that is not a single IP address (e.g. a forwarded list a
  real-IP middleware passes through) makes every `/mcp/sql/` tool call fail
  with an error, with no audit row. Make sure your proxy setup sets
  `REMOTE_ADDR` to the client's address alone. Tool surfaces store such an
  address as empty and run the call.

## 0.1.0b5 - 2026-07-01

### Added

- **Opt-in cloud MCP clients** (`MCP_SQL["CLOUD_CLIENTS"]`, empty default =
  feature off / loopback-only). Admits operator-blessed cloud-brokered clients
  (Claude.ai web/desktop/mobile/Cowork, ChatGPT/Codex-cloud) that authenticate
  against a provider-hosted HTTPS callback and vault the token in the provider's
  cloud — **without** relaxing the loopback-only `/o/register` (DCR) endpoint.
  - Each entry yields a derived, stable `client_id` (`mcp-sql-cloud.<name>`,
    logged at `migrate`) to paste into the provider's connector, secret left
    blank. Recognition is settings-gated and fail-closed: removing an entry
    denies its outstanding tokens at the next `/o/authorize/` and `/mcp/sql/`
    request.
  - Provisioning is a `post_migrate` receiver (`provision_mcp_cloud_clients`,
    mirroring `provision_mcp_profiles`): one curated `Application` per entry
    (public/PKCE, no secret, `skip_authorization=False`), create/update only,
    never deleting.
  - Redirect matching is per-entry `"exact"` (Claude — DOT stock matching) or
    `"prefix"` (ChatGPT's per-instance callback — one hardened override:
    https-only, exact host, port-normalised, no userinfo, no traversal,
    segment-anchored prefix).
  - New `client_redirect` audit column on `MCPQueryLog` /
    `MCPAuthRejectionLog` (migration `0012`) records the **issued** redirect URI
    (ground truth), so cloud-client activity stays attributable in the logs.
  - No refresh tokens: the 6-hour re-consent applies to cloud clients too.
  - Operator runbook: `docs/oauth.md` "Cloud clients".

### Changed

- A non-empty `MCP_SQL["CLOUD_CLIENTS"]` now requires `"https"` in
  `OAUTH2_PROVIDER["ALLOWED_REDIRECT_URI_SCHEMES"]`; the app raises
  `ImproperlyConfigured` at startup otherwise (cloud callbacks are https). DOT's
  default already allows https, so this only affects a consumer who narrowed the
  list (e.g. to `["http"]` for loopback DCR). Empty `CLOUD_CLIENTS` (the
  default) is unaffected.
- The MCP transport endpoint is now routed at **both** `/mcp/sql/` (canonical —
  what `reverse()` and the RFC 9728 `resource` advertise) and a slash-less
  `/mcp/sql` alias, so a cloud connector that normalises the trailing slash off
  and POSTs to `/mcp/sql` is served rather than triggering an `APPEND_SLASH`
  500.

## 0.1.0b4 - 2026-06-15

Documentation-only release (no code changes).

### Fixed

- README "Installation" `MCP_SQL` block used the pre-`PROFILES` flat
  `ALLOWED_MODELS` shape, which fails startup validation
  (`ImproperlyConfigured`). It now uses the required `PROFILES` shape. A new
  test (`tests/test_docs_config.py`) runs every paste-ready `MCP_SQL` block in
  the docs through `validate_mcp_sql_settings`, so the install snippet can't
  drift from the validator again.
- The OAuth and role-setup runbooks described the pre-`PROFILES`
  authorization model (`has_perm("mcp_sql.use_mcp_session")`, flat
  `ALLOWED_MODELS`); they now match the code's `resolve_profile` /
  per-profile-whitelist behaviour, with corrected auth-error strings and
  logout token-scope. MFA (`MFA_CHECKER`) and the runtime session-existence
  gate (`SESSION_MODEL`) are now documented as opt-in rather than default.

### Added

- README "How it compares" section positioning the package against hosted
  natural-language→SQL services and reference/platform MCP servers, plus a
  one-line summary callout near the top.

### Changed

- Removed internal build-phase ("Phase N") references from the shipped docs;
  added a "Roadmap / known gaps" section instead. Reorganized the
  architecture doc (curated-view pattern ahead of the OAuth surface; the
  "Watch out" invariants grouped under per-layer subheadings with a mini-TOC).

## 0.1.0b3 - 2026-06-12

### Added

- `Documentation` entry in `[project.urls]` (pointing at the repo's `docs/`
  tree). Django Packages reads a package's documentation link from PyPI
  `project_urls` (keys `Documentation`/`Docs`/`docs`/`documentation`); without
  this key the grid listing showed no documentation despite the docs shipping
  in the wheel.

## 0.1.0b2 - unreleased

### Added

- The MCP tools now advertise output schemas: `run_query` and
  `describe_table` declare `TypedDict` return types (`FencedQueryResult`,
  `TableDescription | ToolError`), which the MCP SDK turns into each tool's
  output schema — so a connecting client sees the result shape, including
  that `run_query`'s `rows` is a fenced JSON string rather than a row matrix.
- A stricter type-check gate: the high-signal subset of mypy strict
  (`warn_unused_ignores`, `warn_redundant_casts`, `warn_return_any`,
  `disallow_any_generics`, `disallow_incomplete_defs`) is now enabled, with
  the package annotated to satisfy it (full `disallow_untyped_defs` stays
  off). A consumer's type checker now reads more precise inline types — e.g.
  `QueryResult.rows` is `list[list[Cell]]`, the cursor surface is a
  `SQLCursor` protocol, and audit kwargs are a `TypedDict` — instead of
  `object`/`Any`.

### Changed

- New runtime dependency `typing-extensions>=4.12` (already present
  transitively via pydantic): the MCP tool-output `TypedDict`s must be the
  `typing_extensions` variant for pydantic to build their schemas on
  Python < 3.12.

## 0.1.0b1 - unreleased

### Added

- Django 4.2 LTS and Django 6.0 support, alongside the existing 5.2 LTS line
  (`Framework :: Django` 4.2/5.2/6.0). No source changes were needed — the
  package uses no Django-version-specific APIs.
- CI expanded to a ragged Django × Python matrix (4.2, 5.2, 6.0 against their
  respective supported interpreters), plus a pinned leg verifying the package
  on DRF 3.14 + Django 4.2 — i.e. drop-in into an app that already pins an
  older DRF.
- `py.typed` marker (PEP 561): the package now ships its inline type
  annotations, so a consumer's type checker reads `mcp_sql`'s types instead
  of treating it as untyped. A `typecheck` extra (`mypy` + `django-stubs` +
  `djangorestframework-stubs`), a `[tool.mypy]` config, a `make typecheck`
  target, and a CI `typecheck` job keep those annotations honest (the public
  surface is annotated; untyped-def bodies are still checked).

### Changed

- Promoted from alpha to **Beta** (`Development Status :: 4 - Beta`).
- Dependency floor `django>=4.2,<6.1` (was `>=5.2,<6.0`).
- Dependency floor `djangorestframework>=3.14` (was `>=3.15.2`): 3.14 is the
  lowest DRF supported — what a legacy Django 4.2 app already pins — so the
  package drops into such a stack without forcing a DRF upgrade. Support is a
  staircase (5.x needs DRF ≥3.15, 6.0 needs ≥3.17); a greenfield install
  resolves the newest in-range DRF for whatever Django it runs.

## 0.1.0a1 - unreleased

First alpha. The feature set below has been exercised in production as part
of a larger Django CRM; the standalone distribution itself is pre-release.

### Added

- Three MCP tools over Streamable HTTP at `/mcp/sql/`: `list_tables`,
  `describe_table`, `run_query` (single validated SELECT).
- sqlglot-backed AST parser gate: single SELECT-shaped statement, scope-aware
  table whitelist, system-schema and function deny-lists, no
  `SELECT *` (configurable), no writeable CTEs, no OFFSET/FETCH/locking
  reads, no set-returning functions in the projection.
- Read-only executor: dedicated `mcp_readonly` Django DB alias,
  `SET LOCAL ROLE` into a Postgres NOLOGIN role with statement-level guard
  GUCs, most-restrictive-wins row caps with LIMIT N+1 truncation detection,
  per-cell and total byte caps.
- Append-only audit: one `MCPQueryLog` row per `run_query` call (every code
  path) and one `MCPAuthRejectionLog` row per resolved-user auth rejection;
  read-only Django admin browsers plus a per-user usage-summary view.
- OAuth 2.1 surface via django-oauth-toolkit: authorization-code + PKCE
  (S256 only), public client, 6h tokens, no refresh tokens; RFC 7591
  dynamic client registration (loopback-only redirect URIs), RFC 8414 +
  RFC 9728 discovery documents; issuance gate and per-request re-validation
  (active staff + MFA + unambiguous profile + optional session-existence
  check); logout revokes tokens.
- Multi-profile access tiers: N profiles in `MCP_SQL["PROFILES"]`, each its
  own Postgres role, whitelist, Django permission and group;
  explicit-assignment binding (superuser confers nothing); config-derived
  group/permission provisioning via post_migrate; dormant per-profile
  `SESSION_CONTEXT` hook for per-user row scoping recipes.
- Prompt-injection fencing: `run_query` rows/error wrapped in a per-response
  random-UUID `<untrusted-data-…>` fence with a `data_handling` instruction;
  standing security posture delivered via MCP `initialize` instructions.
- Grants tooling: `mcp_sql_grants` (drift check / `--apply`),
  `mcp_sql_role_setup --emit-sql` (N-role bootstrap SQL),
  `mcp_sql_smoke` (session-contract + end-to-end executor smoke),
  `mcp_sql_lint` (column-add review gate); idempotent
  `sql/role_setup.sql` + Docker init wrapper.
- Observability: per-user query-volume tripwires (alert, never block),
  group-add alerts, silent per-IP throttle on bad-token probing and
  anonymous registration.
- Standalone test suite (`tests/settings.py`, stock Django + Postgres) and
  GitHub Actions CI (Python 3.11–3.13 × PostgreSQL 14).
