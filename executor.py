"""MCP read-only SQL executor. `run_query` is the only public entry point;
every code path writes exactly one `MCPQueryLog` row via `_audit_safely`.
See `docs/architecture.md` for the audit-invariant, the
limit-clamp / truncation contract, and the raw-PG-error policy."""

import json
import logging
import re
from collections.abc import Sequence
from time import perf_counter_ns
from typing import TYPE_CHECKING
from typing import NotRequired
from typing import TypedDict
from typing import Unpack

from django.db import DatabaseError
from django.db import OperationalError
from django.db import connections
from django.db import transaction
from django.utils import timezone
from mcp_sql import observability
from mcp_sql.conf import Profile
from mcp_sql.conf import mcp_sql_config
from mcp_sql.conf import mcp_sql_settings
from mcp_sql.grants import GrantsReconcileError
from mcp_sql.grants import declared_columns
from mcp_sql.grants import declared_tables
from mcp_sql.grants import readable_columns
from mcp_sql.grants import restricted_tables
from mcp_sql.grants import tables_open_beyond
from mcp_sql.models import AuditedClient
from mcp_sql.models import MCPQueryLog
from mcp_sql.models import storable_ip
from mcp_sql.models import storable_text
from mcp_sql.parser import NAME_LOOKUP_TYPES
from mcp_sql.parser import ParsedQuery
from mcp_sql.parser import QueryRejectedError
from mcp_sql.parser import extract_limit
from mcp_sql.parser import parse_and_validate
from mcp_sql.parser import render_checked
from mcp_sql.schemas import HINTS
from mcp_sql.schemas import Cell
from mcp_sql.schemas import OutcomeReason
from mcp_sql.schemas import QueryResult
from mcp_sql.session import enter_readonly_session
from mcp_sql.session import validate_session_context

if TYPE_CHECKING:
    import datetime

    from django.contrib.auth.models import AbstractBaseUser
    from django.db.backends.utils import CursorWrapper

logger = logging.getLogger(__name__)

PG_QUERY_CANCELED_SQLSTATE = "57014"
PG_INSUFFICIENT_PRIVILEGE_SQLSTATE = "42501"
PG_UNDEFINED_COLUMN_SQLSTATE = "42703"
# PostgreSQL names a column in these that may not be in the query.
COLUMN_NAMING_ERRORS = {
    "42702": "A column name is ambiguous: qualify it, or join with ON",
    "42803": "A column must be in GROUP BY or in an aggregate function",
}
PER_CELL_BYTE_CAP = 4096
# PostgreSQL quotes the value it could not cast, however long:
# `string_agg(name, ',')::int` returned a whole column, past every limit.
ERROR_BYTE_CAP = 1024
TRUNCATION_MARK = "…[truncated]"


class ExecutorMisconfiguredError(RuntimeError):
    """The mcp_readonly alias is not configured / resolves to the wrong alias.

    Operator error, not a query failure — but a `MCPQueryLog` row is written
    before raising so the daily-volume alert and incident triage have one
    place to look. The row is `decision='rejected'`, `rejection_reason=
    'misconfigured'`, `error=<misconfig reason>`."""


def run_query(  # noqa: C901, PLR0911, PLR0913, PLR0915 — linear audited pipeline by design
    *,
    user: "AbstractBaseUser",
    profile: Profile,
    raw_sql: str,
    limit: int | None = None,
    token_id: str = "",
    client_ip: str | None = None,
    client: AuditedClient | None = None,
) -> QueryResult:
    """Validate, execute, and audit a single read-only SQL query.

    `user` is required (audit FK is `on_delete=PROTECT`); `profile` is the
    bound access tier (its `ALLOWED_MODELS` become the table whitelist, its
    `role` is entered via `SET LOCAL ROLE`, its optional `SESSION_CONTEXT`
    hook sets per-row GUCs, and its name is recorded on the audit row).
    `token_id`, `client_ip`, and `client` (whom the token was issued to) are
    optional. `limit` is clamped to `[DEFAULT_LIMIT, HARD_LIMIT]` from
    `MCP_SQL["LIMITS"]`.
    """
    started_at = timezone.now()
    db_alias = mcp_sql_settings.DB_ALIAS
    if db_alias not in connections.databases:
        msg = f"MCP_READONLY_DATABASE_URL is not configured; {db_alias} alias absent"
        _audit_misconfig(
            user=user,
            profile=profile,
            token_id=token_id,
            raw_sql=raw_sql,
            started_at=started_at,
            client_ip=client_ip,
            client=client,
            error=msg,
        )
        raise ExecutorMisconfiguredError(msg)

    cfg = mcp_sql_config()
    limits = cfg["LIMITS"]
    try:
        parsed = parse_and_validate(
            raw_sql,
            allowed_tables=set(declared_tables(profile).values()),
            ban_select_star=cfg["BAN_SELECT_STAR"],
            table_columns=declared_columns(profile),
        )
        sql_limit = extract_limit(parsed.ast)
    except Exception as exc:  # noqa: BLE001 — audited, then raised if unexpected
        return _reject(
            exc,
            user=user,
            profile=profile,
            token_id=token_id,
            raw_sql=raw_sql,
            started_at=started_at,
            client_ip=client_ip,
            client=client,
        )

    # Effective row cap = min(kwarg, SQL LIMIT, HARD_LIMIT), defaulting
    # to DEFAULT_LIMIT when neither caller-supplied source is set.
    # `limit=0` is the "metadata only" short-circuit; see `docs/architecture.md`
    # "Watch out: limit=0 is a valid metadata-only request".
    explicit_limits = [n for n in (limit, sql_limit) if n is not None]
    min_explicit_limit = (
        min(explicit_limits) if explicit_limits else limits["DEFAULT_LIMIT"]
    )
    effective_limit = max(0, min(min_explicit_limit, limits["HARD_LIMIT"]))
    if effective_limit == 0:
        _audit_safely(
            user=user,
            profile=profile.name,
            token_id=token_id,
            decision=MCPQueryLog.DECISION_ALLOWED,
            rejection_reason="",
            raw_sql=raw_sql,
            normalized_sql=parsed.normalized_sql,
            wrapped_sql="",  # no SQL hit the DB
            started_at=started_at,
            duration_ms=0,
            row_count=0,
            truncated=False,
            result_bytes=0,
            client_ip=client_ip,
            client=client,
        )
        return QueryResult(row_count=0, duration_ms=0)
    try:
        wrapped_sql = render_checked(parsed, effective_limit + 1)
    except Exception as exc:  # noqa: BLE001 — audited, then raised if unexpected
        return _reject(
            exc,
            user=user,
            profile=profile,
            token_id=token_id,
            raw_sql=raw_sql,
            normalized_sql=parsed.normalized_sql,
            started_at=started_at,
            client_ip=client_ip,
            client=client,
        )

    # Defense-in-depth alias assertion: the router pins audit writes back to
    # `default`, but it can't intercept a stale `connections[...]` reference,
    # and a misconfigured DATABASES dict could remap the readonly alias to a
    # writeable connection. The role grants are still the real boundary, but
    # surfacing the wrong alias loudly here beats silently exfiltrating
    # through a connection that lacks the readonly session GUCs.
    if connections[db_alias].alias != db_alias:
        msg = f"connections[{db_alias!r}] resolved to a different alias"
        _audit_misconfig(
            user=user,
            profile=profile,
            token_id=token_id,
            raw_sql=raw_sql,
            started_at=started_at,
            client_ip=client_ip,
            client=client,
            error=msg,
        )
        raise ExecutorMisconfiguredError(msg)

    # Dormant by default: only profiles that wire a SESSION_CONTEXT hook
    # produce GUCs here. The resolved callable is consumer code — ANY
    # exception it raises, and any malformed result it returns (non-Mapping,
    # GUC name outside `mcp_sql.*`), must still produce exactly one audit
    # row (this module's invariant), never escape to the MCP transport as an
    # unaudited 500. The result is validated EAGERLY here, before any DB
    # work, so hook problems can never raise from inside the read
    # transaction — where a broad except would also catch agent-triggerable
    # driver exceptions (psycopg2 typecasters raise bare ValueError from
    # `fetchall` for values PG accepts but Python types don't, e.g.
    # `'24:00'::time`) and misclassify them as misconfiguration.
    try:
        session_ctx = (
            profile.session_context(user, profile) if profile.session_context else None
        )
        if session_ctx is not None:
            validate_session_context(session_ctx)
    except Exception as exc:  # noqa: BLE001 — consumer hook; audit then structure
        error = f"SESSION_CONTEXT hook failure: {exc}"
        return _refuse_misconfigured(
            user=user,
            profile=profile,
            token_id=token_id,
            raw_sql=raw_sql,
            normalized_sql=parsed.normalized_sql,
            wrapped_sql=wrapped_sql,
            started_at=started_at,
            client_ip=client_ip,
            client=client,
            error=error,
            agent_error=error,
        )
    t0 = perf_counter_ns()
    try:
        with (
            transaction.atomic(using=db_alias),
            connections[db_alias].cursor() as cur,
        ):
            enter_readonly_session(cur, role=profile.role, session_context=session_ctx)
            verify_column_rights(cur, profile)
            _refuse_table_types(cur, parsed)
            cur.execute(wrapped_sql)
            raw_rows = cur.fetchall()
            columns = [c.name for c in cur.description] if cur.description else []
        capped_rows, result_bytes, truncated_by_bytes = _cap_rows(
            raw_rows[:effective_limit]
        )
    except QueryRejectedError as exc:
        return _reject(
            exc,
            user=user,
            profile=profile,
            token_id=token_id,
            raw_sql=raw_sql,
            normalized_sql=parsed.normalized_sql,
            started_at=started_at,
            client_ip=client_ip,
            client=client,
        )
    except GrantsReconcileError as exc:
        return _refuse_misconfigured(
            user=user,
            profile=profile,
            token_id=token_id,
            raw_sql=raw_sql,
            normalized_sql=parsed.normalized_sql,
            wrapped_sql=wrapped_sql,
            started_at=started_at,
            client_ip=client_ip,
            client=client,
            error=str(exc),
            # The detail may name a hidden field: not for the agent.
            agent_error=(
                "No query was run: the database does not yet enforce the column "
                "limits declared for this server's tables."
            ),
        )
    # Not only `DatabaseError`: the driver raises others, for example for a value that
    # Python cannot hold, such as a JSON number of 5,000 digits.
    except Exception as exc:
        duration_ms = (perf_counter_ns() - t0) // 1_000_000
        expected = isinstance(exc, DatabaseError)
        reason = _classify_db_error(exc)
        # The first line names what was denied: a table, or say a function.
        denied = str(exc).partition("\n")[0]
        column_denied = pgcode(exc) == PG_INSUFFICIENT_PRIVILEGE_SQLSTATE and any(
            re.search(rf"\b{re.escape(t)}\b", denied)
            for t in restricted_tables(profile)
        )
        agent_error = _cut(_agent_error(exc, profile), ERROR_BYTE_CAP)
        _audit_safely(
            user=user,
            profile=profile.name,
            token_id=token_id,
            decision=MCPQueryLog.DECISION_ALLOWED,
            rejection_reason=reason,
            raw_sql=raw_sql,
            normalized_sql=parsed.normalized_sql,
            wrapped_sql=wrapped_sql,
            started_at=started_at,
            duration_ms=duration_ms,
            # The text can quote values, so it counts as returned data.
            result_bytes=_utf8_len(agent_error),
            client_ip=client_ip,
            client=client,
            error=str(exc) if expected else f"Unexpected error: {exc!r}",
        )
        if not expected:
            logger.exception("MCP query failed unexpectedly")
            raise
        return QueryResult(
            rejection_reason=reason,
            hint=HINTS["column_rights" if column_denied else reason],
            duration_ms=duration_ms,
            error=agent_error,
        )
    duration_ms = (perf_counter_ns() - t0) // 1_000_000

    # `truncated_by_count` fires only when the SERVER cap was binding;
    # see `docs/architecture.md` "Truncation has two axes, one flag" for the
    # rationale (user-set caps don't raise the aggregation hint).
    # When `explicit_limits` is non-empty, `min_explicit_limit` already holds
    # `min(explicit_limits)` (it falls back to DEFAULT_LIMIT only when empty,
    # which the `bool(explicit_limits)` guard excludes here).
    user_constrained = (
        bool(explicit_limits) and min_explicit_limit <= limits["HARD_LIMIT"]
    )
    truncated_by_count = (not user_constrained) and len(raw_rows) > effective_limit
    truncated = truncated_by_count or truncated_by_bytes

    _audit_safely(
        user=user,
        profile=profile.name,
        token_id=token_id,
        decision=MCPQueryLog.DECISION_ALLOWED,
        rejection_reason="",
        raw_sql=raw_sql,
        normalized_sql=parsed.normalized_sql,
        wrapped_sql=wrapped_sql,
        started_at=started_at,
        duration_ms=duration_ms,
        row_count=len(capped_rows),
        truncated=truncated,
        result_bytes=result_bytes,
        client_ip=client_ip,
        client=client,
    )
    return QueryResult(
        columns=columns,
        rows=capped_rows,
        row_count=len(capped_rows),
        truncated=truncated,
        duration_ms=duration_ms,
        hint=HINTS["truncated"] if truncated else "",
    )


def _reject(  # noqa: PLR0913
    exc: Exception,
    *,
    user: "AbstractBaseUser",
    profile: Profile,
    token_id: str,
    raw_sql: str,
    normalized_sql: str = "",
    started_at: "datetime.datetime",
    client_ip: str | None,
    client: AuditedClient | None,
) -> QueryResult:
    """Audit + structure a query the parser refused. Any other error up to there is
    a bug or a settings mistake: logged and audited too, then raised."""
    if isinstance(exc, QueryRejectedError):
        reason, error = exc.reason, exc.detail
    else:
        reason, error = OutcomeReason.PARSE_ERROR, f"Unexpected error: {exc!r}"
        logger.error("MCP query failed before it ran", exc_info=exc)
    _audit_safely(
        user=user,
        profile=profile.name,
        token_id=token_id,
        decision=MCPQueryLog.DECISION_REJECTED,
        rejection_reason=reason,
        raw_sql=raw_sql,
        normalized_sql=normalized_sql,
        started_at=started_at,
        client_ip=client_ip,
        client=client,
        error=error,
    )
    if not isinstance(exc, QueryRejectedError):
        raise exc
    return QueryResult(
        rejection_reason=reason,
        hint=HINTS.get(reason, ""),
        error=_cut(error, ERROR_BYTE_CAP),
    )


def audit_tool_call(  # noqa: PLR0913
    *,
    user: "AbstractBaseUser",
    profile: Profile,
    tool: str,
    token_id: str = "",
    client_ip: str | None = None,
    client: AuditedClient | None = None,
    detail: str = "",
) -> None:
    """Write one `MCPQueryLog` row for a metadata tool call.

    `list_tables` / `describe_table` never touch the readonly executor, so
    they record their usage here directly: `decision='allowed'`, the SQL
    fields empty, `tool` set (a `schemas.ToolName` value), and `detail`
    (e.g. the `describe_table` target) stored in `raw_sql` as the raw
    request representation — the `tool` field disambiguates it from an
    actual SQL string. Routes through `_audit_safely` so a `default`-DB
    blip is logged rather than surfaced to the agent.
    """
    _audit_safely(
        user=user,
        profile=profile.name,
        token_id=token_id,
        decision=MCPQueryLog.DECISION_ALLOWED,
        tool=tool,
        rejection_reason="",
        raw_sql=detail,
        started_at=timezone.now(),
        client_ip=client_ip,
        client=client,
    )


def verify_column_rights(cur: "CursorWrapper", profile: Profile) -> None:
    """Fail closed: raise if the role can read more of a restricted table than
    declared, as when the grants were not applied after a settings change.

    Checks every restricted table of the profile: a function, a view or an
    operator can read a table the query does not name."""
    if not profile.column_rules:
        return
    too_open = tables_open_beyond(cur, profile.role, readable_columns(profile))
    if too_open:
        msg = (
            f"Role {profile.role} can read more columns than declared on "
            f"{', '.join(sorted(too_open.values()))}. Run "
            "`mcp_sql_grants --apply`."
        )
        raise GrantsReconcileError(msg)


def _refuse_table_types(cur: "CursorWrapper", parsed: ParsedQuery) -> None:
    """Refuse a table or view used as a type: `json_populate_record(NULL::t, '{}')`
    lists the columns of any table, whatever the role may read.

    Follows arrays, domains, composite types and ranges. A type that does not exist
    or is out of reach gets the same answer: it does not tell which tables exist."""
    refs = dict.fromkeys(parsed.types, True)
    for ref in parsed.maybe_types:
        refs.setdefault(ref, False)
    if not refs:
        return
    cur.execute(
        """
        WITH RECURSIVE named AS (
            SELECT name, sure, CASE WHEN schema IS NULL OR EXISTS (
                SELECT FROM pg_catalog.pg_namespace
                WHERE nspname = schema::name
                AND pg_catalog.has_schema_privilege(oid, 'USAGE')
            ) THEN pg_catalog.to_regtype(name)::oid END AS id
            FROM unnest(%s::text[], %s::text[], %s::bool[])
                AS u (schema, name, sure)
        ), used AS (
            SELECT name, id FROM named
            -- A call is never a cast to a table or composite type itself: `count(x)`,
            -- with a table `count`.
            WHERE sure OR NOT EXISTS (
                SELECT FROM pg_catalog.pg_type WHERE oid = id AND typrelid <> 0
            )
            UNION
            SELECT used.name, inner_id
            FROM used
            CROSS JOIN LATERAL (
                SELECT unnest(ARRAY[typelem, typbasetype])
                FROM pg_catalog.pg_type WHERE oid = used.id
                UNION ALL
                SELECT rngsubtype FROM pg_catalog.pg_range
                WHERE used.id IN (rngtypid, rngmultitypid)
                UNION ALL
                SELECT atttypid
                FROM pg_catalog.pg_attribute a
                JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
                WHERE c.reltype = used.id AND c.relkind = 'c' AND NOT a.attisdropped
            ) AS inside (inner_id)
        )
        SELECT named.name
        FROM named
        JOIN used USING (name)
        LEFT JOIN pg_catalog.pg_type t ON t.oid = used.id
        LEFT JOIN pg_catalog.pg_class c ON c.oid = t.typrelid
        WHERE (sure AND named.id IS NULL)
        OR c.relkind <> 'c'
        OR (t.typname = ANY(%s) AND t.typnamespace = 'pg_catalog'::regnamespace)
        LIMIT 1
        """,
        [
            [schema for schema, _ in refs],
            [name for _, name in refs],
            list(refs.values()),
            list(NAME_LOOKUP_TYPES),
        ],
    )
    if row := cur.fetchone():
        raise QueryRejectedError(
            OutcomeReason.DISALLOWED_CONSTRUCT,
            f"Type {row[0]} does not exist, or is or contains a table or view: "
            "those cannot be used as a type",
        )


def _refuse_misconfigured(  # noqa: PLR0913
    *,
    user: "AbstractBaseUser",
    profile: Profile,
    token_id: str,
    raw_sql: str,
    normalized_sql: str,
    wrapped_sql: str,
    started_at: "datetime.datetime",
    client_ip: str | None,
    client: AuditedClient | None,
    error: str,
    agent_error: str,
) -> QueryResult:
    """Audit + structure a refusal caused by operator misconfiguration.

    Two callers. A SESSION_CONTEXT hook that raises, returns a non-Mapping, or
    returns a GUC name outside the `mcp_sql.*` namespace (all surfaced by the
    eager `validate_session_context` call in `run_query`, before any DB work).
    And `verify_column_rights`. One audit row + Sentry ERROR, then a
    structured `QueryResult` (closed `MISCONFIGURED` reason) instead of the
    raw exception escaping to the MCP transport unaudited. Unlike the
    pre-parse alias misconfig, parsing and LIMIT-wrapping have already
    succeeded here, so the row carries `normalized_sql` / `wrapped_sql` for
    triage. `error` goes to the log and the audit row, `agent_error` to the
    agent.
    """
    logger.error("MCP executor misconfigured: %s", error)
    _audit_safely(
        user=user,
        profile=profile.name,
        token_id=token_id,
        decision=MCPQueryLog.DECISION_REJECTED,
        rejection_reason=OutcomeReason.MISCONFIGURED,
        raw_sql=raw_sql,
        normalized_sql=normalized_sql,
        wrapped_sql=wrapped_sql,
        started_at=started_at,
        client_ip=client_ip,
        client=client,
        error=error,
    )
    return QueryResult(
        rejection_reason=OutcomeReason.MISCONFIGURED,
        hint=HINTS.get(OutcomeReason.MISCONFIGURED, ""),
        error=_cut(agent_error, ERROR_BYTE_CAP),
    )


def _audit_misconfig(  # noqa: PLR0913
    *,
    user: "AbstractBaseUser",
    profile: Profile,
    token_id: str,
    raw_sql: str,
    started_at: "datetime.datetime",
    client_ip: str | None,
    client: AuditedClient | None,
    error: str,
) -> None:
    """Write a `decision='rejected'` audit row for an operator-error path.

    Misconfiguration of the `mcp_readonly` alias is not a query failure, but
    the "every code path writes one row" invariant lets the daily-volume
    alert and incident triage see the attempt without checking Python logs.
    Also logs at ERROR level so Sentry catches it — the audit row alone
    would not page anyone; misconfig in prod needs to escalate immediately.
    """
    logger.error("MCP executor misconfigured: %s", error)
    _audit_safely(
        user=user,
        profile=profile.name,
        token_id=token_id,
        decision=MCPQueryLog.DECISION_REJECTED,
        rejection_reason=OutcomeReason.MISCONFIGURED,
        raw_sql=raw_sql,
        started_at=started_at,
        client_ip=client_ip,
        client=client,
        error=error,
    )


class AuditFields(TypedDict):
    """Keyword payload for `_audit_safely` — the shape of one
    `MCPQueryLog.objects.create`. The eight required keys are written on
    every code path (allowed or rejected); the rest are filled in as the
    pipeline progresses (parse → execute → cap). Typing `**fields` against
    this `TypedDict` (PEP 692) makes a typo'd field name or wrong value
    type at any call site a static error instead of a runtime
    `create()` failure."""

    user: "AbstractBaseUser"
    profile: str
    token_id: str
    decision: str
    rejection_reason: str
    raw_sql: str
    started_at: "datetime.datetime"
    client_ip: str | None
    client: NotRequired[AuditedClient | None]
    error: NotRequired[str]
    normalized_sql: NotRequired[str]
    wrapped_sql: NotRequired[str]
    duration_ms: NotRequired[int]
    result_bytes: NotRequired[int]
    row_count: NotRequired[int]
    truncated: NotRequired[bool]
    tool: NotRequired[str]


def _audit_safely(**fields: Unpack[AuditFields]) -> None:
    """Best-effort wrapper for every SQL-surface `MCPQueryLog.objects.create`
    call site. (A tool surface's row is written before a tool that may act,
    so it fails closed instead: `surfaces._record_call`.)

    Audit-row writes happen on the `default` alias after the readonly tx
    (or the parser-reject path) has already produced its side effects.
    Letting a transient `default`-DB blip propagate `DatabaseError` out of
    the executor would surface as a 500 to the agent — without writing the
    audit row either way — coupling audit-success to response-success with
    no audit-quality gain.

    So the two stay decoupled. If the audit insert fails, log loud (Sentry
    captures `logger.exception` as an event) and continue. The PG access
    boundary held at the role-grant layer; whether we record the event
    or only log it is a side channel. The audit gap is recoverable
    out-of-band via the Sentry alert.

    No retry: a `default`-DB outage usually lasts longer than any
    reasonable retry budget. The Sentry signal is the actionable channel.

    `error` is cut to `ERROR_BYTE_CAP`: it can quote values, and this table is
    not to hold a copy of the data.
    """
    if "error" in fields:
        fields["error"] = _cut(fields["error"], ERROR_BYTE_CAP)
    storable = {
        name: storable_text(value) if isinstance(value, str) else value
        for name, value in fields.items()
        if name not in ("client", "client_ip")
    }
    if client := fields.get("client"):
        storable["application_name"] = client.name
        storable["client_redirect"] = client.redirect
    try:
        MCPQueryLog.objects.create(
            **storable, client_ip=storable_ip(fields.get("client_ip"))
        )
    except DatabaseError:
        # Pull out the reason so the log message stays grep-friendly even
        # if the full payload is dropped by the structured logging layer.
        reason = fields.get("rejection_reason") or "<allowed>"
        logger.exception(
            "MCP audit row write failed (user pk=%s, reason=%s); response returned "
            "anyway",
            fields["user"].pk,
            reason,
        )
    # Single chokepoint for the per-user volume tripwire: every query —
    # run_query and the metadata tools, allowed and rejected — flows through
    # here once. Counted even without its row: the agent gets the data. Broad
    # guard because the tripwire is non-critical: a bug in it must never turn
    # a query that already ran + audited into a 500.
    try:
        user = fields["user"]
        observability.record_query_volume(
            user_id=user.pk,
            decision=fields["decision"],
            row_count=fields.get("row_count"),
            result_bytes=fields.get("result_bytes"),
            user_label=user.get_username(),
        )
    except Exception:
        logger.exception("MCP volume tripwire failed; query response unaffected")


def pgcode(exc: BaseException) -> str | None:
    """Return PG's SQLSTATE code for a `DatabaseError`, or None.

    Public helper (also imported by `mcp_sql_smoke` and `_classify_db_error`):
    Django populates `exc.pgcode` directly for the common case, but psycopg
    wrappers sometimes nest the SQLSTATE in `exc.__cause__.diag.sqlstate`.
    Falls back through both shapes.
    """
    code: str | None = getattr(exc, "pgcode", None)
    if code:
        return code
    diag = getattr(getattr(exc, "__cause__", None), "diag", None)
    return getattr(diag, "sqlstate", None)


def _agent_error(exc: BaseException, profile: Profile) -> str:
    """The error as the agent gets it, without names that the query did not have: the
    login, a foreign table, a column excluded from a table. The audit row has all."""
    code, diag = pgcode(exc), getattr(exc.__cause__, "diag", None)
    if code is None and isinstance(exc, OperationalError):
        return "The database connection failed"
    if profile.column_rules:
        if code == PG_UNDEFINED_COLUMN_SQLSTATE:  # its hint suggests a column
            return getattr(diag, "message_primary", None) or "No such column"
        if code in COLUMN_NAMING_ERRORS:
            return COLUMN_NAMING_ERRORS[code]
    if diag and (diag.context or diag.internal_query):
        # Both show SQL that is not the agent's; so does `LINE` with the second.
        parts = {
            "": diag.message_primary,
            "DETAIL:  ": diag.message_detail,
            "HINT:  ": diag.message_hint,
        }
        return "\n".join(label + text for label, text in parts.items() if text)
    return str(exc)


def _classify_db_error(exc: BaseException) -> OutcomeReason:
    """Map a Postgres DatabaseError to an OutcomeReason code.

    `statement_timeout` raises SQLSTATE 57014 (query canceled); the
    `EXECUTION_ERROR` bucket covers every other DB-side failure.

    Agent-facing error-text policy: the agent gets PostgreSQL's text, less the
    names `_agent_error` removes, up to `ERROR_BYTE_CAP`. PG includes literal
    data values in its messages for cast / range / constraint errors (e.g.
    `invalid input syntax for type integer: "alice@example.com"`), which
    means the error path can expose values for columns the agent did not
    request in its projection. This is accepted by design:

    - The curated-view pattern is the structural mitigation. Cast errors
      can only reference columns PG can evaluate — i.e. columns in the
      view's projection. Passwords, encrypted credentials, and OAuth
      secrets are excluded from the curated views, so the leak is bounded
      to columns the agent can already SELECT legitimately.
    - The agent's self-correction loop needs PG error text to recognise
      and retry on cast / type errors; sanitising would force it to
      debug blind and degrade the legitimate-use case.
    - The cap bounds what one failed query can carry, and its size goes into
      `MCPQueryLog.result_bytes`, so many of them show up as volume.
    """
    if pgcode(exc) == PG_QUERY_CANCELED_SQLSTATE:
        return OutcomeReason.TIMEOUT
    return OutcomeReason.EXECUTION_ERROR


def _cap_rows(
    rows: Sequence[Sequence[object]],
) -> tuple[list[list[Cell]], int, bool]:
    """Per-cell ≤4 KiB string cap + total ≤BYTES_LIMIT payload cap.

    Returns `(capped_rows, total_bytes, truncated_by_bytes)`. Non-string,
    non-primitive cell types (datetime, Decimal, UUID, bytes) are coerced
    to their `str()` form so `QueryResult.rows` is JSON-storable. Byte
    accounting uses `json.dumps(default=str)` which mirrors that coercion.

    The first row is always kept, so that the agent sees what the query returns. If it
    alone exceeds BYTES_LIMIT, its cells are cut from there on: an aggregate sliced into
    columns could otherwise return a whole table in one row.
    """
    total_cap = mcp_sql_config()["LIMITS"]["BYTES_LIMIT"]
    out: list[list[Cell]] = []
    total = 0
    truncated = False
    for row in rows:
        capped: list[Cell] = [_cap_cell(v) for v in row]
        row_bytes = _sent_bytes(capped)
        if total + row_bytes > total_cap:
            truncated = True
            if out:
                break
            capped = _cut_row(capped, total_cap)
            row_bytes = _sent_bytes(capped)
        out.append(capped)
        total += row_bytes
    return out, total, truncated


def _sent_bytes(value: object) -> int:
    """As `fencing` sends it: ASCII escapes would count `č` as 6 bytes."""
    return len(json.dumps(value, default=str, ensure_ascii=False).encode("utf-8"))


def _cut_row(row: list[Cell], max_bytes: int) -> list[Cell]:
    """`row`, with only the truncation mark in each cell after `max_bytes`.

    The cell at the limit keeps what fits. NULL stays: it is no data, and a mark would
    say that there was some.
    """
    out: list[Cell] = []
    left = max_bytes - len("[]")
    for cell in row:
        fits = cell is None or _sent_bytes(cell) <= left
        out.append(cell if fits else _cut(str(cell), max(left - len('""'), 0)))
        left -= _sent_bytes(out[-1]) + len(", ")
    return out


def _utf8_len(text: str) -> int:
    return len(text.encode("utf-8", "surrogatepass"))


def _cut(text: str, max_bytes: int) -> str:
    """`text`, cut to `max_bytes` of UTF-8 and marked if it is longer."""
    if _utf8_len(text) <= max_bytes:
        return text
    kept = text.encode("utf-8", "surrogatepass")[:max_bytes]
    return kept.decode("utf-8", "ignore") + TRUNCATION_MARK


def _cap_cell(value: object) -> Cell:
    """Truncate per-cell strings to 4 KiB; coerce non-primitives to str()."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    text = value if isinstance(value, str) else str(value)
    return _cut(text, PER_CELL_BYTE_CAP)
