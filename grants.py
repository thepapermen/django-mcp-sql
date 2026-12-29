"""Reconcile each profile's Postgres role SELECT grants against its `ALLOWED_MODELS`.

Single public entry point: `reconcile_grants(*, strict, apply) -> DriftDiff`.
It loops `MCP_SQL["PROFILES"]`, reconciling each profile's role against
that profile's whitelist independently (per-role drift — never global).

- `strict=True`: preflight failures (role missing, no membership, self-
  referential whitelist, unusable column rule) raise
  `GrantsReconcileError`. Used by the
  `mcp_sql_grants` deploy-pipeline command.
- `strict=False`: env-level preflight failures (role missing,
  no membership) log a WARNING and return an empty `DriftDiff` with
  `skipped_reason` set. Code-level misconfigs (self-referential
  whitelist, unusable column rule) raise regardless. Used by the
  `post_migrate` signal so a
  fresh environment without `role_setup.sql` does not crash `migrate`.
- `apply=True`: also execute the GRANT / REVOKE statements implied by the
  diff. `apply=False` is read-only; the returned `DriftDiff` describes
  what WOULD have been done.

The signal observes (`apply=False`); the deploy command applies
(`apply=True`). Keeping detection and execution behind one flag means
adding "what would change" output to the apply command is a one-line
edit, not a refactor.
"""

import contextlib
import logging
from collections.abc import Collection
from collections.abc import Mapping
from dataclasses import dataclass
from dataclasses import field
from typing import TYPE_CHECKING
from typing import Any

from django.apps import apps
from django.db import connection
from django.db import transaction
from mcp_sql.conf import Profile
from mcp_sql.conf import mcp_sql_settings
from mcp_sql.parser import SYSTEM_SCHEMAS
from mcp_sql.parser import pg_name

if TYPE_CHECKING:
    from django.db.backends.utils import CursorWrapper
    from django.db.models import Field

logger = logging.getLogger(__name__)

PG_MAX_NAME_BYTES = 63


class GrantsReconcileError(Exception):
    """Strict-mode preflight failure (role missing, no membership) or
    code-level misconfiguration (self-referential whitelist, a column rule
    that does not resolve), or a restricted table whose actual rights are not
    the declared ones."""


def _verify_default_alias() -> None:
    """Raise if the implicit `connection` is not the default alias.

    Every grants-pipeline helper uses the implicit `from django.db import
    connection` — i.e. the connection routed by the project's router /
    `using=...` chain at call time. The `mcp_readonly` alias is a
    NOLOGIN read-only path; running grants reconciliation through it
    would either error opaquely (NOLOGIN role can't issue GRANT) or, if
    the alias ever gets remapped in a future settings refactor, silently
    operate against the wrong DB. Defense-in-depth assertion mirrors
    `executor._verify_executor_alias()` for the symmetric case (executor
    must NOT be on `default`, grants must be ON `default`).
    """
    if connection.alias != "default":
        msg = (
            f"grants.py expects the 'default' DB alias, got "
            f"{connection.alias!r}. The grants pipeline must run against "
            "the writeable default alias (mcp_readonly is NOLOGIN read-only)."
        )
        raise GrantsReconcileError(msg)


@dataclass
class ProfileDrift:
    """Per-profile drift between a profile's declared whitelist and the
    SELECT grants on its Postgres role.

    - `granted`, `revoked`: sorted `db_table` names to grant / revoke on
      this profile's role (with `apply=False`) or that were granted /
      revoked (with `apply=True`). A revoke takes the table right and every
      column right with it.
    - `granted_columns`: the same for column rights, `{db_table: columns}`.
      A restricted table that is too open is in `revoked` AND here, with all
      its declared columns: it is closed first, then opened per column.
    - `skipped_reason`: non-empty in lenient mode when this profile's
      env-level preflight failed (`"role_missing"` / `"no_membership"`);
      both action lists are empty and the apply path is a no-op for it.
    """

    granted: list[str] = field(default_factory=list)
    revoked: list[str] = field(default_factory=list)
    granted_columns: dict[str, list[str]] = field(default_factory=dict)
    skipped_reason: str = ""

    @property
    def changed(self) -> bool:
        return bool(self.granted or self.revoked or self.granted_columns)


@dataclass
class DriftDiff:
    """Reconciliation result across every profile, keyed by profile name.

    Aggregate convenience properties (`granted` / `revoked` / `changed` /
    `skipped_reason`) summarise across profiles for the deploy command's
    exit code and the `post_migrate` signal's drift WARNING; `per_profile`
    carries the per-role detail for the command's profile/table matrix.
    """

    per_profile: dict[str, ProfileDrift] = field(default_factory=dict)

    @property
    def granted(self) -> list[str]:
        return sorted(
            {
                t
                for d in self.per_profile.values()
                for t in (*d.granted, *d.granted_columns)
            }
        )

    @property
    def revoked(self) -> list[str]:
        return sorted({t for d in self.per_profile.values() for t in d.revoked})

    @property
    def granted_count(self) -> int:
        """Total GRANTs across profiles — a table two roles both need counts
        twice here, matching the number of statements actually executed
        (unlike `granted`, which dedupes table names for display)."""
        return sum(
            len(d.granted) + len(d.granted_columns) for d in self.per_profile.values()
        )

    @property
    def revoked_count(self) -> int:
        return sum(len(d.revoked) for d in self.per_profile.values())

    @property
    def changed(self) -> bool:
        return any(d.changed for d in self.per_profile.values())

    @property
    def skipped_reason(self) -> str:
        """First profile skip-reason, or '' if every profile was reconciled.

        Informational only — callers must NOT treat a truthy value as "no
        drift anywhere": with N profiles, one skipped profile (role not yet
        created) says nothing about drift on the profiles that DID
        reconcile. Per-profile skips are already logged at WARNING inside
        `reconcile_grants`.
        """
        for d in self.per_profile.values():
            if d.skipped_reason:
                return d.skipped_reason
        return ""


def declared_tables(profile: Profile) -> dict[str, str]:
    """Resolve a profile's `ALLOWED_MODELS` to `{dotted_path: db_table}`.

    Resolution happens here (runtime) rather than at boot so that an
    optional / not-yet-installed app does not crash startup.
    """
    out: dict[str, str] = {}
    for entry in profile.allowed_models:
        model = apps.get_model(entry)
        out[entry] = model._meta.db_table
    return out


def restricted_tables(profile: Profile) -> set[str]:
    """The `db_table` names whose entry carries a column rule."""
    return {apps.get_model(entry)._meta.db_table for entry in profile.column_rules}


def own_fields(model: Any) -> list[Any]:
    """The fields with a column in the model's OWN table: none inherited from a
    parent with its own table. `concrete_model`: a proxy model has none itself."""
    return list(model._meta.concrete_model._meta.local_concrete_fields)


def declared_columns(profile: Profile) -> dict[str, set[str]]:
    """Every column of the profile's tables, hidden ones too, as
    `{db_table: columns}`."""
    models = [apps.get_model(entry) for entry in profile.allowed_models]
    return {m._meta.db_table: {f.column for f in own_fields(m)} for m in models}


def readable_columns(profile: Profile) -> dict[str, dict[str, "Field[Any, Any]"]]:
    """Resolve the profile's column rules to `{db_table: {column: field}}`,
    restricted tables only.

    Rules name Django fields (`workspace`, not `workspace_id`) with a column in
    the model's OWN table (see `own_fields`). Any other name raises, so a typo
    can never leave a column open.
    """
    tables = declared_tables(profile) if profile.column_rules else {}
    out: dict[str, dict[str, Field[Any, Any]]] = {}
    for entry, rule in profile.column_rules.items():
        table = tables[entry]
        where = f"ALLOWED_MODELS entry {entry!r} of profile {profile.name!r}"
        if list(tables.values()).count(table) > 1:
            msg = (
                f"{where} restricts the columns of table {table!r}, which another "
                "entry of the profile also exposes. Keep one entry per table."
            )
            raise GrantsReconcileError(msg)
        if '"' in table:
            msg = (
                f"{where}: the columns of table {table!r} cannot be restricted, "
                "because its name contains a double quote. Remove the column rule, "
                "or use a `db_table` without one."
            )
            raise GrantsReconcileError(msg)
        if len(table.encode()) > PG_MAX_NAME_BYTES:
            msg = (
                f"{where}: table name {table!r} is longer than PostgreSQL's "
                f"{PG_MAX_NAME_BYTES} bytes. PostgreSQL cuts it, so the table's "
                "rights cannot be checked by this name. Shorten `db_table`."
            )
            raise GrantsReconcileError(msg)
        own = {f.name: f for f in own_fields(apps.get_model(entry))}
        ((option, names),) = rule.items()
        unknown = sorted(set(names) - own.keys())
        if unknown:
            msg = (
                f"{where}: {option!r} names {unknown!r}, not a field with a column "
                f"in table {table!r}. Its fields: {', '.join(sorted(own))}."
            )
            raise GrantsReconcileError(msg)
        kept = names if option == "fields" else own.keys() - set(names)
        if not kept:
            msg = f"{where}: 'exclude' leaves no readable column."
            raise GrantsReconcileError(msg)
        out[table] = {pg_name(f.column): f for n, f in own.items() if n in kept}
    return out


def granted_tables(role: str) -> set[str]:
    """The tables on which `role` currently holds SELECT, of those an
    unqualified name reaches: the ones GRANT and REVOKE act on.

    Not from `information_schema`: it leaves out materialized views."""
    _verify_default_alias()
    with connection.cursor() as cur:
        cur.execute(
            """
            SELECT c.relname
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            CROSS JOIN LATERAL aclexplode(c.relacl) AS acl
            WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
              AND pg_table_is_visible(c.oid)
              AND n.nspname <> ALL(%s)
              AND acl.grantee = (SELECT oid FROM pg_roles WHERE rolname = %s)
              AND acl.privilege_type = 'SELECT'
            """,
            [list(SYSTEM_SCHEMAS), role],
        )
        return {row[0] for row in cur.fetchall()}


def granted_columns(role: str) -> dict[str, set[str]]:
    """`{table: columns}` on which `role` holds a column-level SELECT grant, for
    the same tables as `granted_tables`.

    Not from `information_schema.column_privileges`: it also lists every column
    of a table granted as a whole."""
    _verify_default_alias()
    out: dict[str, set[str]] = {}
    with connection.cursor() as cur:
        cur.execute(
            """
            SELECT c.relname, a.attname
            FROM pg_attribute a
            JOIN pg_class c ON c.oid = a.attrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            CROSS JOIN LATERAL aclexplode(a.attacl) AS acl
            WHERE pg_table_is_visible(c.oid)
              AND n.nspname <> ALL(%s)
              AND NOT a.attisdropped
              AND acl.grantee = (SELECT oid FROM pg_roles WHERE rolname = %s)
              AND acl.privilege_type = 'SELECT'
            """,
            [list(SYSTEM_SCHEMAS), role],
        )
        for table, column in cur.fetchall():
            out.setdefault(table, set()).add(column)
    return out


def tables_open_beyond(
    cur: "CursorWrapper", role: str, readable: Mapping[str, Collection[str]]
) -> dict[str, str]:
    """The tables of `readable` (`{db_table: columns}`) with any OTHER column
    `role` can read, as `{db_table: "schema.table"}`.

    Asks for the role's effective right, so one held through PUBLIC or another
    role counts too. Covers every schema the role can use, since a query may name
    the schema, but not the system ones: the parser refuses them, and everyone
    can read `information_schema.domains`."""
    cur.execute(
        """
        SELECT c.relname, n.nspname, a.attname
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_attribute a ON a.attrelid = c.oid
        WHERE c.relname = ANY(%s)
          AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND n.nspname <> ALL(%s)
          AND a.attnum > 0
          AND NOT a.attisdropped
          AND has_schema_privilege(%s::name, n.oid, 'USAGE')
          AND has_column_privilege(%s::name, c.oid, a.attnum, 'SELECT')
        """,
        [list(readable), list(SYSTEM_SCHEMAS), role, role],
    )
    return {
        table: f"{schema}.{table}"
        for table, schema, column in cur.fetchall()
        if column not in readable[table]
    }


def role_exists(role: str) -> bool:
    _verify_default_alias()
    with connection.cursor() as cur:
        cur.execute(
            "SELECT 1 FROM pg_roles WHERE rolname = %s",
            [role],
        )
        return cur.fetchone() is not None


def has_role_membership(role: str) -> bool:
    """Does the current DB user have MEMBER rights on `role`?

    A required precondition for SET ROLE at executor time. Granted by
    `role_setup.sql` (`GRANT <role> TO <app role>`), which requires
    admin-option and so must be issued by a DBA.
    """
    _verify_default_alias()
    with connection.cursor() as cur:
        cur.execute(
            "SELECT pg_has_role(current_user, %s, 'MEMBER')",
            [role],
        )
        return bool(cur.fetchone()[0])


def self_referential_entries(profile: Profile) -> list[str]:
    """Return the profile's `ALLOWED_MODELS` entries that point at this app.

    Granting SELECT on the MCP audit table to the role that the audit
    table is meant to constrain defeats the audit. The reconciler refuses
    to apply such a whitelist regardless of strict/lenient mode.
    """
    return [
        entry
        for entry in profile.allowed_models
        if entry.lower().startswith("mcp_sql.")
    ]


def _verify_view_parity(profile: Profile) -> None:
    """Raise on column-list drift between unmanaged whitelist models and their views.

    Each curated MCPxxx view has its column list duplicated in three
    places (CREATE_SQL string, migration `state_operations` CreateModel,
    unmanaged `models.py` declaration). Nothing structural keeps the
    three in sync; the failure modes are (a) model field missing from
    the view → `ProgrammingError` on first real query, or (b) view
    column missing from the model → invisible to `apps.get_model`.

    For every declared model whose Django `Meta.managed = False` (the
    curated-view shape), issue `SELECT * FROM <view> LIMIT 0` and compare
    the live column set to `model._meta.fields`. Mismatch raises
    `GrantsReconcileError` listing the diff on both sides. The
    `SELECT * LIMIT 0` also forces PG to evaluate the view's projection
    — so the case where the underlying table changed and the view's
    SELECT is broken raises before the assertion.
    """
    _verify_default_alias()
    mismatches: list[str] = []
    for entry, table in declared_tables(profile).items():
        model = apps.get_model(entry)
        if model._meta.managed:
            # Real Django-managed table; no view parity to check.
            continue
        model_columns = {f.column for f in model._meta.fields}
        with connection.cursor() as cur:
            # `table` comes from `model._meta.db_table` (Django model
            # metadata, not user input). Ruff's S608 false-positives
            # f-string SQL even when the only interpolation is a trusted
            # Django identifier — there is no parameterisable form for
            # the table name in `SELECT * FROM ...`.
            cur.execute(f'SELECT * FROM "{table}" LIMIT 0')  # noqa: S608
            view_columns = {col.name for col in cur.description}
        if model_columns != view_columns:
            mismatches.append(
                f"  {entry} ↔ view {table!r}: "
                f"model-only={sorted(model_columns - view_columns)}, "
                f"view-only={sorted(view_columns - model_columns)}"
            )
    if mismatches:
        msg = (
            "Curated MCPxxx view ↔ unmanaged-model column drift:\n"
            + "\n".join(mismatches)
            + "\nUpdate the CREATE_SQL, the state_operations CreateModel "
            "field list, and the unmanaged model in the owning app so all "
            "three agree."
        )
        raise GrantsReconcileError(msg)


def reconcile_grants(*, strict: bool, apply: bool) -> DriftDiff:
    """Compute drift for every profile; optionally apply.

    See module docstring for the strict/apply matrix. Returns a
    `DriftDiff` whose `per_profile` maps each profile name to its
    `ProfileDrift`. Self-referential whitelist entries, unusable column rules
    and view-parity drift always raise (`GrantsReconcileError`) — those are
    code-level misconfigurations, not env-level state. So does an apply that
    leaves any table's rights other than declared. In strict mode a
    missing role or membership raises; in lenient mode that profile is skipped
    with a WARNING and the others are still reconciled.

    An apply is all or nothing: when one profile fails, no profile is changed.
    """
    _verify_default_alias()
    result = DriftDiff()
    with transaction.atomic() if apply else contextlib.nullcontext():
        for profile in mcp_sql_settings.profiles().values():
            result.per_profile[profile.name] = _reconcile_profile(
                profile, strict=strict, apply=apply
            )
    return result


def _reconcile_profile(profile: Profile, *, strict: bool, apply: bool) -> ProfileDrift:
    """Reconcile one profile's role against its declared whitelist.

    Drift is computed strictly per role — declared-for-this-profile minus
    granted-to-this-profile's-role — so a table shared with another
    profile is never revoked here just because some OTHER profile does not
    declare it.
    """
    bad = self_referential_entries(profile)
    if bad:
        msg = (
            f"Refusing to grant on mcp_sql models for profile {profile.name!r}: "
            f"{bad!r}. Remove these entries from the profile's ALLOWED_MODELS."
        )
        raise GrantsReconcileError(msg)
    # Before the role checks, so that a bad column rule raises even where they
    # skip. Not when an app is not installed: then no rule can be checked yet.
    with contextlib.suppress(LookupError):
        readable_columns(profile)

    if not role_exists(profile.role):
        msg = (
            f"Role {profile.role} (profile {profile.name!r}) does not exist. "
            "Apply the role setup SQL first "
            "(see mcp_sql/docs/role-setup.md)."
        )
        if strict:
            raise GrantsReconcileError(msg)
        logger.warning("MCP grants reconcile skipped: %s", msg)
        return ProfileDrift(skipped_reason="role_missing")

    if not has_role_membership(profile.role):
        msg = (
            f"Current DB user is NOT a member of {profile.role} (profile "
            f"{profile.name!r}). The executor's SET ROLE will fail at runtime. "
            "Apply role_setup as a DBA — see mcp_sql/docs/role-setup.md."
        )
        if strict:
            raise GrantsReconcileError(msg)
        logger.warning("MCP grants reconcile skipped: %s", msg)
        return ProfileDrift(skipped_reason="no_membership")

    # Curated MCPxxx view ↔ unmanaged-model column parity. Runs here
    # rather than as a separate helper because the parity contract is
    # part of "what the MCP read surface exposes", same as grants. The
    # signal path (apply=False) catches drift at every `migrate`; the
    # deploy path (apply=True) catches it before GRANT/REVOKE issues
    # statements against an out-of-sync view.
    _verify_view_parity(profile)

    drift = _role_drift(profile)
    if apply and drift.changed:
        with connection.cursor() as cur:
            for statement in grant_statements(profile.role, drift):
                cur.execute(statement)
            _verify_applied(profile)
    return drift


def _role_drift(profile: Profile) -> ProfileDrift:
    """Compare the profile's declared tables and columns with its role's
    rights as they stand now."""
    role = profile.role
    declared = set(declared_tables(profile).values())
    readable = readable_columns(profile)
    whole_tables = granted_tables(role)
    held_columns = granted_columns(role)
    too_open: set[str] = set()
    if readable:
        with connection.cursor() as cur:
            too_open = tables_open_beyond(cur, role, readable).keys() | (
                whole_tables & readable.keys()
            )
    # A too-open table is revoked first, so nothing on it counts as held.
    missing = {
        table: sorted(
            wanted.keys()
            - (set() if table in too_open else held_columns.get(table, set()))
        )
        for table, wanted in sorted(readable.items())
    }
    return ProfileDrift(
        granted=sorted(declared - readable.keys() - whole_tables),
        revoked=sorted(((whole_tables | held_columns.keys()) - declared) | too_open),
        granted_columns={table: names for table, names in missing.items() if names},
    )


def _quote(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'


def grant_statements(role: str, drift: ProfileDrift) -> list[str]:
    """The statements that remove `drift`, REVOKEs first.

    The order is load-bearing: REVOKE on the table takes its column rights too,
    so the declared columns must be granted after it."""
    revokes = [
        f"REVOKE SELECT ON {_quote(t)} FROM {role};"  # noqa: S608
        for t in drift.revoked
    ]
    # Declared by the consumer's own model, so not escaped: `schema"."table` is a
    # known way to name a table of another schema in Django.
    grants = [f'GRANT SELECT ON "{t}" TO {role};' for t in drift.granted]
    for table, columns in drift.granted_columns.items():
        names = ", ".join(_quote(c) for c in columns)
        grants.append(f"GRANT SELECT ({names}) ON {_quote(table)} TO {role};")
    return revokes + grants


def _verify_applied(profile: Profile) -> None:
    """Raise (rolling the apply back) if any table's rights still differ.

    PostgreSQL only warns when a login may not change a privilege, and REVOKE
    cannot take away what the role holds through PUBLIC or another role."""
    left = _role_drift(profile)
    # A plain table declared as `schema"."table` always shows as drift: its grant
    # is held under the bare table name.
    qualified = {t for t in left.granted if '"."' in t}
    tables = (
        (set(left.granted) - qualified)
        | (set(left.revoked) - {t.rpartition('"."')[2] for t in qualified})
        | set(left.granted_columns)
    )
    if tables:
        msg = (
            f"Rights of role {profile.role} on {', '.join(sorted(tables))} "
            "still differ from ALLOWED_MODELS after GRANT / REVOKE; nothing was "
            "applied. Run as the table owner, and check for rights granted by "
            "another role, held through PUBLIC or another role, or held on "
            "a table of the same name in another schema."
        )
        raise GrantsReconcileError(msg)
