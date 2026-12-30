# ruff: noqa: S608 — every query is built from this module's constants
"""Column rights: `ALLOWED_MODELS` entries with `fields` / `exclude`.

Against a real PostgreSQL and as the real role: PostgreSQL is what enforces
the columns, so most tests plant a row, take the role, and look for the secret
in what comes back. `SealedWidget` is the restricted table; its `secret` field
is the column `Secret Value`.
"""

import io
from unittest.mock import MagicMock

import pytest
from asgiref.sync import async_to_sync
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import DatabaseError
from django.db import connection
from django.db import transaction
from mcp_sql import grants
from mcp_sql.conf import mcp_sql_settings
from mcp_sql.executor import pgcode
from mcp_sql.executor import run_query
from mcp_sql.models import MCPQueryLog
from mcp_sql.schemas import HINTS
from mcp_sql.schemas import OutcomeReason
from mcp_sql.session import enter_readonly_session
from mcp_sql.tests.conftest import MCP_TESTAPP_SECOND_VIEW as VIEW
from mcp_sql.tests.conftest import MCP_TESTAPP_WIDGET as WIDGET
from mcp_sql.tests.factories import UserFactory
from mcp_sql.tests.testapp.models import SealedWidget
from mcp_sql.views.mcp_endpoint import _build_mcp_server

pytestmark = pytest.mark.django_db

ROLE = "mcp_readonly_role"
MODEL = "mcp_sql_testapp.SealedWidget"
TABLE = "mcp_sql_testapp_sealedwidget"
WIDGET_TABLE = "mcp_sql_testapp_widget"
SECRET = "s3cr3t-value"
SECRET_COL = '"Secret Value"'
OPEN = {"widget_ptr_id", "label", "owner_id"}

EXCLUDE = (MODEL, {"exclude": ["secret"]})
FIELDS = (MODEL, {"fields": ["widget_ptr", "label", "owner"]})
ONLY_LABEL = (MODEL, {"fields": ["label"]})


@pytest.fixture
def use(settings):
    """Set the default profile's ALLOWED_MODELS; returns the profile."""

    def _use(*entries):
        base = settings.MCP_SQL
        default = {**base["PROFILES"]["default"], "ALLOWED_MODELS": list(entries)}
        settings.MCP_SQL = {**base, "PROFILES": {"default": default}}
        return mcp_sql_settings.profiles()["default"]

    return _use


@pytest.fixture
def sealed(db):
    return SealedWidget.objects.create(name="n", label="visible", secret=SECRET)


@pytest.fixture
def superuser(db):
    with connection.cursor() as cur:
        cur.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
        if not cur.fetchone()[0]:
            pytest.skip("test DB user is not a superuser; cannot create roles")


def apply() -> grants.DriftDiff:
    return grants.reconcile_grants(strict=True, apply=True)


def execute(sql):
    with connection.cursor() as cur:
        cur.execute(sql)


def as_role(sql, role=ROLE):
    """Run `sql` as `role`, with no parser in front; roll everything back."""
    with transaction.atomic(), connection.cursor() as cur:
        enter_readonly_session(cur, role=role)
        cur.execute(sql)
        rows = cur.fetchall()
        transaction.set_rollback(True)
    return rows


def open_columns(table=TABLE, role=ROLE) -> set[str]:
    with connection.cursor() as cur:
        cur.execute(
            "SELECT attname FROM pg_attribute WHERE attrelid = %s::regclass "
            "AND attnum > 0 AND NOT attisdropped "
            "AND has_column_privilege(%s::name, attrelid, attnum, 'SELECT')",
            [table, role],
        )
        return {row[0] for row in cur.fetchall()}


class TestResolution:
    @pytest.mark.parametrize(
        "entry, columns",
        [
            (EXCLUDE, OPEN),
            (FIELDS, OPEN),
            (ONLY_LABEL, {"label"}),
            (
                (MODEL, {"exclude": ["owner", "label"]}),
                {"widget_ptr_id", "Secret Value"},
            ),
            (("mcp_sql_testapp.WidgetProxy", {"exclude": ["kind"]}), {"id", "name"}),
        ],
    )
    def test_field_names_become_own_table_columns(self, use, entry, columns):
        (resolved,) = grants.readable_columns(use(entry)).values()
        assert set(resolved) == columns

    def test_plain_entry_is_not_restricted(self, use):
        profile = use(WIDGET)
        assert profile.allowed_models == (WIDGET,)
        assert grants.readable_columns(profile) == {}

    @pytest.mark.parametrize("option", ["fields", "exclude"])
    @pytest.mark.parametrize(
        "name",
        [
            pytest.param("secrt", id="typo"),
            pytest.param("owner_id", id="fk-column-not-field"),
            pytest.param("Secret Value", id="db-column-not-field"),
            pytest.param("related", id="many-to-many"),
            pytest.param("name", id="inherited-from-parent-table"),
        ],
    )
    def test_name_without_a_column_stops_the_grants_step(self, use, option, name):
        use((MODEL, {option: ["label", name]}))
        for flags in ([], ["--apply"]):
            with pytest.raises(CommandError) as exc:
                call_command("mcp_sql_grants", *flags, stdout=io.StringIO())
            assert repr([name]) in str(exc.value)
        assert open_columns() == set()

    def test_bad_name_raises_even_where_a_missing_role_is_skipped(self, use, settings):
        use((MODEL, {"exclude": ["secrt"]}))
        settings.MCP_SQL["PROFILES"]["default"]["ROLE"] = "mcp_no_such_role"
        mcp_sql_settings.reload()
        with pytest.raises(grants.GrantsReconcileError, match="secrt"):
            grants.reconcile_grants(strict=False, apply=False)

    def test_table_name_postgres_would_cut_is_refused(self, use, monkeypatch):
        monkeypatch.setattr(SealedWidget._meta, "db_table", "ł" * 32)  # 64 bytes
        with pytest.raises(grants.GrantsReconcileError, match="longer than"):
            grants.readable_columns(use(EXCLUDE))

    def test_table_name_with_a_double_quote_is_refused(self, use, monkeypatch):
        monkeypatch.setattr(SealedWidget._meta, "db_table", f'public"."{TABLE}')
        with pytest.raises(grants.GrantsReconcileError, match="double quote"):
            grants.readable_columns(use(EXCLUDE))

    def test_excluding_every_field_is_refused(self, use):
        profile = use((MODEL, {"exclude": ["widget_ptr", "label", "secret", "owner"]}))
        with pytest.raises(grants.GrantsReconcileError, match="no readable column"):
            grants.readable_columns(profile)

    def test_second_entry_over_a_restricted_table_is_refused(self, use):
        profile = use((WIDGET, {"exclude": ["kind"]}), "mcp_sql_testapp.WidgetProxy")
        with pytest.raises(grants.GrantsReconcileError, match="one entry per table"):
            grants.readable_columns(profile)


class TestReconcile:
    @pytest.mark.parametrize(
        "before, after, columns",
        [
            ([], [EXCLUDE], OPEN),
            ([MODEL], [EXCLUDE], OPEN),  # the trap: whole table to columns
            ([EXCLUDE], [MODEL], {*OPEN, "Secret Value"}),
            ([EXCLUDE], [ONLY_LABEL], {"label"}),
            ([ONLY_LABEL], [EXCLUDE], OPEN),
            ([EXCLUDE], [], set()),
            ([MODEL], [], set()),
        ],
    )
    def test_switch(self, use, before, after, columns):
        use(*before)
        apply()
        use(*after)
        with pytest.raises(CommandError, match="drift"):
            call_command("mcp_sql_grants", stdout=io.StringIO())
        diff = apply()
        assert diff.changed
        assert diff.granted == ([TABLE] if after else [])
        assert open_columns() == columns
        assert not apply().changed
        call_command("mcp_sql_grants", stdout=io.StringIO())  # exits 0

    def test_whole_table_grant_is_not_all_columns_granted(self, use):
        """Equal rights today, but a column added later would be open."""
        every = (MODEL, {"fields": ["widget_ptr", "label", "secret", "owner"]})
        use(MODEL)
        apply()
        use(every)
        assert apply().changed
        assert TABLE not in grants.granted_tables(ROLE)
        assert not apply().changed

    @pytest.mark.parametrize(
        "statement, message",
        [
            (f"GRANT SELECT ON {TABLE} TO {ROLE}", "open beyond"),
            (f"GRANT SELECT ({SECRET_COL}) ON {TABLE} TO {ROLE}", "open beyond"),
            (f"REVOKE SELECT (label) ON {TABLE} FROM {ROLE}", "not granted.*label"),
            (f"GRANT SELECT (name) ON {WIDGET_TABLE} TO {ROLE}", "not declared"),
        ],
    )
    def test_drift_made_by_hand_is_reported_and_repaired(self, use, statement, message):
        use(EXCLUDE)
        apply()
        execute(statement)
        with pytest.raises(CommandError, match=message) as exc:
            call_command("mcp_sql_grants", stdout=io.StringIO())
        assert str(exc.value).count("[default]") == 1
        apply()
        assert open_columns() == OPEN
        assert open_columns(WIDGET_TABLE) == set()

    def test_column_new_to_the_table_stays_closed(self, use):
        use(EXCLUDE)
        apply()
        execute(f"ALTER TABLE {TABLE} ADD COLUMN added text")
        assert open_columns() == OPEN
        assert not apply().changed

    def test_right_that_revoke_cannot_remove_fails_the_apply(self, use):
        """The role reads through PUBLIC, so its own grants do not matter."""
        use(EXCLUDE)
        execute(f"GRANT SELECT ON {TABLE} TO PUBLIC")
        with pytest.raises(CommandError, match="still differ"):
            call_command("mcp_sql_grants", "--apply", stdout=io.StringIO())
        assert grants.granted_columns(ROLE) == {}  # rolled back

    @pytest.mark.parametrize("entry", [MODEL, EXCLUDE], ids=["plain", "restricted"])
    def test_grant_that_does_nothing_fails_the_apply(self, use, superuser, entry):
        """PostgreSQL only warns when the login can read a table but not grant on it."""
        use(entry)
        execute("CREATE ROLE mcp_not_owner NOLOGIN")
        execute(f"GRANT {ROLE} TO mcp_not_owner")
        execute(f"GRANT SELECT ON {TABLE} TO mcp_not_owner")
        execute("SET LOCAL ROLE mcp_not_owner")
        with pytest.raises(grants.GrantsReconcileError, match="still differ"):
            apply()

    def test_right_granted_by_another_role_fails_the_apply(self, use, superuser):
        """Our REVOKE does nothing: only who made a grant can take it back."""
        use(MODEL)
        execute("CREATE ROLE mcp_grantor NOLOGIN")
        execute(f"GRANT SELECT ON {WIDGET_TABLE} TO mcp_grantor WITH GRANT OPTION")
        execute("SET LOCAL ROLE mcp_grantor")
        execute(f"GRANT SELECT ON {WIDGET_TABLE} TO {ROLE}")
        execute("RESET ROLE")
        with pytest.raises(grants.GrantsReconcileError, match=WIDGET_TABLE):
            apply()
        assert open_columns() == set()  # rolled back

    def test_plain_table_named_with_its_schema_is_granted(self, use, monkeypatch):
        """Such a table always shows as drift; that must not fail the apply."""
        monkeypatch.setattr(SealedWidget._meta, "db_table", f'public"."{TABLE}')
        use(MODEL)
        for _ in range(2):
            apply()
            assert open_columns() == {*OPEN, "Secret Value"}

    def test_failure_halfway_keeps_the_previous_rights(self, use):
        use(MODEL)
        apply()
        before = open_columns()
        execute(f"ALTER TABLE {TABLE} RENAME COLUMN label TO gone")
        use(EXCLUDE)
        with pytest.raises(DatabaseError):
            apply()
        assert open_columns() == before - {"label"} | {"gone"}

    def test_profiles_do_not_affect_each_other(self, settings, sealed, superuser):
        execute("CREATE ROLE mcp_ro_narrow NOLOGIN")
        default = settings.MCP_SQL["PROFILES"]["default"]
        narrow = {
            "ROLE": "mcp_ro_narrow",
            "PERMISSION_CODENAME": "narrow",
            "GROUP_NAME": "narrow",
            "ALLOWED_MODELS": [ONLY_LABEL],
        }
        settings.MCP_SQL = {
            **settings.MCP_SQL,
            "PROFILES": {
                "default": {**default, "ALLOWED_MODELS": [MODEL]},
                "narrow": narrow,
            },
        }
        apply()
        assert as_role(f"SELECT {SECRET_COL} FROM {TABLE}") == [(SECRET,)]
        assert open_columns(role="mcp_ro_narrow") == {"label"}
        with pytest.raises(DatabaseError):
            as_role(f"SELECT {SECRET_COL} FROM {TABLE}", role="mcp_ro_narrow")

    def test_statements_revoke_first_and_escape_identifiers(self):
        drift = grants.ProfileDrift(
            revoked=['a"b'], granted=['other"."t'], granted_columns={'a"b': ['c"d']}
        )
        assert grants.grant_statements("r", drift) == [
            'REVOKE SELECT ON "a""b" FROM r;',
            'GRANT SELECT ON "other"."t" TO r;',
            'GRANT SELECT ("c""d") ON "a""b" TO r;',
        ]

    @pytest.mark.parametrize(
        "sql",
        [
            f"GRANT UPDATE ({SECRET_COL}) ON {TABLE} TO {ROLE}",
            (
                f"CREATE SCHEMA other CREATE TABLE {TABLE} (label text, x text);"
                f"GRANT SELECT (x) ON other.{TABLE} TO {ROLE}"
            ),
        ],
        ids=["other privilege", "other schema"],
    )
    def test_unrelated_column_grant_is_not_drift(self, use, sql):
        use(EXCLUDE)
        apply()
        execute(sql)
        assert grants.granted_columns(ROLE) == {TABLE: OPEN}
        assert not apply().changed

    def test_table_outside_public(self, use):
        """No schema `public` at all; the search path finds the tables."""
        execute("ALTER SCHEMA public RENAME TO main")
        execute("SET LOCAL search_path = main")
        execute(f"GRANT USAGE ON SCHEMA main TO {ROLE}")
        use(EXCLUDE, WIDGET)
        apply()
        assert open_columns() == OPEN
        assert grants.granted_tables(ROLE) == {WIDGET_TABLE}
        execute("CREATE SCHEMA other CREATE TABLE stray (x int)")
        execute(f"GRANT SELECT ON other.stray TO {ROLE}")
        assert not apply().changed

    def test_readable_column_name_that_postgres_cuts(self, use, monkeypatch):
        name = "x" + "ł" * 40  # 81 bytes; byte 63 is the end of a character
        execute(f'ALTER TABLE {TABLE} RENAME COLUMN label TO "{name}"')
        monkeypatch.setattr(SealedWidget._meta.get_field("label"), "column", name)
        use(EXCLUDE)
        apply()
        assert open_columns() == OPEN - {"label"} | {"x" + "ł" * 31}
        assert not apply().changed

    def test_app_not_installed_is_skipped_with_the_role(self, use, settings):
        use(EXCLUDE, "not_installed.Thing")
        settings.MCP_SQL["PROFILES"]["default"]["ROLE"] = "mcp_no_such_role"
        mcp_sql_settings.reload()
        diff = grants.reconcile_grants(strict=False, apply=False)
        assert diff.skipped_reason == "role_missing"

    def test_other_table_privilege_does_not_count_as_select(self, use):
        use(WIDGET)
        execute(f"GRANT REFERENCES ON {WIDGET_TABLE} TO {ROLE}")
        assert apply().granted == [WIDGET_TABLE]

    def test_grant_on_a_materialized_view_is_seen(self, use):
        use(WIDGET)
        apply()
        execute(f"CREATE MATERIALIZED VIEW mat AS SELECT id FROM {WIDGET_TABLE}")
        execute(f"GRANT SELECT ON mat TO {ROLE}")
        assert grants.reconcile_grants(strict=True, apply=False).revoked == ["mat"]
        apply()
        assert open_columns("mat") == set()
        assert not apply().changed

    def test_grant_on_a_system_table_is_left_alone(self, use, superuser):
        use(WIDGET)
        apply()
        execute(f"GRANT SELECT ON pg_catalog.pg_authid TO {ROLE}")
        execute(f"GRANT SELECT (rolname) ON pg_catalog.pg_authid TO {ROLE}")
        assert not apply().changed

    def test_failing_profile_leaves_the_others_unchanged(self, use, settings):
        use(WIDGET)
        settings.MCP_SQL["PROFILES"]["later"] = {
            **settings.MCP_SQL["PROFILES"]["default"],
            "ROLE": "mcp_no_such_role",
            "PERMISSION_CODENAME": "later",
            "GROUP_NAME": "later",
        }
        mcp_sql_settings.reload()
        with pytest.raises(CommandError, match="does not exist"):
            call_command("mcp_sql_grants", "--apply", stdout=io.StringIO())
        assert grants.granted_tables(ROLE) == set()

    def test_table_named_like_a_system_view(self, use, monkeypatch):
        """Everyone can read `information_schema.domains`."""
        execute(f"ALTER TABLE {TABLE} RENAME TO domains")
        monkeypatch.setattr(SealedWidget._meta, "db_table", "domains")
        use(EXCLUDE)
        apply()
        assert open_columns("public.domains") == OPEN

    def test_command_prints_the_statements_it_ran(self, use):
        use(MODEL)
        apply()
        use(EXCLUDE)
        out = io.StringIO()
        call_command("mcp_sql_grants", "--apply", stdout=out)
        assert out.getvalue().splitlines() == [
            f'REVOKE SELECT ON "{TABLE}" FROM {ROLE};',
            (
                f'GRANT SELECT ("label", "owner_id", "widget_ptr_id") ON "{TABLE}" '
                f"TO {ROLE};"
            ),
            "Applied: +1 grant(s), -1 revoke(s) across 1 profile(s).",
        ]

    def test_restricted_view_passes_the_parity_check(self, use):
        view = "mcp_widget_second_profile"
        execute(f"CREATE VIEW {view} AS SELECT id, name FROM {WIDGET_TABLE}")
        use((VIEW, {"exclude": ["name"]}))
        apply()
        assert open_columns(view) == {"id"}


# `{t}` is the table, `{c}` the quoted secret column.
REACHES_THE_SECRET = [
    "SELECT {c} FROM {t}",
    "SELECT x.{c} AS label FROM {t} AS x",
    "SELECT * FROM {t}",
    "SELECT x FROM {t} x",
    "SELECT x::text FROM {t} x",
    "SELECT to_jsonb(x) FROM {t} x",
    "SELECT json_agg(x) FROM {t} x",
    "SELECT count(*) FROM {t} WHERE {c} LIKE 's%'",
    "SELECT label FROM {t} ORDER BY {c}",
    "SELECT count(*) FROM {t} GROUP BY {c}",
    "SELECT count(*) FROM {t} HAVING max({c}) > 'a'",
    "SELECT 1 FROM {t} a JOIN {t} b ON a.{c} = b.{c}",
    "SELECT 1 FROM {t} a JOIN {t} b USING ({c})",
    "SELECT 1 FROM {t} a NATURAL JOIN {t} b",
    "WITH q AS (SELECT {c} AS v FROM {t}) SELECT v FROM q",
    "SELECT v FROM {t} AS x(id, l, v, o)",
    "SELECT (SELECT {c} FROM {t} LIMIT 1)",
    "SELECT l.v FROM {t} x, LATERAL (SELECT x.{c} AS v) l",
    "SELECT label FROM {t} UNION SELECT {c} FROM {t}",
    "SELECT hash_record_extended(x, 0) FROM {t} x",
    "SELECT {c}::int FROM {t}",
    "SELECT query_to_xml('SELECT * FROM {t}', true, false, '')",
    "SELECT table_to_xml('{t}'::regclass, true, false, '')",
]


class TestSecretIsUnreachable:
    @pytest.fixture(autouse=True)
    def _switched_from_whole_table(self, use, sealed):
        use(MODEL)
        apply()
        self.profile = use(EXCLUDE)
        apply()

    @pytest.mark.parametrize("sql", REACHES_THE_SECRET)
    def test_postgres_denies(self, sql):
        with pytest.raises(DatabaseError) as exc:
            as_role(sql.format(t=TABLE, c=SECRET_COL))
        assert pgcode(exc.value) == "42501"
        assert SECRET not in str(exc.value)

    @pytest.mark.parametrize("sql", REACHES_THE_SECRET)
    def test_executor_answers_nothing(self, readonly_alias, sql):
        result = run_query(
            user=UserFactory(),
            profile=self.profile,
            raw_sql=sql.format(t=TABLE, c=SECRET_COL),
        )
        # By PostgreSQL or the parser, not by the check for too wide rights.
        assert result.rejection_reason in {
            OutcomeReason.EXECUTION_ERROR,
            OutcomeReason.SELECT_STAR,
            OutcomeReason.DISALLOWED_FUNCTION,
        }
        if result.rejection_reason == OutcomeReason.EXECUTION_ERROR:
            assert "permission denied" in result.error
        assert result.rows == []
        row = MCPQueryLog.objects.get()
        for text in (result.error, result.hint, row.error):
            assert SECRET not in text

    def test_denied_query_gets_a_hint_naming_no_column(self, readonly_alias):
        result = run_query(
            user=UserFactory(),
            profile=self.profile,
            raw_sql=f"SELECT {SECRET_COL} FROM {TABLE}",
        )
        assert result.rejection_reason == OutcomeReason.EXECUTION_ERROR
        assert "describe_table" in result.hint
        assert "Secret" not in result.hint + result.error

    @pytest.mark.parametrize(
        "sql, rows",
        [
            ("SELECT label FROM {t}", [["visible"]]),
            ("SELECT count(*) FROM {t}", [[1]]),
            (
                "SELECT a.label FROM {t} a JOIN {t} b USING (widget_ptr_id)",
                [["visible"]],
            ),
        ],
    )
    def test_open_columns_work(self, readonly_alias, sql, rows):
        result = run_query(
            user=UserFactory(), profile=self.profile, raw_sql=sql.format(t=TABLE)
        )
        assert result.rows == rows


class TestFailClosed:
    def _run(self, profile, sql):
        return run_query(user=UserFactory(), profile=profile, raw_sql=sql)

    @pytest.fixture
    def stale(self, use, sealed, readonly_alias):
        """`--apply` last ran while both tables were whole."""
        use(MODEL, WIDGET)
        apply()
        return use(EXCLUDE, WIDGET)

    def test_refused_and_audited(self, stale):
        result = self._run(stale, f"SELECT {SECRET_COL} FROM {TABLE}")
        assert result.rejection_reason == OutcomeReason.MISCONFIGURED
        assert result.hint == HINTS[OutcomeReason.MISCONFIGURED]
        assert "limits declared" in result.error
        assert result.rows == []
        row = MCPQueryLog.objects.get()
        assert row.decision == MCPQueryLog.DECISION_REJECTED
        assert TABLE in row.error
        assert "mcp_sql_grants --apply" in row.error

    def test_table_name_with_capitals_is_checked(
        self, use, sealed, readonly_alias, monkeypatch
    ):
        execute(f'ALTER TABLE {TABLE} RENAME TO "Sealed"')
        monkeypatch.setattr(SealedWidget._meta, "db_table", "Sealed")
        use(MODEL)
        apply()
        result = self._run(use(EXCLUDE), 'SELECT label FROM "Sealed"')
        assert result.rejection_reason == OutcomeReason.MISCONFIGURED

    def test_right_held_through_public_is_refused(self, use, sealed, readonly_alias):
        profile = use(EXCLUDE)
        apply()
        execute(f"GRANT SELECT ON {TABLE} TO PUBLIC")
        result = self._run(profile, f"SELECT label FROM {TABLE}")
        assert result.rejection_reason == OutcomeReason.MISCONFIGURED

    def test_same_named_table_in_another_schema_is_refused(
        self, use, sealed, readonly_alias
    ):
        profile = use(EXCLUDE)
        apply()
        execute("CREATE SCHEMA other")
        execute(f"CREATE TABLE other.{TABLE} AS SELECT * FROM {TABLE}")
        execute(f"GRANT USAGE ON SCHEMA other TO {ROLE}")
        execute(f"GRANT SELECT ON other.{TABLE} TO {ROLE}")
        result = self._run(profile, f"SELECT {SECRET_COL} FROM other.{TABLE}")
        assert result.rejection_reason == OutcomeReason.DISALLOWED_TABLE
        result = self._run(profile, f"SELECT label FROM {TABLE}")
        assert result.rejection_reason == OutcomeReason.MISCONFIGURED

    def test_same_named_table_the_role_cannot_reach_is_ignored(
        self, use, sealed, readonly_alias
    ):
        profile = use(EXCLUDE)
        apply()
        execute("CREATE SCHEMA other")
        execute(f"CREATE TABLE other.{TABLE} AS SELECT * FROM {TABLE}")
        execute(f"GRANT SELECT ON other.{TABLE} TO {ROLE}")
        result = self._run(profile, f"SELECT label FROM {TABLE}")
        assert result.rows == [["visible"]]

    @pytest.mark.parametrize(
        "ddl",
        [
            "CREATE TABLE {t} (label text, x text) PARTITION BY LIST (label)",
            "CREATE VIEW {t} AS SELECT 'a' AS label, 'b' AS x",
            "CREATE MATERIALIZED VIEW {t} AS SELECT 'a' AS label, 'b' AS x",
        ],
        ids=["partitioned", "view", "materialized view"],
    )
    def test_other_relation_kinds_are_checked(
        self, use, readonly_alias, monkeypatch, ddl
    ):
        monkeypatch.setattr(SealedWidget._meta, "db_table", "other_kind")
        execute(ddl.format(t="other_kind"))
        execute(f"GRANT SELECT ON other_kind TO {ROLE}")
        result = self._run(use(ONLY_LABEL), "SELECT label FROM other_kind")
        assert result.rejection_reason == OutcomeReason.MISCONFIGURED

    def test_every_query_of_the_profile_is_refused(self, stale):
        """Which tables a query reads cannot be told from its text."""
        result = self._run(stale, f"SELECT name FROM {WIDGET_TABLE}")
        assert result.rejection_reason == OutcomeReason.MISCONFIGURED

    def test_unusable_rule_is_refused_without_naming_the_field(
        self, use, sealed, readonly_alias
    ):
        result = self._run(
            use((MODEL, {"exclude": ["secrt"]})), f"SELECT label FROM {TABLE}"
        )
        assert result.rejection_reason == OutcomeReason.MISCONFIGURED
        assert "secrt" not in result.error
        assert "secrt" in MCPQueryLog.objects.get().error

    def test_grants_never_applied_is_denied_by_postgres(
        self, use, sealed, readonly_alias
    ):
        result = self._run(use(EXCLUDE), f"SELECT label FROM {TABLE}")
        assert result.rejection_reason == OutcomeReason.EXECUTION_ERROR
        assert "permission denied" in result.error

    def test_denied_function_keeps_the_general_hint(self, use, sealed, readonly_alias):
        profile = use(EXCLUDE)
        apply()
        execute("CREATE FUNCTION nope() RETURNS int LANGUAGE sql AS 'SELECT 1'")
        execute("REVOKE EXECUTE ON FUNCTION nope() FROM PUBLIC")
        result = self._run(profile, f"SELECT label, nope() FROM {TABLE}")
        assert "permission denied for function" in result.error
        assert result.hint == HINTS[OutcomeReason.EXECUTION_ERROR]

    def test_missing_table_keeps_the_general_hint(self, use, sealed, readonly_alias):
        profile = use(EXCLUDE)
        execute(f"ALTER TABLE {TABLE} RENAME TO moved")
        result = self._run(profile, f"SELECT label FROM {TABLE}")
        assert "does not exist" in result.error
        assert result.hint == HINTS[OutcomeReason.EXECUTION_ERROR]

    def test_whole_table_never_granted_keeps_the_general_hint(
        self, use, sealed, readonly_alias
    ):
        result = self._run(use(EXCLUDE, WIDGET), f"SELECT name FROM {WIDGET_TABLE}")
        assert "permission denied" in result.error
        assert result.hint == HINTS[OutcomeReason.EXECUTION_ERROR]

    def test_sql_in_a_string_is_not_run(self, use, sealed, readonly_alias):
        profile = use(WIDGET)
        apply()
        payload = f"now()), (SELECT max({SECRET_COL}) FROM {TABLE}) --"
        result = self._run(
            profile, f"SELECT DATE_BIN('1 day', now(), '{payload}') FROM {WIDGET_TABLE}"
        )
        assert result.rejection_reason == OutcomeReason.EXECUTION_ERROR
        assert "invalid input syntax for type timestamp" in result.error

    def test_sql_text_in_attribute_notation_is_not_run(
        self, use, sealed, readonly_alias
    ):
        """PostgreSQL would run the text: `(x).ts_stat` is `ts_stat(x)`."""
        profile = use(WIDGET)
        apply()
        result = self._run(
            profile,
            "SELECT ((name || 'SELECT ''a''::tsvector')::text).ts_stat "
            f"FROM {WIDGET_TABLE}",
        )
        assert result.rejection_reason == OutcomeReason.DISALLOWED_FUNCTION
        row = MCPQueryLog.objects.get()
        assert row.decision == MCPQueryLog.DECISION_REJECTED

    def test_profile_without_column_rules_is_not_checked(
        self, use, sealed, readonly_alias, monkeypatch
    ):
        check = MagicMock()
        monkeypatch.setattr("mcp_sql.executor.tables_open_beyond", check)
        profile = use(WIDGET)
        apply()
        assert self._run(profile, f"SELECT name FROM {WIDGET_TABLE}").rows == [["n"]]
        assert not check.called


class TestSmoke:
    def test_fails_while_the_executor_refuses(self, use, sealed, readonly_alias):
        use(MODEL)
        apply()
        use(EXCLUDE)
        with pytest.raises(CommandError, match="refuses every query"):
            call_command("mcp_sql_smoke", stdout=io.StringIO())

    def test_passes_once_applied(self, use, sealed, readonly_alias):
        use(EXCLUDE)
        apply()
        out = io.StringIO()
        call_command("mcp_sql_smoke", stdout=out)
        assert "Read path ok" in out.getvalue()
        assert "unreadable (pgcode=42501)" in out.getvalue()
        assert "Write attempt rejected" in out.getvalue()


class TestDescribeTable:
    @pytest.fixture
    def describe(self, monkeypatch):
        monkeypatch.setattr(
            "mcp_sql.views.mcp_endpoint.executor.audit_tool_call", MagicMock()
        )

        def _describe(profile, table):
            server = _build_mcp_server(
                user=MagicMock(), profile=profile, token_id="", client_ip=None
            )
            return async_to_sync(server._tool_manager.get_tool("describe_table").fn)(
                table
            )

        return _describe

    def test_lists_only_readable_fields(self, use, describe):
        result = describe(use(EXCLUDE), TABLE)
        assert set(result["columns"]) == OPEN

    def test_unusable_rule_names_no_field(self, use, describe):
        profile = use((MODEL, {"exclude": ["secrt"]}), WIDGET)
        assert describe(profile, TABLE) == {"error": HINTS[OutcomeReason.MISCONFIGURED]}
        assert set(describe(profile, WIDGET_TABLE)["columns"]) == {"id", "name", "kind"}

    @pytest.mark.parametrize(
        "model, table, columns",
        [
            (MODEL, TABLE, OPEN | {"Secret Value"}),  # none of the parent's
            ("mcp_sql_testapp.WidgetProxy", WIDGET_TABLE, {"id", "name", "kind"}),
        ],
    )
    def test_plain_table_lists_its_own_columns(
        self, use, describe, model, table, columns
    ):
        assert set(describe(use(model), table)["columns"]) == columns


class TestErrorTextHidesTheColumn:
    """PostgreSQL suggests a column for a misspelt one, and names the common ones of
    a `NATURAL JOIN`, whatever the role may read."""

    @pytest.fixture(autouse=True)
    def _closed(self, use, readonly_alias):
        self.profile = use(EXCLUDE)
        apply()

    @pytest.mark.parametrize(
        "sql",
        [
            f'SELECT "Secret Valu" FROM {TABLE}',
            (
                f"SELECT 1 AS v FROM {TABLE} a(w, l) CROSS JOIN {TABLE} b(x, y)"
                f" NATURAL JOIN {TABLE} c"
            ),
            (
                f"SELECT x.* FROM (SELECT * FROM {TABLE}) x"
                " GROUP BY x.widget_ptr_id, x.label"
            ),
        ],
    )
    def test_agent_does_not_see_it(self, settings, sql):
        settings.MCP_SQL = {**settings.MCP_SQL, "BAN_SELECT_STAR": False}
        result = run_query(user=UserFactory(), profile=self.profile, raw_sql=sql)

        assert result.rejection_reason == OutcomeReason.EXECUTION_ERROR
        assert "Secret Value" not in result.error
        assert "Secret Value" in MCPQueryLog.objects.get().error

    def test_other_errors_stay_as_they_are(self):
        sql = f"SELECT label + 1 AS v FROM {TABLE}"
        result = run_query(user=UserFactory(), profile=self.profile, raw_sql=sql)

        assert "LINE 1:" in result.error
        assert "HINT:" in result.error
