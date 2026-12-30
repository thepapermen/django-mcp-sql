"""No query may name a table, column, type or role that it was not given: the names
alone tell an agent what the database holds."""

import json

import pytest
from django.db import connection
from mcp_sql.executor import run_query
from mcp_sql.models import MCPQueryLog
from mcp_sql.schemas import OutcomeReason
from mcp_sql.tests.factories import UserFactory
from mcp_sql.tests.test_executor import _DEFAULT_PROFILE

FUNCTION = OutcomeReason.DISALLOWED_FUNCTION
CATALOG = OutcomeReason.SYSTEM_SCHEMA
CONSTRUCT = OutcomeReason.DISALLOWED_CONSTRUCT


@pytest.fixture
def run(db, readonly_alias):
    with connection.cursor() as cur:
        cur.execute(
            """
            CREATE TABLE hidden (id int, zz_secret text);
            CREATE VIEW hidden_view AS SELECT zz_secret FROM hidden;
            CREATE DOMAIN hidden_domain AS hidden;
            CREATE TYPE mood AS ENUM ('sad', 'ok');
            CREATE DOMAIN positive AS int CHECK (value > 0);
            CREATE TYPE "Pair" AS (a int, b text);
            """
        )
        cur.execute(
            "SELECT 'hidden'::regclass::oid::int8, 'hidden'::regtype::oid::int8"
        )
        table, row_type = cur.fetchone()

    def run(sql):
        sql = sql.replace("<table>", str(table)).replace("<type>", str(row_type))
        return run_query(user=UserFactory(), profile=_DEFAULT_PROFILE, raw_sql=sql)

    return run


@pytest.mark.parametrize(
    ("reason", "value"),
    [
        (CATALOG, "<table>::regclass"),
        (CATALOG, "'{<table>}'::regclass[]"),
        (CATALOG, "'{<table>}'::_regclass"),
        (CATALOG, "CAST(<table> AS pg_catalog.regclass)"),
        (CATALOG, "regtype '<type>'"),
        (CATALOG, "10::regrole"),
        (CATALOG, "'{=r/10}'::aclitem[]"),
        (FUNCTION, "regclass(<table>::oid)"),
        (FUNCTION, "('<table>'::text).regclass"),
        (FUNCTION, "regclassin('<table>')"),
        (FUNCTION, "regclassout(<table>::oid)"),
        (FUNCTION, "to_regclass('hidden')"),
        (FUNCTION, "format_type(<type>::oid, NULL)"),
        (FUNCTION, "oidvectortypes('<type>')"),
        (FUNCTION, "col_description(<table>::oid, 1)"),
        (FUNCTION, "acldefault('r', 10::oid)"),
        (FUNCTION, "to_jsonb(record_in('(,)', <type>::oid, -1))"),
        (FUNCTION, "to_jsonb(array_in('{\"(,)\"}', <type>::oid, -1))"),
        # In the error message.
        (FUNCTION, "brin_summarize_new_values('<table>')"),
        (FUNCTION, "satisfies_hash_partition(<table>::oid, 2, 0, 1)"),
        (CONSTRUCT, "json_populate_record(NULL::hidden, '{}')"),
        (CONSTRUCT, "json_populate_record(hidden '(,)', '{}')"),
        (CONSTRUCT, "json_populate_record(NULL::public.\"hidden\", '{}')"),
        (CONSTRUCT, "json_populate_record(NULL::hidden_view, '{}')"),
        (CONSTRUCT, "json_populate_record(NULL::hidden_domain, '{}')"),
        (CONSTRUCT, "(NULL::hidden[])[1]"),
        (CONSTRUCT, "(NULL::_hidden)[1]"),
        (CONSTRUCT, "(NULL::hidden).zz_secret"),
        (CONSTRUCT, "json_populate_record(NULL::pg_catalog.pg_authid, '{}')"),
        # Also one it may read: it has columns that it may not.
        (CONSTRUCT, "json_populate_record(NULL::auth_permission, '{}')"),
    ],
)
def test_name_is_not_told(run, reason, value):
    result = run(f"SELECT CAST(to_jsonb({value}) AS text) AS v")

    assert (result.rejection_reason, result.rows) == (reason, [])
    assert "zz_secret" not in result.error.replace(value, "")
    log = MCPQueryLog.objects.get()
    assert (log.decision, log.rejection_reason) == ("rejected", reason)


def test_a_table_and_no_type_get_the_same_answer(run):
    table, nothing = (run(f"SELECT NULL::{name} AS v") for name in ("hidden", "nosuch"))

    assert table.error.replace("hidden", "nosuch") == nothing.error
    assert table.rejection_reason == nothing.rejection_reason


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("'ok'::mood", "ok"),
        ("'{ok,sad}'::public.mood[]", "{ok,sad}"),
        ("5::positive", 5),
        ("""(json_populate_record(NULL::"Pair", '{"b": "x"}')).b""", "x"),
        ("'08:00:2b:01:02:03:04:05'::macaddr8::text", "08:00:2b:01:02:03:04:05"),
        ("'{a}'::_text", "['a']"),
        ("to_tsvector('english'::regconfig, 'cats')::text", "'cat':1"),
        ("ts_lexize('english_stem'::regdictionary, 'cats')", "['cat']"),
    ],
)
def test_other_types_still_work(run, value, expected):
    result = run(f"SELECT {value} AS v")

    assert result.rejection_reason == "", result.error
    assert result.rows == [[expected]]


def test_the_catalog_is_asked_only_for_unknown_types(run):
    def count(sql):
        with connection.execute_wrapper(spy):
            asked.clear()
            assert run(sql).rejection_reason == ""
            return sum("to_regtype" in sql for sql in asked)

    asked: list[str] = []

    def spy(execute, sql, params, many, context):
        asked.append(sql)
        return execute(sql, params, many, context)

    assert count("SELECT '1'::int + '2'::numeric(9, 2) AS v, now()::date AS d") == 0
    assert count("SELECT 'ok'::mood AS v") == 1


def test_result_that_the_driver_cannot_read_is_audited(run, caplog):
    sql = "SELECT ('1' || repeat('0', 5000))::json AS v"

    with pytest.raises(ValueError, match="4300 digits"):
        run(sql)

    log = MCPQueryLog.objects.get()
    assert log.decision == "allowed"  # it did run
    assert log.rejection_reason == OutcomeReason.EXECUTION_ERROR
    assert log.raw_sql == sql
    assert sql in log.wrapped_sql
    assert log.error.startswith("Unexpected error: ValueError(")
    assert caplog.records[-1].exc_info[0] is ValueError


@pytest.mark.parametrize(
    ("sql", "stored"),
    [
        ("SELECT 'a\0b' AS v", "SELECT 'a␀b' AS v"),
        (json.loads("\"SELECT 'a\\ud800b' AS v\""), "SELECT 'a\ufffdb' AS v"),
    ],
)
def test_text_that_postgres_cannot_store_is_audited(run, sql, stored):
    result = run(sql)

    assert result.rejection_reason == OutcomeReason.PARSE_ERROR
    log = MCPQueryLog.objects.get()
    assert (log.raw_sql, log.rejection_reason) == (stored, OutcomeReason.PARSE_ERROR)
