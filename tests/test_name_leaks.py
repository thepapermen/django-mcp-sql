"""No query may name a table, column, type or role that it was not given: the names
alone tell an agent what the database holds."""

import json
from unittest.mock import Mock

import pytest
from django.db import OperationalError
from django.db import connection
from mcp_sql import executor
from mcp_sql.executor import run_query
from mcp_sql.models import MCPQueryLog
from mcp_sql.parser import NAME_LOOKUP_TYPES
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
            CREATE TYPE holder AS (h hidden);
            CREATE TYPE hidden_range AS RANGE (subtype = hidden);
            CREATE DOMAIN lookup AS regclass;
            CREATE TABLE lower (zz_secret text);
            CREATE SCHEMA closed;
            CREATE TABLE closed.t (zz_secret text);
            CREATE TYPE "One" AS (_norm text);
            CREATE SCHEMA app;
            CREATE TABLE app.point (zz_secret text);
            CREATE TABLE "a""b" (zz_secret text);
            CREATE FUNCTION to_region(text) RETURNS text LANGUAGE sql AS 'SELECT $1';
            CREATE FUNCTION email_validator(text) RETURNS text
                LANGUAGE sql AS 'SELECT $1';
            CREATE FUNCTION holder(text) RETURNS text LANGUAGE sql AS 'SELECT $1';
            CREATE FUNCTION locked() RETURNS int LANGUAGE plpgsql
                AS 'BEGIN RETURN 1; END';
            REVOKE EXECUTE ON FUNCTION locked() FROM PUBLIC;
            CREATE FUNCTION reads_closed() RETURNS int LANGUAGE plpgsql
                AS 'BEGIN RETURN (SELECT 1 AS zz_inner FROM closed.t); END';
            CREATE FUNCTION failing(int) RETURNS int LANGUAGE plpgsql
                AS 'BEGIN RAISE ''no'' USING HINT = ''why''; END';
            CREATE FUNCTION _norm(text) RETURNS text LANGUAGE sql AS 'SELECT $1';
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
        (CATALOG, "CAST(<table> AS pg_catalog.regclass)"),
        (CATALOG, "regtype '<type>'"),
        (CATALOG, "'{=r/10}'::aclitem[]"),
        (FUNCTION, "('<table>'::text).regclass"),
        (FUNCTION, "('{<table>}'::text)._regclass"),
        (FUNCTION, "pg_catalog._regclass('{<table>}')"),
        (FUNCTION, "regclassin('<table>')"),
        (FUNCTION, "regclassout(<table>::oid)"),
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
        (CONSTRUCT, "NULL::holder"),
        (CONSTRUCT, "NULL::app.point"),
        (CONSTRUCT, "NULL::hidden_range"),
        (CONSTRUCT, "NULL::hidden_multirange"),
        (CONSTRUCT, "<table>::lookup"),
        (CONSTRUCT, "hidden_domain('(,)')"),
        (CONSTRUCT, 'NULL::"a""b"'),
        # A cast, written as a call.
        (CONSTRUCT, "(_hidden('{\"(,)\"}'))[1]"),
        (CONSTRUCT, "(public._hidden('{\"(,)\"}'))[1]"),
        (CONSTRUCT, "(('{\"(,)\"}'::text)._hidden)[1]"),
        (CONSTRUCT, "json_populate_record(NULL::pg_catalog.pg_authid, '{}')"),
        # Also one it may read: it has columns that it may not.
        (CONSTRUCT, "json_populate_record(NULL::auth_permission, '{}')"),
    ],
)
def test_name_is_not_told(run, reason, value):
    result = run(f"SELECT CAST(to_jsonb({value}) AS text) AS v")

    assert (result.rejection_reason, result.rows) == (reason, []), result.error
    assert "zz_secret" not in result.error.replace(value, "")
    log = MCPQueryLog.objects.get()
    assert (log.decision, log.rejection_reason) == ("rejected", reason)


@pytest.mark.parametrize("name", sorted(NAME_LOOKUP_TYPES))
def test_name_lookup_type_in_every_form(run, name):
    for cast in ("NULL::{}", "NULL::{}[]", "NULL::_{}"):
        result = run(f"SELECT {cast.format(name)} AS v")
        assert result.rejection_reason == CATALOG
    for call in ("{}", "_{}", "{}in", "{}out", "{}send", "to_{}"):
        result = run(f"SELECT {call.format(name)}('1') AS v")
        assert result.rejection_reason == FUNCTION


@pytest.mark.parametrize(
    "name",
    [
        "domain_in",
        "enum_in",
        "fmgr_c_validator",
        "fmgr_internal_validator",
        "fmgr_sql_validator",
        "getpgusername",
        "makeaclitem",
        "multirange_in",
        "obj_description",
        "plpgsql_validator",
        "range_in",
        "shobj_description",
        "to_regtypemod",
    ],
)
def test_function_is_denied(run, name):
    assert run(f"SELECT {name}('1') AS v").rejection_reason == FUNCTION


def test_a_table_and_no_type_get_the_same_answer(run):
    names = ("hidden", "nosuch", "closed.t", "closed.nosuch", "nosuch.t")
    results = [run(f"SELECT NULL::{name} AS v") for name in names]

    answers = {(r.rejection_reason, r.error.partition('" ')[2]) for r in results}
    assert len(answers) == 1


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
        ("to_region('eu')", "eu"),
        ("email_validator('x')", "x"),
        ("_norm('x')", "x"),
        ("lower('X')", "x"),  # there is a table of that name
        ("holder('x')", "x"),  # and a composite type
        ("(ROW('x')::\"One\")._norm", "x"),
        ("ts_lexize('english_stem'::regdictionary, 'cats')", "['cat']"),
    ],
)
def test_other_types_still_work(run, value, expected):
    result = run(f"SELECT {value} AS v")

    assert result.rejection_reason == "", result.error
    assert result.rows == [[expected]]


def test_the_catalog_is_asked_only_when_needed(run):
    def count(sql):
        with connection.execute_wrapper(spy):
            asked.clear()
            assert run(sql).rejection_reason == ""
            return sum("to_regtype" in sql for sql in asked)

    asked: list[str] = []

    def spy(execute, sql, params, many, context):
        asked.append(sql)
        return execute(sql, params, many, context)

    assert count("SELECT concat('a', 'b') AS v, now() AS n") == 0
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


def test_error_comes_without_its_context(run):
    result = run("SELECT failing(1) AS v")

    assert result.error.splitlines() == ["no", "HINT:  why"]
    assert "PL/pgSQL function" in MCPQueryLog.objects.get().error


def test_error_comes_without_the_sql_inside_a_function(run):
    result = run("SELECT reads_closed() AS v")

    assert result.error == "permission denied for schema closed"
    assert "zz_inner" in MCPQueryLog.objects.get().error


def test_every_name_lookup_type_of_the_server_is_known(db):
    with connection.cursor() as cur:
        cur.execute(
            "SELECT typname FROM pg_type WHERE typname ~ '^reg'"
            " AND typnamespace = 'pg_catalog'::regnamespace"
        )
        found = {name for (name,) in cur.fetchall()}

    assert found - NAME_LOOKUP_TYPES == {"regconfig", "regdictionary"}


def test_failed_connection_does_not_tell_the_login(run, monkeypatch):
    error = OperationalError('authentication failed for user "zz_login"')
    monkeypatch.setattr(executor, "enter_readonly_session", Mock(side_effect=error))
    result = run("SELECT 1 AS v")

    assert result.error == "The database connection failed"
    assert "zz_login" in MCPQueryLog.objects.get().error
