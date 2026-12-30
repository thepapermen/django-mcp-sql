# ruff: noqa: S608 — every query is built from this module's constants
"""The query gate, without a database: what it refuses and why, what it lets
through, and the text it sends. `test_sql_corpus.py` runs ~930 valid
queries through it on a real PostgreSQL."""

import tracemalloc
from time import process_time

import pytest
from google.protobuf.message import DecodeError
from google.protobuf.struct_pb2 import Value
from mcp_sql.parser import DENIED_FUNCTIONS_EXACT
from mcp_sql.parser import DENIED_SRF_FUNCTIONS
from mcp_sql.parser import QueryRejectedError
from mcp_sql.parser import extract_limit
from mcp_sql.parser import parse_and_validate
from mcp_sql.parser import render_checked
from mcp_sql.schemas import OutcomeReason

ALLOWED = {"auth_permission", "auth_group", 'analytics"."widget', '"Quoted"'}
COLUMNS = {
    "auth_permission": {"id", "name", "pg_x", "to_jsonb", "Pg_Y"},
    'analytics"."widget': {"id", "current_setting"},
}


def gate(sql, *, ban=True, columns=COLUMNS):
    """Everything `run_query` does with the text; returns `(reason, SQL)`."""
    try:
        parsed = parse_and_validate(
            sql, allowed_tables=ALLOWED, ban_select_star=ban, table_columns=columns
        )
        return None, render_checked(parsed, 11)
    except QueryRejectedError as exc:
        return exc.reason, None


REFUSED = {
    OutcomeReason.PARSE_ERROR: [
        "",
        "   \n  ",
        ";",
        "-- nothing",
        "this is not sql at all",
        "SELECT 'a",
        "SELECT id FROM auth_permission) x; SELECT (1",
        "SELECT 1) AS mcp_sql_query LIMIT 1 --",
        "SELECT " + "(" * 20_000 + "1" + ")" * 20_000,
        "SELECT " + "NOT " * 15_000 + "true",
        # A C string ends at NUL: the rest would run unchecked.
        "SELECT 1\0; DROP TABLE auth_permission",
        "SELECT '\ud800'",
        "SELECT current_user()",
    ],
    OutcomeReason.MULTI_STATEMENT: [
        "SELECT 1; SELECT 2",
        "SELECT id FROM auth_permission; INSERT INTO auth_permission VALUES (1)",
    ],
    OutcomeReason.NON_SELECT_ROOT: [
        "INSERT INTO auth_permission(name) VALUES ('x')",
        "UPDATE auth_permission SET name='x'",
        "DELETE FROM auth_permission",
        "EXPLAIN ANALYZE SELECT id FROM auth_permission",
        "CALL some_proc()",
        "DO $$ BEGIN SELECT 1; END $$",
        "BEGIN",
        "COMMIT",
        "SET search_path TO public",
        "COPY auth_permission TO '/tmp/x'",
        "CREATE TABLE x AS SELECT 1",
        "PREPARE q AS SELECT 1",
    ],
    OutcomeReason.WRITEABLE_CTE: [
        "WITH a AS (DELETE FROM auth_permission RETURNING id) SELECT id FROM a",
        (
            "WITH a AS (INSERT INTO auth_group(name) VALUES ('x') RETURNING id) "
            "SELECT id FROM a"
        ),
        "WITH a AS (UPDATE auth_group SET name='x' RETURNING id) SELECT id FROM a",
        "WITH a AS (DELETE FROM auth_group), a AS (SELECT 1) SELECT 1",
        (
            "WITH a AS (MERGE INTO auth_group g USING auth_permission p ON g.id = p.id "
            "WHEN MATCHED THEN DELETE RETURNING g.id) SELECT id FROM a"
        ),
    ],
    OutcomeReason.SELECT_INTO: [
        "SELECT id INTO new_table FROM auth_permission",
    ],
    OutcomeReason.DISALLOWED_CONSTRUCT: [
        # References no table, and doubles a string until the timeout.
        (
            "WITH RECURSIVE t(n, s) AS (VALUES (1, repeat('a', 4000)) UNION ALL "
            "SELECT n+1, s || s FROM t WHERE n < 30) SELECT n, s FROM t"
        ),
        "WITH RECURSIVE p AS (SELECT id FROM auth_permission) SELECT id FROM p",
        "SELECT id FROM auth_permission ORDER BY id LIMIT 5 OFFSET 10",
        "SELECT id FROM auth_permission OFFSET 100",
        "SELECT id FROM (SELECT id FROM auth_permission OFFSET 5) sub",
        "SELECT id FROM auth_permission ORDER BY id FETCH FIRST 5 ROWS WITH TIES",
        "SELECT id FROM auth_permission FOR UPDATE",
        "SELECT id FROM auth_permission FOR SHARE",
        "SELECT id FROM auth_permission FOR NO KEY UPDATE",
        "SELECT id FROM auth_permission FOR KEY SHARE",
        "SELECT 1 FROM dblink('host=evil', 'SELECT 1') AS t(a int)",
        "SELECT 1 FROM generate_series(1, 1000000000) g",
        "SELECT 1 FROM ROWS FROM (crosstab('SELECT 1')) AS f",
        "SELECT 1 FROM XMLTABLE('/a' PASSING ('<a/>'::xml) COLUMNS b int)",
        "SELECT count(*) FROM (SELECT generate_series(1, 1000000000)) t",
        "SELECT pg_catalog.generate_series(1, 3)",
        "SELECT (ARRAY[1, 2]).unnest",
        "SELECT ('a,b'::text).regexp_split_to_table",
    ],
    OutcomeReason.SYSTEM_SCHEMA: [
        "SELECT relname FROM pg_class",
        "SELECT * FROM pg_class",
        "SELECT E'\\\\' FROM pg_class",
        "SELECT relname FROM pg_catalog.pg_class",
        "SELECT table_name FROM information_schema.tables",
        "SELECT id FROM pg_temp.auth_permission",
        "SELECT OPERATOR(pg_catalog.-) (SELECT max(oid) FROM pg_class)",
    ],
    OutcomeReason.DISALLOWED_TABLE: [
        "SELECT id FROM users_user",
        "SELECT id FROM quoted",
        "SELECT (SELECT max(id) FROM secret)",
        "SELECT id FROM auth_group ORDER BY (SELECT max(id) FROM secret)",
        "SELECT id FROM auth_group LIMIT (SELECT max(id) FROM secret)",
        "TABLE secret",
        "VALUES ((SELECT id FROM secret))",
        # The same name in another schema is another table.
        "SELECT id FROM analytics.auth_permission",
        'SELECT id FROM "PUBLIC".auth_permission',
        "SELECT id FROM widget",
        "SELECT id FROM other.widget",
        # A CTE hides a table only where it is in scope.
        "WITH secret AS (SELECT 1 AS a) SELECT x FROM public.secret",
        "WITH secret AS (SELECT x FROM secret) SELECT x FROM secret",
        "WITH a AS (SELECT x FROM secret), secret AS (SELECT 1 AS x) SELECT x FROM a",
        'WITH "SECRET" AS (SELECT 1 AS a) SELECT x FROM secret',
        'WITH secret AS (SELECT 1 AS a) SELECT x FROM "SECRET"',
        "WITH \u212aey AS (SELECT 1 AS a) SELECT x FROM key",
        (
            "SELECT s.x FROM secret s JOIN "
            "(WITH secret AS (SELECT 1 AS x) SELECT x FROM secret) q ON TRUE"
        ),
    ],
    OutcomeReason.DISALLOWED_FUNCTION: [
        "SELECT current_user",
        "SELECT session_user",
        "SELECT system_user",
        "SELECT user",
        "SELECT current_role",
        "SELECT current_catalog",
        "SELECT current_schema",
        "SELECT Ts_Stat('SELECT 1')",
        "SELECT \"ts_stat\"('SELECT 1')",
        "SELECT pg_catalog.ts_stat('SELECT 1')",
        "SELECT U&\"ts\\005fstat\"('SELECT 1')",
        "SELECT crosstab('SELECT 1')",
        "SELECT crosstab3('SELECT 1')",
        "SELECT crosstab12('SELECT 1')",
        "SELECT crosstab_hash('SELECT 1')",
        "SELECT dblink_connect('s', 'c')",
        "SELECT lo_import('/etc/passwd')",
        "SELECT pg_read_file('/etc/passwd')",
        "SELECT pg_typeof(1)",
        "SELECT has_table_privilege('auth_permission', 'select')",
        "SELECT COLLATION FOR ('a')",
        "SELECT id FROM auth_group ORDER BY pg_sleep(1)",
        "SELECT count(*) FILTER (WHERE pg_sleep(1) IS NULL) FROM auth_group",
        "SELECT sum(id) OVER (ORDER BY pg_sleep(1)) FROM auth_group",
        "SELECT id FROM auth_group TABLESAMPLE system (current_setting('a')::real)",
        "SELECT id FROM auth_group LIMIT current_setting('a')::int",
        "VALUES (current_setting('a'))",
        # `(x).f`, and `x.f` if `x` has no column `f`, is the call `f(x)`.
        "SELECT (name).ts_stat FROM auth_group",
        "SELECT ('x'::text).TS_STAT",
        "SELECT (ARRAY['x'])[1].\"ts_stat\"",
        "SELECT (SELECT 'x').pg_ls_dir",
        "SELECT ((name).ts_stat).word FROM auth_group",
        "SELECT (true).current_schemas",
        "SELECT ('SELECT 1'::text).crosstab2",
        "SELECT g.pg_typeof FROM auth_group g",
        "SELECT p.pg_y FROM auth_permission p",
        "SELECT x.pg_x FROM auth_permission AS x(a)",
        "SELECT s.pg_sleep FROM (SELECT 1 AS pg_sleep) s(a)",
        'SELECT s.pg_sleep FROM (SELECT 1 AS "Pg_Sleep") s',
        "SELECT (s).pg_sleep FROM (SELECT 1 AS pg_sleep, * FROM auth_group) s",
        "SELECT (s).pg_sleep FROM (SELECT 1 AS pg_sleep) s",
        "SELECT p.current_setting FROM auth_permission p",
        # `x` is a column here, so `(x).f` is not a field of the row `x`.
        (
            "SELECT (x).current_setting "
            "FROM (SELECT 'server_version'::text AS x, 1 AS current_setting) x"
        ),
        (
            "SELECT (text).current_setting FROM (SELECT 'server_version'::text) q, "
            "(SELECT 1 AS current_setting) text"
        ),
        "SELECT (xmin).pg_sleep FROM auth_permission, (SELECT 1 AS pg_sleep) xmin",
        "SELECT (s).pg_sleep FROM auth_group AS g(a), (SELECT 1 AS pg_sleep) s",
        (
            "SELECT (s).current_setting FROM (SELECT 'server_version'::text AS s), "
            "(SELECT 1 AS current_setting) s"
        ),
        (
            "SELECT (SELECT public.g.pg_typeof FROM (SELECT 1 AS pg_typeof) g) "
            "FROM auth_group g"
        ),
        (
            "SELECT (SELECT x.pg_typeof FROM auth_group JOIN auth_permission USING (id)"
            " AS x) FROM (SELECT 1 AS pg_typeof) x"
        ),
        # `column1` is the column of the VALUES.
        (
            "SELECT (VALUES ('server_version'::text) ORDER BY "
            "((column1).current_setting)::int LIMIT 1) "
            "FROM (SELECT 1 AS current_setting) AS column1"
        ),
        (
            "VALUES ('x'::text, (SELECT 1 FROM (SELECT 1 AS pg_x) column1)) "
            "ORDER BY (column1).pg_x"
        ),
        # The inner `q` counts.
        (
            "WITH q AS (SELECT 1 AS pg_x) SELECT (WITH q AS (SELECT id FROM auth_group)"
            " SELECT q.pg_x FROM q) FROM q"
        ),
        # A subquery sees neither its siblings nor its own alias.
        (
            "SELECT (SELECT q.z FROM (SELECT 1 AS pg_typeof) x, "
            "(SELECT x.pg_typeof AS z) q) FROM auth_group x"
        ),
        (
            "SELECT (SELECT x.z FROM (SELECT x.pg_typeof AS z, 1 AS pg_typeof) x) "
            "FROM auth_group x"
        ),
        (
            "SELECT (SELECT (s).current_setting FROM (SELECT 1 AS current_setting) s) "
            "FROM (SELECT 'server_version'::text AS s) o"
        ),
        (
            "SELECT (WITH c AS (SELECT (s).current_setting "
            "FROM (SELECT 1 AS current_setting) s) SELECT current_setting FROM c) "
            "FROM (SELECT 'server_version'::text AS s) o"
        ),
    ],
    OutcomeReason.SELECT_STAR: [
        "SELECT * FROM auth_permission",
        "TABLE auth_permission",
        "SELECT auth_permission.* FROM auth_permission",
        "SELECT id FROM (SELECT * FROM auth_permission) sub",
        "SELECT id FROM (SELECT t.* FROM auth_permission t) sub",
        "WITH q AS (SELECT * FROM auth_permission) SELECT id FROM q",
        "SELECT (t.*) FROM auth_permission t",
        "SELECT (t).* FROM auth_permission t",
        "SELECT to_jsonb(t.*) FROM auth_permission t",
        "SELECT t FROM auth_permission t",
        "SELECT to_jsonb(t) FROM auth_permission t",
        "SELECT json_agg(t) FROM auth_permission t",
        "SELECT CAST(t AS TEXT) FROM auth_permission t",
        "SELECT g FROM auth_permission p JOIN auth_group g ON g.id = p.id",
        "WITH q AS (SELECT id FROM auth_permission) SELECT q FROM q",
        "SELECT id, t OPERATOR(pg_catalog.=) t FROM auth_permission t",
        "SELECT g.to_jsonb FROM auth_group g",
        "SELECT (g).row_to_json FROM auth_group g",
        "SELECT auth_group.ROW_TO_JSON FROM auth_group",
        'SELECT public.auth_group."concat" FROM auth_group',
        "SELECT id FROM auth_group g WHERE g.to_json::text LIKE 'x'",
        'SELECT s.to_jsonb FROM auth_permission AS s("To_Jsonb")',
        "SELECT v.column1 FROM auth_group g, LATERAL (VALUES (g)) v",
        "SELECT v.a FROM auth_group g, LATERAL (VALUES (1), (g::text)) v(a)",
        "SELECT (VALUES (to_jsonb(g))) FROM auth_group g",
        (
            "SELECT (SELECT public.auth_group.to_jsonb "
            "FROM (SELECT 1 AS to_jsonb) auth_group) FROM auth_group"
        ),
    ],
}
ACCEPTED = [
    "SELECT 1",
    "SELECT id FROM auth_permission;",
    "SELECT id FROM auth_permission; -- trailing comment",
    "SELECT id FROM ONLY auth_permission -- note",
    ";;/* é */ SELECT 'é' AS \"ü\";",
    "(SELECT id FROM auth_permission ORDER BY id LIMIT 5)",
    "VALUES (1, 2), (3, 4)",
    "SELECT v.a FROM auth_group g, LATERAL (VALUES (g.id), (g.id + 1)) v(a)",
    "SELECT id FROM Auth_Permission",
    "SELECT id FROM public.auth_permission",
    "SELECT id FROM ANALYTICS.widget",
    'SELECT id FROM "Quoted"',
    "SELECT id FROM auth_permission UNION ALL SELECT id FROM auth_group ORDER BY 1",
    "SELECT id FROM auth_permission ORDER BY id FETCH FIRST 5 ROWS ONLY",
    "SELECT id FROM (SELECT id FROM auth_group FETCH NEXT ROW ONLY) s",
    "SELECT id FROM auth_group WHERE id IN (SELECT id FROM auth_permission)",
    "SELECT 'a; b -- c' AS x, $$it's$$, E'it\\'s', U&'\\0041' FROM auth_group",
    "SELECT " + "1 + " * 400 + "1",
    "SELECT name, count(*) FROM auth_group GROUP BY ROLLUP (name)",
    "SELECT id, count(*) OVER () AS n FROM auth_permission",
    "SELECT count(DISTINCT t.*) FROM auth_permission t",
    "SELECT array_agg(id), max(id) FROM auth_permission",
    "SELECT crosstabulate(id), 'ts_stat(1)' FROM auth_group",
    "SELECT id::public.has_flag, id::pg_catalog.pg_lsn FROM auth_group",
    'SELECT id FROM auth_group WHERE id OPERATOR("my ops".=) 1',
    "SELECT current_date, current_timestamp(0), localtime",
    # CTEs.
    "WITH q AS (SELECT id FROM auth_permission) SELECT q.id FROM q ORDER BY id",
    'WITH Q AS (SELECT 1 AS id), "R" AS (SELECT id FROM q) SELECT id FROM "R"',
    "WITH secret AS (SELECT 1 AS id) SELECT id FROM secret",
    # `x.f` reads a column.
    "SELECT g.version, g.user, g.has_token, g.name, g.count FROM auth_group g",
    "SELECT (g.address).city FROM auth_group g",
    'SELECT p.pg_x, p.to_jsonb, p."Pg_Y" FROM auth_permission p',
    "SELECT w.current_setting FROM analytics.widget w",
    "SELECT x.pg_sleep FROM auth_group AS x(pg_sleep)",
    "SELECT q.array_agg FROM (SELECT array_agg(id) FROM auth_group) q",
    "WITH q AS (SELECT array_agg(id) FROM auth_group) SELECT q.array_agg FROM q",
    "WITH q(pg_x) AS (SELECT 1) SELECT q.pg_x FROM q",
    "SELECT s.pg_sleep FROM (SELECT 1 AS pg_sleep) s",
    "SELECT copy.a FROM (SELECT 1) AS copy(a)",
    "SELECT public.auth_permission.pg_x FROM auth_permission",
    "SELECT q.pg_x FROM (SELECT " + "(SELECT " * 600 + "1 AS pg_x" + ")" * 600 + ") q",
    'SELECT "user" FROM (SELECT 1 AS "user") s',
]


@pytest.mark.parametrize(
    ("reason", "sql"), [(reason, sql) for reason in REFUSED for sql in REFUSED[reason]]
)
def test_refused(reason, sql):
    assert gate(sql) == (reason, None)


@pytest.mark.parametrize("name", sorted(DENIED_FUNCTIONS_EXACT - {"user"}))
@pytest.mark.parametrize("call", ['"{}"(id, 1)', 'pg_catalog."{}"()'])
def test_denied_function(name, call):
    sql = f"SELECT {call.format(name)} FROM auth_group"
    assert gate(sql) == (OutcomeReason.DISALLOWED_FUNCTION, None)


@pytest.mark.parametrize("name", sorted(DENIED_SRF_FUNCTIONS))
def test_denied_set_returning_function(name):
    assert gate(f"SELECT {name}(id)") == (OutcomeReason.DISALLOWED_CONSTRUCT, None)


@pytest.mark.parametrize("sql", ACCEPTED)
def test_accepted_and_sent_as_written(sql):
    reason, sent = gate(sql)
    assert reason is None
    body = sent.removeprefix("SELECT * FROM (")
    body = body.removesuffix("\n) AS mcp_sql_query LIMIT 11")
    assert body
    assert body in sql


class TestCheckOrdering:
    """The audit row names the gravest problem, not an incidental one."""

    @pytest.mark.parametrize(
        ("reason", "sql"),
        [
            (
                OutcomeReason.WRITEABLE_CTE,
                (
                    "WITH RECURSIVE a AS (DELETE FROM secret RETURNING *) "
                    "SELECT * INTO b FROM a OFFSET 1"
                ),
            ),
            (OutcomeReason.SELECT_INTO, "SELECT * INTO b FROM secret OFFSET 1"),
            (OutcomeReason.DISALLOWED_CONSTRUCT, "SELECT * FROM secret OFFSET 1"),
            (OutcomeReason.SYSTEM_SCHEMA, "SELECT *, pg_sleep(1) FROM pg_class"),
            (OutcomeReason.DISALLOWED_TABLE, "SELECT *, pg_sleep(1) FROM secret"),
            (
                OutcomeReason.DISALLOWED_FUNCTION,
                "SELECT *, pg_sleep(1) FROM auth_group",
            ),
        ],
    )
    def test_the_graver_reason_wins(self, reason, sql):
        assert gate(sql) == (reason, None)


def test_select_star_can_be_allowed():
    sql = "SELECT * FROM auth_permission t WHERE t.to_json IS NULL"
    assert gate(sql, ban=False)[0] is None
    for sql in (
        "SELECT * FROM auth_permission t WHERE t.pg_typeof IS NULL",
        # `c` is a column of `s`, which the star hides.
        (
            "SELECT (c).current_setting FROM (SELECT (z).* FROM (SELECT 1, "
            "'server_version'::text AS c) z) s(a), (SELECT 1 AS current_setting) c"
        ),
        (
            "SELECT (SELECT (column2).current_setting FROM (VALUES (r.*)) v, "
            "(SELECT 1 AS current_setting) column2) "
            "FROM (SELECT 1 AS a, 'server_version'::text AS b) r"
        ),
    ):
        assert gate(sql, ban=False)[0] == OutcomeReason.DISALLOWED_FUNCTION


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT {} FROM (SELECT {}) q".format("q.a," * 9_000 + "1", "1," * 9_000 + "1"),
        "SELECT {} FROM {}".format(
            "z.a," * 9_000 + "1", "auth_group," * 9_000 + "auth_group"
        ),
        "WITH {} SELECT {}".format(
            ",".join(f"a{i} AS (SELECT 1)" for i in range(9_000)), "(SELECT 1 FROM a0)"
        ),
        "WITH c AS (SELECT {}) SELECT 1 FROM {}".format(
            ",".join(f"1 AS a{i}" for i in range(9_000)),
            ",".join(f"c AS c{i}" for i in range(9_000)),
        ),
        "SELECT {} FROM {}".format(
            ",".join(f"(x).a{i}" for i in range(9_000)),
            ",".join(f"(SELECT 1 AS a{i}) x" for i in range(9_000)),
        ),
        "SELECT (WITH a AS (SELECT 1) " * 900
        + "SELECT 1 FROM auth_group"
        + ",auth_group" * 50_000
        + ")" * 900,
    ],
    ids=["columns", "tables", "ctes", "cte-references", "rows", "nested-ctes"],
)
def test_cost_grows_with_the_length_only(sql):
    """Each of these can take a time or memory quadratic in its length."""
    if sql.startswith("WITH a0"):  # the one that took memory; slow to measure
        tracemalloc.start()
    start = process_time()
    try:
        gate(sql)
        assert process_time() - start < 20
        assert tracemalloc.get_traced_memory()[1] < 2**28
    finally:
        tracemalloc.stop()


def test_protobuf_keeps_its_depth_limit_for_everything_else():
    nested = innermost = Value()
    for _ in range(150):
        innermost = innermost.list_value.values.add()
    data = nested.SerializeToString()
    assert gate("SELECT 1" + " + 1" * 150)[0] is None
    with pytest.raises(DecodeError):
        Value.FromString(data)


@pytest.mark.parametrize("terms", [100, 50_000])  # protobuf's limit, libpg_query's
def test_too_deep_a_query_gets_a_clear_answer(monkeypatch, terms):
    monkeypatch.setattr("mcp_sql.parser._allow_deep_messages", None)
    with pytest.raises(QueryRejectedError, match="nested too deeply: simplify it"):
        parse_and_validate("SELECT 1" + " + 1" * terms, allowed_tables=())


@pytest.mark.parametrize("run", ["-" * 256, "/**/" * 250_000, "+" * 1_000_000])
def test_a_long_run_of_operators_is_refused_unread(run):
    start = process_time()
    assert gate(f"SELECT 1 {run}")[0] == OutcomeReason.DISALLOWED_CONSTRUCT
    assert process_time() - start < 5


def test_operator_runs_up_to_255():
    assert gate(f"SELECT 1 {'-' * 255}")[0] is None
    assert gate(f"SELECT '{'=' * 256}'")[0] == OutcomeReason.DISALLOWED_CONSTRUCT


def test_unknown_columns_make_a_call():
    sql = "SELECT p.pg_x FROM auth_permission p"
    assert gate(sql, columns=None)[0] == OutcomeReason.DISALLOWED_FUNCTION


def test_names_are_cut_as_postgres_cuts_them():
    table, column = "é" * 40, "pg_" + "x" * 80
    parsed = parse_and_validate(
        f'SELECT t.{column} FROM "{table}" t',
        allowed_tables={table},
        table_columns={table: {column}},
    )
    assert parsed.referenced_tables == {table}


def test_referenced_tables_leave_out_ctes():
    parsed = parse_and_validate(
        "WITH q AS (SELECT id FROM public.auth_permission) "
        "SELECT q.id FROM q JOIN analytics.widget w ON w.id = q.id",
        allowed_tables=ALLOWED,
    )
    assert parsed.referenced_tables == {"auth_permission", 'analytics"."widget'}


def test_text_that_reads_otherwise_once_wrapped_is_refused():
    parsed = parse_and_validate("SELECT 1", allowed_tables=())
    for text in ("SELECT 2", "SELECT 1) AS a, (SELECT 1", "SELECT 1; SELECT 1"):
        object.__setattr__(parsed, "normalized_sql", text)
        with pytest.raises(QueryRejectedError):
            render_checked(parsed, 11)


@pytest.mark.parametrize(
    ("limit", "expected"),
    [
        ("", None),
        ("LIMIT 7", 7),
        ("LIMIT 0", 0),
        ("LIMIT (7)", 7),
        ("FETCH FIRST 7 ROWS ONLY", 7),
        ("FETCH FIRST ROW ONLY", 1),
        # PostgreSQL applies or refuses these itself.
        ("LIMIT ALL", None),
        ("LIMIT -1", None),
        ("LIMIT 2 + 3", None),
        ("LIMIT '7'", None),
        ("LIMIT 99999999999", 2**31),
    ],
)
def test_extract_limit(limit, expected):
    for query in ("SELECT 1", "WITH q AS (SELECT 1 LIMIT 3) SELECT 1 FROM q"):
        parsed = parse_and_validate(f"{query} {limit}", allowed_tables=())
        assert extract_limit(parsed.ast) == expected
