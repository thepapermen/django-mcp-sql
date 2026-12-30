"""`sql_corpus.txt` through `run_query`, on a real PostgreSQL as the read role."""

from pathlib import Path

import postgast
import pytest
from django.db import DatabaseError
from django.db import connection
from django.db import transaction
from mcp_sql.executor import _cap_cell
from mcp_sql.executor import run_query
from mcp_sql.schemas import OutcomeReason
from mcp_sql.session import enter_readonly_session
from mcp_sql.tests.factories import UserFactory
from mcp_sql.tests.test_executor import _DEFAULT_PROFILE

ROWS = 1000


def _load() -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    text = Path(__file__).with_name("sql_corpus.txt").read_text(encoding="utf-8")
    for line in text.split("\n"):
        if line.startswith("== "):
            entries = sections.setdefault(line[3:], [])
        elif line and not line.startswith("#"):
            entries.append(line.replace("⏎", "\n"))
    return sections


CORPUS = _load()
SETUP, TEARDOWN = CORPUS.pop("setup"), CORPUS.pop("teardown")


@pytest.fixture(scope="module")
def corpus_tables(django_db_setup, django_db_blocker):
    grant = f"GRANT SELECT ON t, u TO {_DEFAULT_PROFILE.role}"
    with django_db_blocker.unblock(), connection.cursor() as cur:
        for statement in [*TEARDOWN, *SETUP, grant]:
            cur.execute(statement)
    yield
    with django_db_blocker.unblock(), connection.cursor() as cur:
        for statement in TEARDOWN:
            cur.execute(statement)


@pytest.fixture
def run(db, settings, monkeypatch, corpus_tables, readonly_alias):
    limits = {"DEFAULT_LIMIT": ROWS, "HARD_LIMIT": ROWS, "BYTES_LIMIT": 2**24}
    settings.MCP_SQL = {**settings.MCP_SQL, "LIMITS": limits}
    tables = {"t": "t", "u": "u"}
    monkeypatch.setattr("mcp_sql.executor.declared_tables", lambda _: tables)
    monkeypatch.setattr("mcp_sql.executor.declared_columns", lambda _: {})
    return lambda sql: run_query(
        user=UserFactory(), profile=_DEFAULT_PROFILE, raw_sql=sql
    )


def _direct(sql: str) -> tuple[list[str], list[str]]:
    with transaction.atomic(), connection.cursor() as cur:
        enter_readonly_session(cur, role=_DEFAULT_PROFILE.role)
        cur.execute(sql)
        rows = [repr([_cap_cell(v) for v in row]) for row in cur.fetchall()]
        transaction.set_rollback(True)
        return [c.name for c in cur.description], rows


@pytest.mark.parametrize(
    ("section", "sql"), [(name, sql) for name in CORPUS for sql in CORPUS[name]]
)
def test_corpus(run, section, sql):
    kind, _, version = section.partition(" ")
    if version and connection.pg_version < int(version) * 10_000:
        pytest.skip(f"needs PostgreSQL {version}")
    result = run(sql)
    if kind == "runs":
        assert result.rejection_reason == "", result.error
        columns, rows = _direct(sql)
        got = [repr(row) for row in result.rows]
        if not postgast.parse(sql).stmts[0].stmt.select_stmt.sort_clause:
            got, rows = sorted(got), sorted(rows)
        assert (result.columns, got, result.truncated) == (columns, rows, False)
    elif kind == "fails":
        assert result.rejection_reason in (
            OutcomeReason.PARSE_ERROR,
            OutcomeReason.EXECUTION_ERROR,
            OutcomeReason.DISALLOWED_CONSTRUCT,  # a type that does not exist
        )
        with pytest.raises(DatabaseError):
            _direct(sql)
    else:
        assert result.rejection_reason == kind


def test_a_string_stays_a_string(run):
    r"""With `standard_conforming_strings` off, `\'` would not end the first one, and
    `current_user` would run."""
    with connection.cursor() as cur:
        cur.execute("SET standard_conforming_strings = off")
        try:
            result = run(r"SELECT 'a\' AS a, ', current_user --' AS b")
        finally:
            cur.execute("RESET standard_conforming_strings")
    assert result.rows == [["a\\", ", current_user --"]]
