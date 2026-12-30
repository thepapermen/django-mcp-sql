"""How much data an account got back: error texts are bounded and counted, against a
real PostgreSQL, since it is PostgreSQL that quotes the values."""

import dataclasses
import json
from unittest.mock import patch

import pytest
from mcp_sql.executor import ERROR_BYTE_CAP
from mcp_sql.executor import TRUNCATION_MARK
from mcp_sql.executor import run_query
from mcp_sql.models import MCPQueryLog
from mcp_sql.schemas import OutcomeReason
from mcp_sql.tests.conftest import MCP_TESTAPP_WIDGET as WIDGET
from mcp_sql.tests.factories import UserFactory
from mcp_sql.tests.test_column_rights import apply
from mcp_sql.tests.test_column_rights import superuser  # noqa: F401 — fixture
from mcp_sql.tests.test_column_rights import use  # noqa: F401 — fixture
from mcp_sql.tests.testapp.models import Widget

pytestmark = pytest.mark.django_db

TABLE = "mcp_sql_testapp_widget"
MAX_ERROR = ERROR_BYTE_CAP + len(TRUNCATION_MARK.encode())


@pytest.fixture
def query(use, superuser, readonly_alias):  # noqa: F811
    profile = use(WIDGET)
    apply()
    Widget.objects.bulk_create(Widget(name=f"áčž-{i:04}") for i in range(500))

    def _query(sql):
        result = run_query(user=UserFactory(), profile=profile, raw_sql=sql)
        return result, MCPQueryLog.objects.latest("pk")

    return _query


def test_failed_cast_does_not_return_the_column(query):
    result, log = query(f"SELECT string_agg(name, ',')::int FROM {TABLE}")  # noqa: S608
    assert result.rejection_reason == OutcomeReason.EXECUTION_ERROR
    assert result.error.startswith("invalid input syntax for type integer")
    assert result.error.endswith(TRUNCATION_MARK)
    assert len(result.error.encode()) <= MAX_ERROR
    assert log.error == result.error
    assert log.result_bytes == len(result.error.encode())
    assert log.row_count is None


def test_short_error_is_whole_and_counted(query):
    result, log = query(f"SELECT nme FROM {TABLE}")  # noqa: S608
    assert "HINT:" in result.error
    assert TRUNCATION_MARK not in result.error
    assert log.result_bytes == len(result.error.encode())


def test_refused_query_echo_is_bounded_and_not_counted(query):
    result, log = query("SELECT 1 FROM '" + "x" * 50_000 + "'")
    assert result.rejection_reason == OutcomeReason.PARSE_ERROR
    assert result.error.endswith(TRUNCATION_MARK)
    assert len(result.error.encode()) <= MAX_ERROR
    assert len(log.error.encode()) <= MAX_ERROR
    assert (log.result_bytes, log.row_count) == (None, None)


def test_failed_hook_is_bounded(use, superuser, readonly_alias):  # noqa: F811
    def hook(user, profile):
        raise RuntimeError("x" * 50_000)

    profile = dataclasses.replace(use(WIDGET), session_context=hook)
    result = run_query(
        user=UserFactory(),
        profile=profile,
        raw_sql=f"SELECT name FROM {TABLE}",  # noqa: S608
    )
    assert result.rejection_reason == OutcomeReason.MISCONFIGURED
    assert result.error.endswith(TRUNCATION_MARK)
    assert MCPQueryLog.objects.get().error == result.error


def test_unexpected_error_is_bounded_in_the_audit_row(query):
    with (
        patch(
            "mcp_sql.executor.verify_column_rights",
            side_effect=ValueError("x" * 50_000),
        ),
        pytest.raises(ValueError, match="x"),
    ):
        query(f"SELECT name FROM {TABLE}")  # noqa: S608
    log = MCPQueryLog.objects.latest("pk")
    assert log.error.startswith("Unexpected error: ValueError(")
    assert len(log.error.encode()) <= MAX_ERROR


def test_rows_are_counted_as_sent(query):
    result, log = query(f"SELECT name FROM {TABLE} LIMIT 3")  # noqa: S608
    assert log.row_count == 3
    assert log.result_bytes == sum(
        len(json.dumps(row, ensure_ascii=False).encode()) for row in result.rows
    )
