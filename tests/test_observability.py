"""Tests for the per-user volume alerts (`mcp_sql.observability`).

The tripwire is exercised end-to-end through `executor._audit_safely` in
`TestAuditSafelyFeedsTripwire`; the rest pin the fixed-window primitive and
the one-shot threshold-crossing alert directly.
"""

import logging

import pytest
from django.core.cache import cache
from mcp_sql import observability
from mcp_sql.conf import DEFAULTS


def _set_thresholds(settings, mapping):
    """Only these measures; the others are off."""
    off = {measure: {} for measure in DEFAULTS["VOLUME_ALERT_THRESHOLDS"]}
    settings.MCP_SQL = {
        **settings.MCP_SQL,
        "VOLUME_ALERT_THRESHOLDS": {**off, **mapping},
    }


@pytest.mark.usefixtures("_isolated_mcp_cache")
class TestRecordQueryVolume:
    def test_alerts_once_at_threshold_crossing(self, settings, caplog):
        _set_thresholds(settings, {"allowed": {3600: 3}})
        with caplog.at_level(logging.ERROR, logger="mcp_sql.observability"):
            for _ in range(5):
                observability.record_query_volume(
                    user_id=42, decision="allowed", user_label="alice@example.com"
                )
        tripped = [
            r for r in caplog.records if "query-volume tripwire" in r.getMessage()
        ]
        # Exactly one ERROR at the crossing, not on every later query.
        assert len(tripped) == 1
        msg = tripped[0].getMessage()
        # Names the user (pk + label) so the Sentry event is actionable.
        assert "pk=42" in msg
        assert "alice@example.com" in msg
        # In the message, not an argument: each measure is its own Sentry issue.
        assert "measure=allowed" in tripped[0].msg
        # Counter kept advancing past the threshold (no reset, no re-alert).
        assert cache.get("mcp_sql:vol:allowed:3600:42") == 5

    def test_below_threshold_no_alert(self, settings, caplog):
        _set_thresholds(settings, {"allowed": {3600: 10}})
        with caplog.at_level(logging.ERROR, logger="mcp_sql.observability"):
            for _ in range(9):
                observability.record_query_volume(user_id=1, decision="allowed")
        assert not [r for r in caplog.records if "tripwire" in r.getMessage()]

    def test_multiple_windows_alert_independently(self, settings, caplog):
        _set_thresholds(settings, {"allowed": {3600: 2, 86400: 3}})
        with caplog.at_level(logging.ERROR, logger="mcp_sql.observability"):
            for _ in range(3):
                observability.record_query_volume(user_id=7, decision="allowed")
        tripped = [
            r for r in caplog.records if "query-volume tripwire" in r.getMessage()
        ]
        # Hour window crosses at 2, day window at 3 — one alert each.
        assert len(tripped) == 2
        assert cache.get("mcp_sql:vol:allowed:3600:7") == 3
        assert cache.get("mcp_sql:vol:allowed:86400:7") == 3

    def test_decisions_have_independent_counters(self, settings, caplog):
        _set_thresholds(settings, {"allowed": {3600: 2}, "rejected": {3600: 2}})
        with caplog.at_level(logging.ERROR, logger="mcp_sql.observability"):
            observability.record_query_volume(user_id=5, decision="allowed")
            observability.record_query_volume(user_id=5, decision="rejected")
        assert not [r for r in caplog.records if "tripwire" in r.getMessage()]
        assert cache.get("mcp_sql:vol:allowed:3600:5") == 1
        assert cache.get("mcp_sql:vol:rejected:3600:5") == 1

    def test_users_have_independent_counters(self, settings):
        _set_thresholds(settings, {"allowed": {3600: 100}})
        observability.record_query_volume(user_id=1, decision="allowed")
        observability.record_query_volume(user_id=2, decision="allowed")
        assert cache.get("mcp_sql:vol:allowed:3600:1") == 1
        assert cache.get("mcp_sql:vol:allowed:3600:2") == 1

    def test_empty_measure_is_off(self, settings):
        _set_thresholds(settings, {"allowed": {3600: 1}, "rejected": {}})
        observability.record_query_volume(user_id=1, decision="rejected")
        assert cache.get("mcp_sql:vol:rejected:3600:1") is None

    def test_alert_without_label_falls_back_to_question_mark(self, settings, caplog):
        _set_thresholds(settings, {"allowed": {3600: 1}})
        with caplog.at_level(logging.ERROR, logger="mcp_sql.observability"):
            observability.record_query_volume(user_id=99, decision="allowed")
        tripped = [
            r for r in caplog.records if "query-volume tripwire" in r.getMessage()
        ]
        assert len(tripped) == 1
        msg = tripped[0].getMessage()
        assert "user=?" in msg  # no label given → "?" placeholder
        assert "pk=99" in msg  # the pk still identifies the user

    def test_cache_failure_warns_once_and_stops(self, settings, monkeypatch, caplog):
        # Not a builtin `ConnectionError`: redis-py raises its own type.
        class ClientError(Exception):
            pass

        calls = []

        def boom(*args, **kwargs):
            calls.append(args)
            raise ClientError

        monkeypatch.setattr(cache, "add", boom)
        with caplog.at_level(logging.WARNING, logger="mcp_sql.observability"):
            # Must not raise — observability never breaks a query.
            observability.record_query_volume(
                user_id=1, decision="allowed", row_count=5, result_bytes=5
            )
        assert [r.levelname for r in caplog.records] == ["WARNING"]
        assert "ClientError" in caplog.text
        assert len(calls) == 1  # no waiting for the same dead server again

    def test_incr_value_error_fails_open(self, settings, monkeypatch, caplog):
        # `cache.incr` raises ValueError when the key is absent — the
        # TTL-expiry race between `add` and `incr`. Must fail open (warn,
        # no raise, no alert), not skip the contract.
        _set_thresholds(settings, {"allowed": {3600: 1}})

        def boom(*args, **kwargs):
            raise ValueError

        monkeypatch.setattr(cache, "incr", boom)
        with caplog.at_level(logging.WARNING, logger="mcp_sql.observability"):
            observability.record_query_volume(user_id=1, decision="allowed")
        assert any("volume counter failed" in r.getMessage() for r in caplog.records)
        assert not [r for r in caplog.records if "tripwire" in r.getMessage()]


@pytest.mark.usefixtures("_isolated_mcp_cache")
class TestReturnedData:
    def _alerts(self, caplog, *amounts, **kwargs):
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="mcp_sql.observability"):
            for amount in amounts:
                observability.record_query_volume(
                    user_id=1, decision="allowed", result_bytes=amount, **kwargs
                )
        return [r.getMessage() for r in caplog.records]

    def test_one_alert_when_an_amount_jumps_over_the_threshold(self, settings, caplog):
        _set_thresholds(settings, {"bytes": {3600: 100}})
        assert self._alerts(caplog, 99) == []
        (message,) = self._alerts(caplog, 70, 500)
        assert (
            "measure=bytes user=? (pk=1) reached 169 within a 3600s window" in message
        )

    @pytest.mark.parametrize("amount", [100, 5_000])
    def test_first_query_can_cross(self, settings, caplog, amount):
        _set_thresholds(settings, {"bytes": {3600: 100}})
        assert len(self._alerts(caplog, amount)) == 1

    def test_nothing_returned_counts_nothing(self, settings, caplog):
        _set_thresholds(settings, {"rows": {3600: 1}, "bytes": {3600: 1}})
        assert self._alerts(caplog, 0, None, row_count=0) == []
        assert cache.get("mcp_sql:vol:bytes:3600:1") is None

    def test_a_counter_never_stays_without_an_end(self, settings, monkeypatch, caplog):
        # What Django's Redis `incr` leaves when the window ends inside it.
        _set_thresholds(settings, {"bytes": {3600: 100}})

        def incr_makes_a_key_without_expiry(key, amount):
            cache.set(key, amount, timeout=None)
            return amount

        monkeypatch.setattr(cache, "incr", incr_makes_a_key_without_expiry)
        self._alerts(caplog, 1)
        key = cache.make_key("mcp_sql:vol:bytes:3600:1")
        assert cache._expire_info[key] is not None  # LocMem

    def test_amount_survives_a_window_that_ends_between_the_calls(
        self, settings, monkeypatch, caplog
    ):
        _set_thresholds(settings, {"bytes": {3600: 100}})
        add = cache.add
        calls = []

        def expired_once(key, *args, **kwargs):
            calls.append(key)
            result = add(key, *args, **kwargs)
            if len(calls) == 1:
                cache.delete(key)
            return result

        monkeypatch.setattr(cache, "add", expired_once)
        assert len(self._alerts(caplog, 100)) == 1
        assert cache.get("mcp_sql:vol:bytes:3600:1") == 100


@pytest.mark.usefixtures("_isolated_mcp_cache")
class TestDefaults:
    """Alerts are on without any setting."""

    def _reached(self, caplog, **amounts):
        with caplog.at_level(logging.ERROR, logger="mcp_sql.observability"):
            observability.record_query_volume(user_id=1, decision="allowed", **amounts)
        return len(caplog.records)

    def test_on_without_the_setting(self, settings, caplog):
        settings.MCP_SQL = {
            k: v for k, v in settings.MCP_SQL.items() if k != "VOLUME_ALERT_THRESHOLDS"
        }
        hour = DEFAULTS["VOLUME_ALERT_THRESHOLDS"]["bytes"][3600]
        assert self._reached(caplog, result_bytes=hour - 1) == 0
        assert self._reached(caplog, result_bytes=1) == 1

    def test_setting_one_measure_keeps_the_others(self, settings, caplog):
        settings.MCP_SQL = {
            **settings.MCP_SQL,
            "VOLUME_ALERT_THRESHOLDS": {"allowed": {3600: 1_000}, "bytes": {}},
        }
        assert self._reached(caplog, row_count=1_000, result_bytes=10**9) == 1
        assert "measure=rows" in caplog.text


@pytest.mark.django_db
@pytest.mark.usefixtures("_isolated_mcp_cache")
class TestAuditSafelyFeedsTripwire:
    """The single chokepoint: every query counts, with or without its row."""

    def test_audit_write_increments_user_decision_counter(self, mcp_user, settings):
        from django.utils import timezone
        from mcp_sql import executor
        from mcp_sql.models import MCPQueryLog

        _set_thresholds(
            settings,
            {"allowed": {3600: 100}, "rows": {3600: 100}, "bytes": {3600: 100}},
        )
        executor._audit_safely(
            user=mcp_user,
            decision=MCPQueryLog.DECISION_ALLOWED,
            raw_sql="SELECT 1",
            started_at=timezone.now(),
            row_count=2,
            result_bytes=30,
        )
        assert cache.get(f"mcp_sql:vol:allowed:3600:{mcp_user.pk}") == 1
        assert cache.get(f"mcp_sql:vol:rows:3600:{mcp_user.pk}") == 2
        assert cache.get(f"mcp_sql:vol:bytes:3600:{mcp_user.pk}") == 30

    def test_a_metadata_tool_counts_as_a_query(self, mcp_user, settings):
        from mcp_sql import executor
        from mcp_sql.conf import mcp_sql_settings

        _set_thresholds(settings, {"allowed": {3600: 100}})
        profile = next(iter(mcp_sql_settings.profiles().values()))
        executor.audit_tool_call(user=mcp_user, profile=profile, tool="list_tables")
        assert cache.get(f"mcp_sql:vol:allowed:3600:{mcp_user.pk}") == 1

    def test_counts_without_the_audit_row(self, mcp_user, settings, monkeypatch):
        from django.db import DatabaseError
        from django.utils import timezone
        from mcp_sql import executor
        from mcp_sql.models import MCPQueryLog

        _set_thresholds(settings, {"allowed": {3600: 100}})

        def boom(**kwargs):
            raise DatabaseError

        monkeypatch.setattr(MCPQueryLog.objects, "create", boom)
        # The agent gets the data all the same.
        executor._audit_safely(
            user=mcp_user,
            decision=MCPQueryLog.DECISION_ALLOWED,
            raw_sql="SELECT 1",
            started_at=timezone.now(),
        )
        assert cache.get(f"mcp_sql:vol:allowed:3600:{mcp_user.pk}") == 1
