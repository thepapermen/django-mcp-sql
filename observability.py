"""Per-user volume alerts: queries, the data they returned, and tool calls.

Synchronous, in-request fixed-window counters (Django cache) that emit exactly
one `logger.error` per (user, measure, window) when a threshold is crossed.
`logger.error` is the Sentry-event channel — the consuming project's logging
integration turns it into an event; this package never imports `sentry_sdk`
(extractability). One alert per window crossing, not per request.

The measures: `allowed` and `rejected` queries, and the `rows` and `bytes` that
`run_query` returned, as in `MCPQueryLog.row_count` / `result_bytes`. Bytes is the
one that aggregates cannot dodge: `string_agg` puts thousands of records in a row.
`tool_calls` are the calls on all tool surfaces together, also those that `CALL_LIMIT`
refused; what a tool returns is not measured.

This is an ALERT, not a block: nothing here refuses a query or a call. It is on by
default; thresholds come from `conf.volume_alert_thresholds`.

`executor._audit_safely` reports every query, also when the audit row could not
be written — the agent gets the data anyway. The metadata tools count as `allowed`.
(An executor-misconfig counts as `rejected` too; it is independently escalated via
its own `logger.error`, so the extra increment is accepted noise.)

The counters need a shared cache with an atomic `incr`: Redis or Memcached. LocMem
counts per process, and the database and file caches do not keep the window.

The alert names the user — pk plus `get_username()` (the email for an email-keyed
user model) — so a responder can act without a DB lookup; this is appropriate
because MCP access is granted only by explicit group / permission assignment (an
operator-curated cohort, not self-service sign-up). It never includes the SQL text.
"""

import logging

from django.core.cache import cache
from mcp_sql.conf import volume_alert_thresholds

logger = logging.getLogger(__name__)


def _volume_key(measure: str, window: int, user_id: object) -> str:
    return f"mcp_sql:vol:{measure}:{window}:{user_id}"


def _add(key: str, amount: int, window: int) -> int:
    """Add to the counter, which starts its window if it is new; the new total."""
    try:
        cache.add(key, 0, timeout=window)
        total = cache.incr(key, amount)
    except ValueError:  # the window ended between the two calls
        cache.add(key, 0, timeout=window)
        total = cache.incr(key, amount)
    if total == amount:
        # Django's Redis `incr` checks the key, then adds. If the window ends between
        # those, it makes a key that never expires, and the alert would stay silent.
        cache.touch(key, window)
    return total


# `user_id` is `object`, not a concrete pk type, on purpose: a consumer's user
# model may key on an int, a UUID, or anything else, and this only ever `str()`s
# it into a cache key — every type supports that, so `object` is the honest type.
def record_query_volume(
    *,
    user_id: object,
    decision: str,
    row_count: int | None = None,
    result_bytes: int | None = None,
    user_label: str = "",
) -> None:
    """Count one query, and the data it returned, toward this user's windows."""
    amounts = {decision: 1, "rows": row_count or 0, "bytes": result_bytes or 0}
    _count(user_id, amounts, user_label)


def record_tool_call(*, user_id: object, user_label: str = "") -> None:
    """Count one call on a tool surface toward this user's windows."""
    _count(user_id, {"tool_calls": 1}, user_label)


def _count(user_id: object, amounts: dict[str, int], user_label: str) -> None:
    """Add each measure's amount to its counters, and alert on a crossing.

    A window starts at the first amount in it. One `logger.error` when a counter
    reaches its threshold; an amount can jump over it, so the check is that this one
    crossed it.

    Fail-open: on any cache error, one WARNING and the rest goes uncounted — each
    further cache call could wait for the same dead server. The clients raise their
    own exception types, so the `except` is broad.

    `user_label` (`get_username()`) is only for the message.
    """
    thresholds = volume_alert_thresholds()
    try:
        for measure, amount in amounts.items():
            if not amount:
                continue
            for window, threshold in thresholds[measure].items():
                total = _add(_volume_key(measure, window, user_id), amount, window)
                if total - amount < threshold <= total:
                    # The measure is in the message itself, not an argument: Sentry
                    # groups by the message, and `bytes` must not be one more event of
                    # an issue that `rows` opened and somebody muted.
                    logger.error(
                        f"MCP query-volume tripwire: measure={measure} "
                        "user=%s (pk=%s) reached %d within a %ds window "
                        "(threshold=%d) — alert only, it blocks nothing.",
                        user_label or "?",
                        user_id,
                        total,
                        window,
                        threshold,
                    )
    except Exception as exc:  # noqa: BLE001 — any backend's error type
        logger.warning(
            "MCP volume counter failed (user=%s): %s; not fully counted",
            user_id,
            type(exc).__name__,
        )
