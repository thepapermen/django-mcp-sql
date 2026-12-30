"""Unregister django-oauth-toolkit ModelAdmin classes.

DOT auto-registers ModelAdmin for `Application`, `AccessToken`, `Grant`,
`RefreshToken`, and `IDToken` when `oauth2_provider` is in
`INSTALLED_APPS`. Those admins are write-enabled to superusers, which
would bypass two design invariants of the MCP SQL surface:

1. The single-Application contract. A superuser could create a new
   Application, attach a redirect URI under their control, and mint
   tokens with `mcp:sql` scope. `MCPOAuth2Authentication` rejects tokens
   not bound to an `mcp-sql` Application, but keeping a parallel write
   path open invites confusion and a future regression.
2. The locked-down redirect URI. Migration 0005 sets the canonical
   `mcp-sql` Application's `redirect_uris` to the single loopback entry
   `http://127.0.0.1` (RFC 8252 §7.3). Editing it via the admin would
   reroute the OAuth flow to an attacker-controlled URI in a single edit.

Unregistering does not remove the underlying tables (DOT still uses them
at runtime). It only removes the operator-facing admin surface. Token
lifecycle operations (revoke a user's tokens, audit usage) are documented
in `docs/oauth.md` and use the Django shell.

This module also registers READ-ONLY admins for the two audit tables
(`MCPQueryLog`, `MCPAuthRejectionLog`) plus a per-user usage-summary view
(queries, tool calls, returned rows and bytes, auth-rejections; last 1h/24h/7d
and a month) —
the instrument for tuning `MCP_SQL["VOLUME_ALERT_THRESHOLDS"]`.
"""

import contextlib
import re
from datetime import datetime
from datetime import timedelta
from typing import Any

from django.conf import settings
from django.contrib import admin

# `NotRegistered` lives in `admin.sites` across all supported Django lines
# (it only moved to `admin.exceptions` in 5.0, still re-exported here); the
# import path is kept on `sites` for 4.2 compat. django-stubs omits it from
# the `sites` stub, hence the targeted ignore.
from django.contrib.admin.sites import NotRegistered  # type: ignore[attr-defined]
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied
from django.db.models import Count
from django.db.models import Q
from django.db.models import Sum
from django.template.response import TemplateResponse
from django.urls import path
from django.utils import timezone
from mcp_sql.conf import mcp_sql_settings
from mcp_sql.conf import volume_alert_thresholds
from mcp_sql.models import MCPAuthRejectionLog
from mcp_sql.models import MCPQueryLog
from oauth2_provider.models import AccessToken
from oauth2_provider.models import Application
from oauth2_provider.models import Grant
from oauth2_provider.models import IDToken
from oauth2_provider.models import RefreshToken

for model_cls in (Application, AccessToken, Grant, RefreshToken, IDToken):
    with contextlib.suppress(NotRegistered):
        admin.site.unregister(model_cls)


# Rolling windows for the usage summary: label → seconds.
_USAGE_WINDOWS = (("1h", 3600), ("24h", 86400), ("7d", 604800))

# Search / ordering / summary labels traverse the consumer user model's
# USERNAME_FIELD — the same model-agnostic contract as `get_username()`.
_USER_LOOKUP = f"user__{get_user_model().USERNAME_FIELD}"


class _ProfileListFilter(admin.SimpleListFilter):
    """Filter by configured tier names from `MCP_SQL["PROFILES"]` (and
    tool-surface names from `MCP_SQL["TOOL_SURFACES"]`).

    NOT the stock `AllValuesFieldListFilter` a bare `"profile"` entry would
    give: `profile` is an unindexed, choice-less CharField, so the stock
    filter runs `SELECT DISTINCT profile` over the unbounded append-only
    audit table on every changelist render. Configured tiers are also the
    more correct lookup set — operators filter by live tiers, not by
    whatever historical strings accumulated.
    """

    title = "profile"
    parameter_name = "profile"

    def lookups(self, request, model_admin):
        # Tool surfaces record their name in the same column.
        names = {*mcp_sql_settings.profiles(), *mcp_sql_settings.tool_surfaces()}
        return [(name, name) for name in sorted(names)]

    def queryset(self, request, queryset):
        if self.value():
            return queryset.filter(profile=self.value())
        return queryset


# django-stubs types `ModelAdmin` as generic, but Django does not make it
# runtime-subscriptable (`ModelAdmin[Model]` raises `TypeError` on import unless
# the consumer runs `django_stubs_ext.monkeypatch()`, which a published package
# must not require). So the base stays bare and the `type-arg` warning is
# silenced here rather than parameterized.
class _ReadOnlyModelAdmin(admin.ModelAdmin):  # type: ignore[type-arg]
    """View-only admin: browse rows, never add/change/delete.

    The audit tables are append-only — the executor, signal receivers, and
    auth class are the only writers — so the admin must not open a write
    path. A LOCAL mixin (not some consumer-provided read-only mixin) keeps
    the package free of project imports.
    """

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(MCPQueryLog)
class MCPQueryLogAdmin(_ReadOnlyModelAdmin):
    """Read-only browser for query audit rows + the per-user usage summary.

    Search / ordering / the `user_email` display all key on the consumer
    user model's `USERNAME_FIELD` (via `_USER_LOOKUP` / `get_username()`),
    so the admin works against any user model.
    """

    date_hierarchy = "started_at"
    list_display = (
        "id",
        "started_at",
        "user_email",
        "profile",
        "decision",
        "tool",
        "rejection_reason",
        "row_count",
        "truncated",
        "duration_ms",
        "application_name",
        "client_ip",
    )
    list_filter = ("decision", "tool", "truncated", _ProfileListFilter)
    search_fields = (
        _USER_LOOKUP,
        "rejection_reason",
        "application_name",
        "client_ip",
    )
    list_select_related = ("user",)
    change_list_template = "admin/mcp_sql/mcpquerylog_change_list.html"

    @admin.display(description="user", ordering=_USER_LOOKUP)
    def user_email(self, obj):
        return obj.user.get_username()

    def get_urls(self):
        return [
            path(
                "usage-summary/",
                self.admin_site.admin_view(self.usage_summary_view),
                name="mcp_sql_usage_summary",
            ),
            *super().get_urls(),
        ]

    def usage_summary_view(self, request):
        # `admin_view` enforces staff login but NOT the model view
        # permission — re-add it so only operators allowed to read the audit
        # log see the per-user volume breakdown.
        if not self.has_view_permission(request):
            raise PermissionDenied
        now = timezone.now()
        months = _last_months(now)
        month = _month_period(request.GET.get("month", "")) or _month_period(months[0])
        if month[0] not in months:
            months.append(month[0])
        recent = [
            (label, now - timedelta(seconds=seconds), now)
            for label, seconds in _USAGE_WINDOWS
        ]
        # The column of tool calls, only where there can be any.
        has_tools = bool(mcp_sql_settings.tool_surfaces())
        columns = 6 if has_tools else 5
        usage = [
            {
                "labels": [label for label, _start, _end in periods],
                "col_count": len(periods) * columns + 1,
                "rows": _usage_rows(periods),
            }
            for periods in (recent, [month])
        ]
        return TemplateResponse(
            request,
            "admin/mcp_sql/usage_summary.html",
            {
                **self.admin_site.each_context(request),
                "title": "MCP usage summary",
                "opts": self.model._meta,
                "months": months,
                "month": month[0],
                "usage": usage,
                "has_tools": has_tools,
                "columns": columns,
                "alerts": _alerts(has_tools=has_tools),
                "sizes": _sizes([row["cells"][-1] for row in usage[0]["rows"]]),
            },
        )


@admin.register(MCPAuthRejectionLog)
class MCPAuthRejectionLogAdmin(_ReadOnlyModelAdmin):
    """Read-only browser for resolved-user access-ending events."""

    date_hierarchy = "started_at"
    list_display = (
        "id",
        "started_at",
        "user_email",
        "reason",
        "application_name",
        "client_ip",
    )
    list_filter = ("reason",)
    search_fields = (_USER_LOOKUP, "application_name", "client_ip")
    list_select_related = ("user",)

    @admin.display(description="user", ordering=_USER_LOOKUP)
    def user_email(self, obj):
        return obj.user.get_username()


def _month_period(month):
    """`"2026-12"` as `(month, start, end)`, or None if it is not a month."""
    if not re.fullmatch(r"[0-9]{4}-(0[1-9]|1[0-2])", month):
        return None
    try:
        start = datetime.strptime(month, "%Y-%m")  # noqa: DTZ007 — made aware below
        end = (start + timedelta(days=31)).replace(day=1)
    except (ValueError, OverflowError):  # the years 0000 and 9999
        return None
    if settings.USE_TZ:
        start, end = timezone.make_aware(start), timezone.make_aware(end)
    return month, start, end


def _last_months(now):
    """The last 12 months. Not those with data: that would scan the audit table."""
    today = timezone.localtime(now) if settings.USE_TZ else now
    latest = today.year * 12 + today.month - 1
    return [f"{n // 12}-{n % 12 + 1:02}" for n in range(latest, latest - 12, -1)]


def _alerts(*, has_tools):
    """The alert thresholds as a table: a column per window, None where one is off.

    Without tool surfaces there is nothing that `tool_calls` could count.
    """
    thresholds = volume_alert_thresholds()
    if not has_tools:
        del thresholds["tool_calls"]
    windows = sorted(
        {window for by_window in thresholds.values() for window in by_window}
    )
    return {
        "windows": [
            f"{window}s" if window % 3600 else f"{window // 3600}h"
            for window in windows
        ],
        "measures": [
            (measure, [by_window.get(window) for window in windows])
            for measure, by_window in thresholds.items()
        ],
    }


def _sizes(cells):
    """What the bytes thresholds are in rows and pages, to two significant digits.

    `cells` are the users' totals of one period. Their average row is the best
    comparison, because rows differ much between installs. Without the bytes of
    failed queries, which have no rows."""
    returned = sum(cell["rows"] for cell in cells)
    if returned:
        average = max(1, round(sum(cell["row_bytes"] for cell in cells) / returned))
        row = f"Your average row ({average} bytes)"
    else:
        average, row = 50, "Short rows: a few numbers, a code, a date"
    amounts = sorted({*volume_alert_thresholds()["bytes"].values()}) or [1024 * 1024]
    return {
        "amounts": amounts,
        "comparisons": [
            (label, [float(f"{amount / each:.2g}") for amount in amounts])
            for label, each in (
                (row, average),
                ("Contacts: name, e-mail, phone, address", 125),
                ("Pages of text", 2000),
            )
        ],
    }


def _usage_rows(periods):
    """Per user and `(label, start, end)` period: queries, tool calls, returned rows
    and bytes, auth-rejections.

    `tools` are the calls on the configured tool surfaces, as in the `tool_calls`
    alert, and are not in `allowed` / `rejected`. Those of a surface that is no longer
    in the settings show as queries.

    Two grouped queries per period. The one on the query log names both decisions
    only so that the `(decision, started_at)` index applies: without it PostgreSQL
    reads a whole index of the table, also for the last hour. Each row has a `cells`
    list aligned to `periods` because Django templates cannot index a dict by a
    computed key. Row labels traverse the consumer user model's `USERNAME_FIELD` so
    the summary stays model-agnostic (mirrors `get_username()` without a per-row
    instance fetch).
    """
    table: dict[object, dict[str, Any]] = {}
    columns = ("allowed", "rejected", "tools", "auth", "rows", "bytes", "row_bytes")
    is_tool_call = Q(profile__in=list(mcp_sql_settings.tool_surfaces()))

    def _cell(r, period):
        row = table.setdefault(
            r["user_id"],
            {
                "label": r[_USER_LOOKUP],
                "cells": [dict.fromkeys(columns, 0) for _ in periods],
            },
        )
        return row["cells"][period]

    for i, (_label, start, end) in enumerate(periods):
        in_period = {"started_at__gte": start, "started_at__lt": end}
        for r in (
            MCPQueryLog.objects.filter(
                decision__in=(
                    MCPQueryLog.DECISION_ALLOWED,
                    MCPQueryLog.DECISION_REJECTED,
                ),
                **in_period,
            )
            .values("user_id", _USER_LOOKUP, "decision")
            .annotate(
                n=Count("id"),
                tools=Count("id", filter=is_tool_call),
                rows=Sum("row_count", default=0),
                bytes=Sum("result_bytes", default=0),
                row_bytes=Sum(
                    "result_bytes", filter=Q(row_count__isnull=False), default=0
                ),
            )
        ):
            cell = _cell(r, i)
            cell[r["decision"]] = r["n"] - r["tools"]
            cell["tools"] += r["tools"]
            cell["rows"] += r["rows"]
            cell["bytes"] += r["bytes"]
            cell["row_bytes"] += r["row_bytes"]
        for r in (
            MCPAuthRejectionLog.objects.filter(**in_period)
            .values("user_id", _USER_LOOKUP)
            .annotate(n=Count("id"))
        ):
            _cell(r, i)["auth"] = r["n"]

    # label is nullable on exotic user models
    return sorted(table.values(), key=lambda row: row["label"] or "")
