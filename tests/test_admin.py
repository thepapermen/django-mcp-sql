"""Tests for the read-only mcp_sql audit admins + the usage-summary view."""

import re
from datetime import UTC
from datetime import datetime
from datetime import timedelta
from http import HTTPStatus
from pathlib import Path

import pytest
from django.contrib import admin as django_admin
from django.test import RequestFactory
from django.urls import reverse
from django.utils import timezone
from mcp_sql.admin import MCPAuthRejectionLogAdmin
from mcp_sql.admin import MCPQueryLogAdmin
from mcp_sql.admin import _last_months
from mcp_sql.conf import DEFAULTS
from mcp_sql.models import MCPAuthRejectionLog
from mcp_sql.models import MCPQueryLog
from mcp_sql.schemas import AuthRejectionReason
from mcp_sql.tests.conftest import SURFACE_NAME
from mcp_sql.tests.factories import UserFactory


@pytest.mark.django_db
class TestReadOnlyAdmins:
    @pytest.mark.parametrize(
        ("admin_cls", "model"),
        [
            (MCPQueryLogAdmin, MCPQueryLog),
            (MCPAuthRejectionLogAdmin, MCPAuthRejectionLog),
        ],
    )
    def test_admin_is_read_only(self, admin_cls, model):
        ma = admin_cls(model, django_admin.site)
        request = RequestFactory().get("/")
        assert ma.has_add_permission(request) is False
        assert ma.has_change_permission(request) is False
        assert ma.has_delete_permission(request) is False

    def test_queries_of_one_client(self, admin_client):
        for name in ("mcp-sql-one", "mcp-sql-two"):
            MCPQueryLog.objects.create(
                user=UserFactory(),
                raw_sql="SELECT 1",
                started_at=timezone.now(),
                application_name=name,
            )
        url = reverse("admin:mcp_sql_mcpquerylog_changelist")
        page = admin_client.get(url, {"q": "sql-one"}).content.decode()
        assert "mcp-sql-one" in page
        assert "mcp-sql-two" not in page


@pytest.mark.django_db
class TestUsageSummaryView:
    def _url(self):
        return reverse("admin:mcp_sql_usage_summary")

    def test_redirects_anonymous(self, client):
        # `admin_view` → staff_member_required → redirect to admin login.
        resp = client.get(self._url())
        assert resp.status_code == HTTPStatus.FOUND

    def test_returns_200_for_superuser(self, admin_client, mcp_mfa_on):
        resp = admin_client.get(self._url())
        assert resp.status_code == HTTPStatus.OK

    def test_staff_without_view_permission_gets_403(
        self, client, mcp_mfa_on, mcp_user_factory
    ):
        # `admin_view` lets any staff member in; the explicit
        # `has_view_permission` guard is what keeps the per-user volume data
        # behind the audit-log view permission this user lacks.
        staff = mcp_user_factory(is_active=True, is_staff=True)
        client.force_login(staff)
        resp = client.get(self._url())
        assert resp.status_code == HTTPStatus.FORBIDDEN

    def test_aggregates_per_user_per_window(self, admin_client, mcp_mfa_on):
        user = UserFactory()
        now = timezone.now()

        def _q(decision, when, **returned):
            MCPQueryLog.objects.create(
                user=user,
                decision=decision,
                raw_sql="SELECT 1",
                started_at=when,
                **returned,
            )

        # within 1h: 3 allowed + 2 rejected
        _q(MCPQueryLog.DECISION_ALLOWED, now, row_count=1200, result_bytes=3000)
        _q(MCPQueryLog.DECISION_ALLOWED, now, result_bytes=72)  # it failed
        _q(MCPQueryLog.DECISION_ALLOWED, now)  # a metadata tool
        for _ in range(2):
            _q(MCPQueryLog.DECISION_REJECTED, now)
        # 2h ago: in 24h + 7d but NOT 1h
        two_hours_ago = now - timedelta(hours=2)
        _q(MCPQueryLog.DECISION_ALLOWED, two_hours_ago, row_count=5, result_bytes=50)
        # 8 days ago: outside every window
        _q(MCPQueryLog.DECISION_ALLOWED, now - timedelta(days=8))
        # one auth-rejection now (counts in every window)
        MCPAuthRejectionLog.objects.create(
            user=user,
            reason=AuthRejectionReason.NO_PERM,
            started_at=now,
        )

        resp = admin_client.get(self._url())
        rows = resp.context["usage"][0]["rows"]
        row = next(r for r in rows if r["label"] == user.get_username())
        # cells aligned to (1h, 24h, 7d); the 8-day row is excluded everywhere.
        hour = {"allowed": 3, "rejected": 2, "auth": 1, "rows": 1200, "bytes": 3072}
        hour |= {"row_bytes": 3000, "tools": 0}  # without the failed one
        longer = {**hour, "allowed": 4, "rows": 1205, "bytes": 3122}
        longer["row_bytes"] = 3050
        assert row["cells"] == [hour, longer, longer]
        html = resp.content.decode()
        assert "<td>1,200</td>" in html
        assert "<td>3.0\xa0KB</td>" in html
        assert "tool calls</th>" not in html  # no tool surfaces here
        assert html.count('<th colspan="5">') == 4

    def test_tool_calls_have_their_own_column(
        self, admin_client, mcp_mfa_on, tool_surface
    ):
        user = UserFactory()
        for profile, decision, times in (
            ("default", MCPQueryLog.DECISION_ALLOWED, 1),
            ("", MCPQueryLog.DECISION_ALLOWED, 1),  # from before profiles
            ("default", MCPQueryLog.DECISION_REJECTED, 3),
            (SURFACE_NAME, MCPQueryLog.DECISION_ALLOWED, 40),
            (SURFACE_NAME, MCPQueryLog.DECISION_REJECTED, 7),  # over CALL_LIMIT
        ):
            for _ in range(times):
                MCPQueryLog.objects.create(
                    user=user,
                    profile=profile,
                    decision=decision,
                    raw_sql="x",
                    started_at=timezone.now(),
                )
        resp = admin_client.get(self._url())
        for table in resp.context["usage"]:
            (row,) = table["rows"]
            for cell in row["cells"]:
                assert (cell["allowed"], cell["rejected"], cell["tools"]) == (2, 3, 47)
        assert resp.context["alerts"]["measures"][-1] == ("tool_calls", [100, 300])
        html = resp.content.decode()
        # Each value under its own header, and the month's table is the second one.
        headers = ["allowed", "rejected", "auth-rej", "tool\xa0calls", "rows", "bytes"]
        tables = html[html.index("run_query") : html.index("alert</h2>")]
        cells = re.findall(r"<t[hd]>([^<]*)</t[hd]>", tables)
        cells = [cell.replace(" ", "\xa0") for cell in cells]
        values = ["2", "3", "0", "47", "0", "0\xa0bytes"]
        label = user.get_username()
        assert cells == [*headers * 3, label, *values * 3, *headers, label, *values]
        assert html.index('colspan="6">7d') < html.index("One month</h2>")
        assert html.count('<th colspan="6">') == 4

    def _month(self, client, month):
        resp = client.get(self._url(), {"month": month})
        assert resp.status_code == HTTPStatus.OK
        return resp

    @pytest.mark.parametrize("use_tz", [True, False])
    def test_month_has_its_boundaries_in_local_time(
        self, admin_client, mcp_mfa_on, settings, use_tz
    ):
        settings.USE_TZ = use_tz
        settings.TIME_ZONE = "Europe/Berlin"
        user = UserFactory()

        def _at(*args):
            when = datetime(*args)  # noqa: DTZ001
            return timezone.make_aware(when) if use_tz else when

        for when, rows in (
            (_at(2025, 11, 30, 23, 59, 59), 1),
            (_at(2025, 12, 1), 10),
            (_at(2025, 12, 31, 23, 59, 59), 100),
            (_at(2026, 1, 1), 1000),
        ):
            MCPQueryLog.objects.create(
                user=user,
                decision=MCPQueryLog.DECISION_ALLOWED,
                raw_sql="SELECT 1",
                started_at=when,
                row_count=rows,
            )
            MCPAuthRejectionLog.objects.create(
                user=user, reason=AuthRejectionReason.NO_PERM, started_at=when
            )
        resp = self._month(admin_client, "2025-12")
        recent, month = resp.context["usage"]
        assert recent["labels"] == ["1h", "24h", "7d"]
        assert month["labels"] == ["2025-12"]
        (row,) = month["rows"]
        assert [(cell["rows"], cell["auth"]) for cell in row["cells"]] == [(110, 2)]

    def test_selected_month_stays_selected(self, admin_client, mcp_mfa_on):
        html = " ".join(self._month(admin_client, "1999-05").content.decode().split())
        assert '<option value="1999-05" selected>1999-05</option>' in html

    @pytest.mark.parametrize(
        "month",
        [
            "",
            "x",
            "2026-13",
            "2026-1",
            "0000-01",
            "9999-12",
            "2026-12\n",
            "\uff12026-12",
        ],
    )
    def test_anything_else_is_the_current_month(self, admin_client, mcp_mfa_on, month):
        resp = self._month(admin_client, month)
        this_month = timezone.localdate().strftime("%Y-%m")
        assert resp.context["usage"][1]["labels"] == [this_month]

    @pytest.mark.parametrize("month", ["0001-01", "9999-11"])
    def test_extreme_month_is_empty(self, admin_client, mcp_mfa_on, month):
        usage = self._month(admin_client, month).context["usage"]
        assert usage[1] == {"labels": [month], "col_count": 6, "rows": []}

    def test_offers_the_last_12_months_of_local_time(self, settings):
        settings.TIME_ZONE = "Europe/Berlin"
        # Already February there.
        months = _last_months(datetime(2026, 1, 31, 23, 30, tzinfo=UTC))
        assert (len(months), months[:3], months[-1]) == (
            12,
            ["2026-02", "2026-01", "2025-12"],
            "2025-03",
        )

    def _set_alerts(self, settings, thresholds):
        settings.MCP_SQL = {
            **settings.MCP_SQL,
            "VOLUME_ALERT_THRESHOLDS": thresholds,
        }

    def test_explains_your_limits_in_your_rows(
        self, admin_client, mcp_mfa_on, settings
    ):
        self._set_alerts(settings, {"allowed": {}, "bytes": {90: 2048}})
        now = timezone.now()
        for when, rows, size in (
            (now, 30, 600),
            (now, 10, 1000),
            (now, None, 900),
            (now, None, None),
            (
                now.replace(year=2025, month=3, day=15),
                1,
                5000,
            ),  # in the month
        ):
            MCPQueryLog.objects.create(
                user=UserFactory(),
                decision=MCPQueryLog.DECISION_ALLOWED,
                raw_sql="SELECT 1",
                started_at=when,
                row_count=rows,
                result_bytes=size,
            )
        resp = self._month(admin_client, "2025-03")
        assert resp.context["alerts"] == {
            "windows": ["90s", "1h", "24h"],
            "measures": [
                ("allowed", [None, None, None]),
                ("rejected", [None, 50, 150]),
                ("rows", [None, 2_000, 6_000]),
                ("bytes", [2048, None, None]),
            ],
        }
        assert resp.context["sizes"] == {
            "amounts": [2048],
            "comparisons": [
                ("Your average row (40 bytes)", [51]),  # 1,600 bytes in 40 rows
                ("Contacts: name, e-mail, phone, address", [16]),
                ("Pages of text", [1]),
            ],
        }

    def test_all_alerts_off(self, admin_client, mcp_mfa_on, settings):
        off = {measure: {} for measure in DEFAULTS["VOLUME_ALERT_THRESHOLDS"]}
        self._set_alerts(settings, off)
        resp = admin_client.get(self._url())
        assert "All alerts are off." in resp.content.decode()
        assert resp.context["sizes"]["amounts"] == [1024 * 1024]

    def test_readme_has_the_page_s_numbers(
        self, admin_client, mcp_mfa_on, settings, tool_surface
    ):
        self._set_alerts(settings, {})
        html = admin_client.get(self._url()).content.decode().replace("\xa0", " ")
        page = [
            re.findall(r"<t[dh]>\s*(.*?)\s*</t[dh]>", row)
            for row in re.findall(
                r"<tr>(.*?)</tr>", html[html.index("When you get an alert") :], re.S
            )
        ]
        readme = (Path(__file__).parent.parent / "README.md").read_text()
        section = readme[readme.index("When you get an alert") :]
        tables = section[: section.index("These are estimates.")]
        for theirs, ours in (("1 hour", "1h"), ("24 hours", "24h"), (" KB", ".0 KB")):
            tables = tables.replace(theirs, ours)
        assert page == [
            line.split(" | ") for line in re.findall(r"^\| (.*) \|$", tables, re.M)
        ]

    def test_changelist_links_to_summary(self, admin_client, mcp_mfa_on):
        resp = admin_client.get(reverse("admin:mcp_sql_mcpquerylog_changelist"))
        assert reverse("admin:mcp_sql_usage_summary").encode() in resp.content
