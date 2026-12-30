"""Refresh tokens: off by default, hard-capped from the consent when on
(`MCP_SQL["REFRESH_TOKEN_MAX_AGE_SECONDS"]`)."""

import hashlib
import secrets
import threading
import time
import uuid
from datetime import timedelta
from http import HTTPStatus
from importlib import import_module

import pytest
from django.db import connection
from django.db import connections
from django.db import transaction
from django.db.migrations import RunSQL
from django.db.models.query import QuerySet
from django.db.models.sql import DeleteQuery
from django.test import Client
from django.urls import reverse
from django.utils import timezone
from mcp_sql.models import MCPRefreshTokenFamily
from mcp_sql.oauth import MCPOAuth2Validator
from mcp_sql.signals import _revoke_and_audit
from mcp_sql.tests.conftest import SURFACE_SCOPE
from mcp_sql.tests.oauth_flow import LOOPBACK
from mcp_sql.tests.oauth_flow import consent
from mcp_sql.tests.oauth_flow import exchange
from mcp_sql.tests.oauth_flow import refresh
from mcp_sql.tests.oauth_flow import sign_in
from mcp_sql.views.oauth_token import MCPTokenView
from oauth2_provider.models import AccessToken
from oauth2_provider.models import Application
from oauth2_provider.models import Grant
from oauth2_provider.models import RefreshToken
from oauth2_provider.models import clear_expired

CAP = 3600


def _turn_on(settings) -> None:
    settings.OAUTH2_PROVIDER = {
        **settings.OAUTH2_PROVIDER,
        "REFRESH_TOKEN_REUSE_PROTECTION": True,
    }
    settings.MCP_SQL = {**settings.MCP_SQL, "REFRESH_TOKEN_MAX_AGE_SECONDS": CAP}


@pytest.fixture
def refresh_on(settings):
    _turn_on(settings)


def _logout(user) -> None:
    _revoke_and_audit(
        user=user, client_ip=None, started_at=timezone.now(), reason="session_logout"
    )


def _refused(response) -> bool:
    return (
        response.status_code == HTTPStatus.BAD_REQUEST
        and response.json()["error"] == "invalid_grant"
    )


def _family(refresh_token: str) -> MCPRefreshTokenFamily:
    checksum = hashlib.sha256(refresh_token.encode()).hexdigest()
    row = RefreshToken.objects.get(token_checksum=checksum)
    return MCPRefreshTokenFamily.objects.get(token_family=row.token_family)


def _age(refresh_token: str, seconds: int) -> None:
    family = _family(refresh_token)
    family.consented_at = timezone.now() - timedelta(seconds=seconds)
    family.save()


def _legacy_refresh_token(user, app, access_token) -> str:
    """One stored without a consent record, as 0.1.0b6 stored them."""
    raw = secrets.token_urlsafe(32)
    RefreshToken.objects.create(
        user=user, token=raw, application=app, access_token=access_token
    )
    return raw


@pytest.mark.django_db
@pytest.mark.usefixtures("mcp_app", "mcp_mfa_on")
class TestOff:
    def test_none_is_issued(self, client, mcp_user):
        assert "refresh_token" not in sign_in(client, mcp_user)
        assert not RefreshToken.objects.exists()
        assert not MCPRefreshTokenFamily.objects.exists()

    def test_one_issued_earlier_is_refused(
        self, client, mcp_user, mcp_app, mcp_access_token
    ):
        raw = _legacy_refresh_token(mcp_user, mcp_app, mcp_access_token)
        assert _refused(refresh(client, raw))
        assert AccessToken.objects.filter(user=mcp_user).count() == 1

    def test_one_issued_while_on_is_refused_once_off(self, client, mcp_user, settings):
        off = settings.MCP_SQL
        _turn_on(settings)
        body = sign_in(client, mcp_user)
        settings.MCP_SQL = off
        assert _refused(refresh(client, body["refresh_token"]))


@pytest.mark.django_db
@pytest.mark.usefixtures("mcp_app", "mcp_mfa_on", "refresh_on")
class TestOn:
    def test_advertised(self, client):
        both = ["authorization_code", "refresh_token"]
        metadata = client.get(reverse("oauth_authorization_server_metadata")).json()
        assert metadata["grant_types_supported"] == both
        for requested in (both, ["authorization_code"]):
            response = client.post(
                reverse("oauth_dynamic_client_registration"),
                data={"redirect_uris": [LOOPBACK], "grant_types": requested},
                content_type="application/json",
            )
            assert response.json()["grant_types"] == requested

    def test_refresh_rotates_whatever_dot_says(self, client, mcp_user, settings):
        settings.OAUTH2_PROVIDER = {
            **settings.OAUTH2_PROVIDER,
            "ROTATE_REFRESH_TOKEN": False,
        }
        first = sign_in(client, mcp_user)
        response = refresh(client, first["refresh_token"])
        assert response.status_code == HTTPStatus.OK, response.content
        second = response.json()
        assert second["refresh_token"] != first["refresh_token"]
        assert second["access_token"] != first["access_token"]
        assert second["scope"] == "mcp:sql"
        assert _family(second["refresh_token"]) == _family(first["refresh_token"])

    def test_cap_runs_from_the_consent_across_rotations(self, client, mcp_user):
        first = sign_in(client, mcp_user)
        _age(first["refresh_token"], CAP - 60)
        second = refresh(client, first["refresh_token"])
        assert second.status_code == HTTPStatus.OK, second.content
        # Freshly minted, but the chain is as old as its consent.
        token = second.json()["refresh_token"]
        _age(token, CAP + 1)
        assert _refused(refresh(client, token))

    def test_no_access_token_outlives_the_cap(self, client, mcp_user):
        first = sign_in(client, mcp_user)
        assert CAP - 5 <= first["expires_in"] <= CAP  # DOT's would be 6 h
        _age(first["refresh_token"], CAP - 60)
        second = refresh(client, first["refresh_token"]).json()
        assert 50 <= second["expires_in"] <= 60
        row = AccessToken.objects.get(user=mcp_user)
        assert row.expires <= timezone.now() + timedelta(seconds=60)

    def test_a_refresh_at_the_very_end_of_the_cap_is_refused(self, client, mcp_user):
        token = sign_in(client, mcp_user)["refresh_token"]
        family = _family(token)
        family.consented_at = timezone.now() - timedelta(seconds=CAP - 0.9)
        family.save()
        assert _refused(refresh(client, token))

    def test_an_idle_limit_shorter_than_the_cap(self, client, mcp_user, settings):
        """It ends an unused chain; `cleartokens` leaves one in use alone, and
        with it the cap."""
        idle = CAP // 4
        settings.OAUTH2_PROVIDER = {
            **settings.OAUTH2_PROVIDER,
            "REFRESH_TOKEN_EXPIRE_SECONDS": idle,
        }
        spent = sign_in(client, mcp_user)["refresh_token"]
        token = refresh(client, spent).json()["refresh_token"]
        RefreshToken.objects.filter(revoked__isnull=False).update(
            revoked=timezone.now() - timedelta(seconds=idle + 1)
        )
        clear_expired()
        assert _refused(refresh(client, spent))
        response = refresh(client, token)
        assert response.status_code == HTTPStatus.OK, response.content
        token = response.json()["refresh_token"]

        AccessToken.objects.update(expires=timezone.now() - timedelta(seconds=idle + 1))
        assert _refused(refresh(client, token))
        AccessToken.objects.update(expires=timezone.now())
        _age(token, CAP + 1)
        assert _refused(refresh(client, token))

    def test_a_password_grant_gets_none(self, client, mcp_user):
        """No consent behind it, so nothing to count the cap from."""
        Application.objects.create(
            name="mcp-sql-password",
            client_id="mcp-sql-password",
            client_type=Application.CLIENT_PUBLIC,
            authorization_grant_type=Application.GRANT_PASSWORD,
        )
        mcp_user.set_password("pw")
        mcp_user.save()
        response = client.post(
            reverse("token"),
            {
                "grant_type": "password",
                "username": mcp_user.get_username(),
                "password": "pw",
                "client_id": "mcp-sql-password",
            },
        )
        assert response.status_code == HTTPStatus.OK, response.content
        assert "refresh_token" not in response.json()
        assert not RefreshToken.objects.exists()

    def test_one_without_a_consent_record_is_refused(
        self, client, mcp_user, mcp_app, mcp_access_token
    ):
        raw = _legacy_refresh_token(mcp_user, mcp_app, mcp_access_token)
        assert _refused(refresh(client, raw))

    def test_second_use_revokes_that_chain_only(self, client, mcp_user):
        other = sign_in(client, mcp_user)
        first = sign_in(client, mcp_user)
        second = refresh(client, first["refresh_token"]).json()
        assert _refused(refresh(client, first["refresh_token"]))
        assert _refused(refresh(client, second["refresh_token"]))
        checksum = hashlib.sha256(second["access_token"].encode()).hexdigest()
        assert not AccessToken.objects.filter(token_checksum=checksum).exists()
        assert refresh(client, other["refresh_token"]).status_code == HTTPStatus.OK

    def test_an_exchange_prunes_records_past_the_cap(self, client, mcp_user):
        stale = sign_in(client, mcp_user)
        _age(stale["refresh_token"], CAP + 1)
        live = sign_in(client, mcp_user)
        assert MCPRefreshTokenFamily.objects.get() == _family(live["refresh_token"])

    def test_logout_ends_the_chain(self, client, mcp_user):
        body = sign_in(client, mcp_user)
        consent(client, mcp_user)
        _logout(mcp_user)
        for model in (AccessToken, RefreshToken, Grant, MCPRefreshTokenFamily):
            assert not model.objects.exists(), model
        assert _refused(refresh(client, body["refresh_token"]))

    @pytest.mark.parametrize("lost", ["active", "permission"])
    def test_a_user_without_access_loses_the_chain(
        self, client, mcp_user, use_mcp_perm, lost
    ):
        token = sign_in(client, mcp_user)["refresh_token"]

        def set_access(on):
            if lost == "active":
                type(mcp_user).objects.filter(pk=mcp_user.pk).update(is_active=on)
            elif on:
                mcp_user.user_permissions.add(use_mcp_perm)
            else:
                mcp_user.user_permissions.remove(use_mcp_perm)

        set_access(False)
        assert _refused(refresh(client, token))
        assert not AccessToken.objects.exists()
        # Access given back does not bring the old sign-in back.
        set_access(True)
        assert _refused(refresh(client, token))
        assert "refresh_token" in sign_in(client, mcp_user)

    def test_logout_leaves_other_applications_alone(self, client, mcp_user):
        app = Application.objects.create(
            name="other-app",
            client_id="other",
            client_type=Application.CLIENT_PUBLIC,
            authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
            redirect_uris=LOOPBACK,
        )
        code = Grant.objects.create(
            user=mcp_user,
            application=app,
            code="other",
            expires=timezone.now() + timedelta(minutes=1),
            redirect_uri=LOOPBACK,
        )
        token = RefreshToken.objects.create(
            user=mcp_user,
            application=app,
            token=secrets.token_urlsafe(),
            token_family=uuid.uuid4(),
        )
        sign_in(client, mcp_user)
        _logout(mcp_user)
        assert list(Grant.objects.all()) == [code]
        assert list(RefreshToken.objects.all()) == [token]

    def test_logout_leaves_other_users_alone(
        self, client, mcp_user, mcp_user_factory, use_mcp_perm
    ):
        other = mcp_user_factory()
        other.user_permissions.add(use_mcp_perm)
        body = sign_in(client, other)
        sign_in(Client(), mcp_user)
        _logout(mcp_user)
        assert refresh(client, body["refresh_token"]).status_code == HTTPStatus.OK


@pytest.mark.django_db
def test_migration_hides_the_consent_records_from_the_read_role():
    """`ALTER DEFAULT PRIVILEGES` may have granted SELECT when the table was
    created. Tests run without migrations, so run this one's SQL here."""
    migration = import_module("mcp_sql.migrations.0013_refresh_token_family")
    table = MCPRefreshTokenFamily._meta.db_table
    with connection.cursor() as cursor:
        cursor.execute(f"GRANT SELECT ON {table} TO mcp_readonly_role")
        for operation in migration.Migration.operations:
            if isinstance(operation, RunSQL):
                cursor.execute(operation.sql)
        cursor.execute(
            "SELECT has_table_privilege('mcp_readonly_role', %s, 'SELECT')", [table]
        )
        assert cursor.fetchone() == (False,)


@pytest.mark.usefixtures("mcp_app", "mcp_mfa_on", "refresh_on")
def test_a_surface_token_keeps_its_scope_across_a_refresh(
    client, tool_surface, surface_user
):
    body = sign_in(client, surface_user, SURFACE_SCOPE)
    response = refresh(client, body["refresh_token"])
    assert response.status_code == HTTPStatus.OK, response.content
    assert response.json()["scope"] == SURFACE_SCOPE


# --- Races ------------------------------------------------------------------

_WAIT = 15  # seconds, for any single step


class _Worker(threading.Thread):
    """Runs `target` on its own database connection. With `pause_at` (a
    method `pausable` patches), it stops on entering that method until `go`
    is set."""

    def __init__(self, target, pause_at: str | None = None) -> None:
        super().__init__(daemon=True)
        self.target, self.pause_at = target, pause_at
        self.paused, self.go = threading.Event(), threading.Event()
        self.result: object = None

    def run(self) -> None:
        try:
            self.result = self.target()
        except Exception as exc:  # noqa: BLE001 — shown by the test's assert
            self.result = exc
        finally:
            connections.close_all()

    def start_and_pause(self) -> None:
        self.start()
        assert self.paused.wait(_WAIT), self.result

    def finish(self):
        self.go.set()
        self.join(_WAIT)
        assert not self.is_alive()
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


_CODE_CHECKS = (
    "get_code_challenge",
    "get_code_challenge_method",
    "confirm_redirect_uri",
)


@pytest.fixture
def pausable(monkeypatch):
    def install(owner, name, applies=lambda self: True):
        real = getattr(owner, name)

        def method(self, *args, **kwargs):
            worker = threading.current_thread()
            if (
                isinstance(worker, _Worker)
                and worker.pause_at == name
                and applies(self)
            ):
                worker.paused.set()
                worker.go.wait(_WAIT)
            return real(self, *args, **kwargs)

        monkeypatch.setattr(owner, name, method)

    for name in _CODE_CHECKS:  # the code was found
        install(MCPOAuth2Validator, name)
    # Validated, transaction not yet open.
    install(MCPOAuth2Validator, "save_bearer_token")
    # Inside the transaction, source locked.
    install(MCPOAuth2Validator, "_create_access_token")
    # The logout, about to delete access tokens.
    install(QuerySet, "delete", lambda qs: qs.model is AccessToken)
    # `cleartokens`, holding the access token of a spent refresh token.
    install(DeleteQuery, "delete_batch", lambda query: query.model is RefreshToken)


def _wait_for_a_blocked_backend(*, unless: threading.Event | None = None) -> None:
    deadline = time.monotonic() + _WAIT
    while time.monotonic() < deadline:
        if unless is not None and unless.is_set():
            return
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = "
                "current_database() AND wait_event_type = 'Lock'"
            )
            if cursor.fetchone()[0]:
                return
        time.sleep(0.01)
    pytest.fail("nothing blocked on a lock")


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("mcp_app", "mcp_mfa_on", "pausable")
class TestRaces:
    @pytest.fixture(params=["exchange", "exchange-refresh-off", "refresh"])
    def token_request(self, request, settings, client, mcp_user):
        """A token request about to be sent, by a client that signed in."""
        if request.param != "exchange-refresh-off":
            _turn_on(settings)
        if request.param == "refresh":
            token = sign_in(client, mcp_user)["refresh_token"]
            return lambda: refresh(Client(), token)
        code, verifier = consent(client, mcp_user)
        return lambda: exchange(Client(), code, verifier)

    def test_logout_after_validation_refuses_the_request(self, token_request, mcp_user):
        worker = _Worker(token_request, "save_bearer_token")
        worker.start_and_pause()
        _logout(mcp_user)
        assert _refused(worker.finish())
        assert not AccessToken.objects.exists()
        assert not RefreshToken.objects.exists()

    def test_logout_during_the_save_deletes_the_new_tokens(
        self, token_request, mcp_user
    ):
        worker = _Worker(token_request, "_create_access_token")
        worker.start_and_pause()
        logout = _Worker(lambda: _logout(mcp_user))
        logout.start()
        _wait_for_a_blocked_backend()
        worker.finish()
        logout.finish()
        assert not AccessToken.objects.exists()
        assert not RefreshToken.objects.exists()

    def test_logout_right_after_the_save_refuses_the_request(
        self, token_request, mcp_user, monkeypatch
    ):
        """Before DOT's view reads the committed access token back."""
        real = MCPTokenView.create_token_response

        def then_logout(view, request):
            result = real(view, request)
            _logout(mcp_user)
            return result

        monkeypatch.setattr(MCPTokenView, "create_token_response", then_logout)
        response = token_request()
        assert _refused(response)
        assert response["Content-Type"] == "application/json"
        assert response["Cache-Control"] == "no-store"
        assert not AccessToken.objects.exists()
        assert not RefreshToken.objects.exists()

    def test_an_exchange_skips_a_locked_record_when_pruning(
        self, client, mcp_user, settings
    ):
        _turn_on(settings)
        stale = sign_in(client, mcp_user)["refresh_token"]
        _age(stale, CAP + 1)
        code, verifier = consent(client, mcp_user)
        worker = _Worker(lambda: exchange(Client(), code, verifier))
        with transaction.atomic():
            MCPRefreshTokenFamily.objects.select_for_update().get()
            worker.start()
            worker.join(_WAIT)
            waited = worker.is_alive()
        assert worker.finish().status_code == HTTPStatus.OK
        assert not waited

    @pytest.mark.parametrize("check", _CODE_CHECKS)
    def test_logout_between_the_code_checks_refuses_the_exchange(
        self, client, mcp_user, check
    ):
        code, verifier = consent(client, mcp_user)
        worker = _Worker(lambda: exchange(Client(), code, verifier), check)
        worker.start_and_pause()
        _logout(mcp_user)
        assert _refused(worker.finish())

    def test_a_second_refresh_during_the_logout_mints_nothing(
        self, client, mcp_user, settings
    ):
        """The logout waits for one refresh; the next one in the chain starts
        while it is deleting."""
        _turn_on(settings)
        token = sign_in(client, mcp_user)["refresh_token"]
        first = _Worker(lambda: refresh(Client(), token), "_create_access_token")
        first.start_and_pause()
        logout = _Worker(lambda: _logout(mcp_user), "delete")
        logout.start()
        _wait_for_a_blocked_backend()
        token = first.finish().json()["refresh_token"]
        assert logout.paused.wait(_WAIT)
        second = _Worker(lambda: refresh(Client(), token), "_create_access_token")
        second.start()
        _wait_for_a_blocked_backend(unless=second.paused)
        logout.go.set()
        logout.join(0.5)  # finishes here only if `second` holds nothing
        assert _refused(second.finish())
        logout.finish()
        assert not AccessToken.objects.exists()
        assert not RefreshToken.objects.exists()

    def test_logout_while_cleartokens_runs(self, client, mcp_user, settings):
        """`cleartokens` deletes a spent refresh token, access token first."""
        _turn_on(settings)
        settings.OAUTH2_PROVIDER = {
            **settings.OAUTH2_PROVIDER,
            "REFRESH_TOKEN_EXPIRE_SECONDS": CAP,
        }
        refresh(client, sign_in(client, mcp_user)["refresh_token"])
        RefreshToken.objects.filter(revoked__isnull=False).update(
            revoked=timezone.now() - timedelta(seconds=CAP + 1)
        )
        cleaner = _Worker(clear_expired, "delete_batch")
        cleaner.start_and_pause()
        logout = _Worker(lambda: _logout(mcp_user))
        logout.start()
        _wait_for_a_blocked_backend()
        cleaner.finish()
        logout.finish()
        assert not AccessToken.objects.exists()
        assert not RefreshToken.objects.exists()

    def test_concurrent_uses_of_one_token_revoke_the_chain(
        self, client, mcp_user, settings
    ):
        """Both validated before either saved. Hashed storage cannot hand the
        later one the tokens already issued, so it counts as a second use."""
        _turn_on(settings)
        token = sign_in(client, mcp_user)["refresh_token"]
        early = _Worker(lambda: refresh(Client(), token), "save_bearer_token")
        late = _Worker(lambda: refresh(Client(), token), "save_bearer_token")
        early.start_and_pause()
        late.start_and_pause()
        issued = early.finish()
        assert issued.status_code == HTTPStatus.OK, issued.content
        assert _refused(late.finish())
        assert not AccessToken.objects.exists()
        assert _refused(refresh(client, issued.json()["refresh_token"]))
