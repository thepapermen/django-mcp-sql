"""Requests that broke the OAuth endpoints, or got past them, in 0.2.0b1.

Most of these endpoints answer callers who are not signed in.
"""

import base64
import json
import secrets
from datetime import timedelta
from http import HTTPStatus
from threading import Thread
from types import ModuleType
from types import SimpleNamespace

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import make_password
from django.db import connections
from django.db import transaction
from django.db.models.signals import post_save
from django.db.models.signals import pre_save
from django.test import Client
from django.test.client import BOUNDARY
from django.test.client import MULTIPART_CONTENT
from django.test.client import encode_multipart
from django.urls import include
from django.urls import path
from django.urls import reverse
from django.utils import timezone
from mcp_sql import signals
from mcp_sql.consts import client_name_suffix
from mcp_sql.consts import is_loopback_redirect
from mcp_sql.consts import is_mcp_application
from mcp_sql.consts import is_mcp_application_name
from mcp_sql.models import CLIENT_REDIRECT_MAX_LENGTH
from mcp_sql.models import AuditedClient
from mcp_sql.models import MCPAuthRejectionLog
from mcp_sql.models import MCPQueryLog
from mcp_sql.oauth import _password_unchanged
from mcp_sql.oauth import _redirect_under_prefix
from mcp_sql.tests.oauth_flow import LOOPBACK
from mcp_sql.tests.oauth_flow import authorize_params
from mcp_sql.tests.oauth_flow import consent
from mcp_sql.tests.oauth_flow import exchange
from mcp_sql.tests.oauth_flow import pkce_pair
from mcp_sql.tests.oauth_flow import redirect_query
from mcp_sql.tests.oauth_flow import sign_in
from mcp_sql.tests.testapp.models import Employee
from mcp_sql.tests.testapp.models import Person
from mcp_sql.tests.testapp.models import SSOUser
from mcp_sql.tests.testapp.models import UserProxy
from mcp_sql.views.oauth_authorize import MCPAuthorizationView
from mcp_sql.views.oauth_authorize import _client_destination
from oauth2_provider.models import AccessToken
from oauth2_provider.models import Application
from oauth2_provider.models import Grant
from oauth2_provider.oauth2_validators import OAuth2Validator

pytestmark = [pytest.mark.django_db, pytest.mark.usefixtures("_isolated_mcp_cache")]

PASSWORD = "correct horse battery"
SELF_REGISTERED = "mcp-sql-" + "a" * 22


def _register(client, **body):
    body = {"redirect_uris": [LOOPBACK], **body}
    return client.post(
        reverse("oauth_dynamic_client_registration"),
        json.dumps(body),
        content_type="application/json",
    )


def _application(name=SELF_REGISTERED, redirect_uris=LOOPBACK, **fields):
    return Application.objects.create(
        name=name,
        client_id=name,
        client_type=Application.CLIENT_PUBLIC,
        authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
        redirect_uris=redirect_uris,
        **fields,
    )


def _token(user, application):
    return AccessToken.objects.create(
        user=user,
        token="t" + secrets.token_urlsafe(16),
        application=application,
        expires=timezone.now() + timedelta(hours=1),
        scope="mcp:sql",
    )


def _list_tables(client, token, **extra):
    return client.post(
        reverse("mcp_sql_endpoint"),
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "list_tables", "arguments": {}},
            }
        ),
        content_type="application/json",
        headers={
            "authorization": f"Bearer {token}",
            "accept": "application/json, text/event-stream",
        },
        **extra,
    )


@pytest.fixture
def signed_in(client, mcp_user, mcp_app, mcp_mfa_on, mcp_active_session):
    client.force_login(mcp_user)
    return client


class TestLoopbackRedirect:
    @pytest.mark.parametrize(
        "uri",
        [
            "http://127.0.0.1",
            "http://127.0.0.1/",
            "http://localhost:8080/callback",
            "http://[::1]:65535/cb?x=1&y=%20",
            "http://127.0.0.1?x=1",
        ],
    )
    def test_accepted(self, client, uri):
        assert is_loopback_redirect(uri)
        assert _register(client, redirect_uris=[uri]).status_code == HTTPStatus.CREATED

    @pytest.mark.parametrize(
        "uri",
        [
            *(
                f"http://127.0.0.1/cb{space}http://evil.example/"
                for space in " \t\n\r\x0b\x0c\x1c\x1f\x85\xa0\u2003\u2028"
            ),
            " http://127.0.0.1/",
            "http://127.0.0.1/\n",
            "http://127.0.0.1/\x00",
            "http://127.0.0.1/caf\xe9",
            "http://127.0.0.1@evil.example/",
            "http://evil.example@127.0.0.1/",
            "http://127.0.0.1:80@evil.example/",
            "http://127.0.0.1\\@evil.example/",
            "http://127.0.0.1/a\\b",
            "http://127.0.0.1#@evil.example/",
            "http://127.0.0.1/#f",
            "http://127.0.0.1.evil.example/",
            "http://localhost.evil.example/",
            "http://127.0.0.1:99999/",
            "http://127.0.0.1:/",
            "http://127.0.0.1:8o/",
            "http://127.0.0.1:\u0661/",
            "http://[::1/",
            "http://[::2]/",
            "http://127.0.0.2/",
            "http://0.0.0.0/",
            "HTTP://127.0.0.1/",
            "https://127.0.0.1/",
            "//127.0.0.1/",
            "",
        ],
    )
    def test_refused(self, client, uri):
        assert not is_loopback_redirect(uri)
        response = _register(client, redirect_uris=[uri])
        assert response.status_code == HTTPStatus.BAD_REQUEST
        assert response.json()["error"] == "invalid_redirect_uri"
        assert not Application.objects.exists()

    def test_limits_on_the_list(self, client):
        def answer(uris):
            return _register(client, redirect_uris=uris).status_code

        longest = LOOPBACK + "/" + "a" * (CLIENT_REDIRECT_MAX_LENGTH - 22)
        assert len(longest) == CLIENT_REDIRECT_MAX_LENGTH
        assert answer([LOOPBACK] * 10) == HTTPStatus.CREATED
        assert answer([LOOPBACK] * 11) == HTTPStatus.BAD_REQUEST
        assert answer([longest]) == HTTPStatus.CREATED
        assert answer([longest + "a"]) == HTTPStatus.BAD_REQUEST


class TestClientWithAnAddressElsewhere:
    """One that registered with an older version is refused everywhere."""

    ADDRESSES = LOOPBACK + " http://evil.example/"

    def test_no_consent_page(self, signed_in):
        _application(redirect_uris=self.ADDRESSES)
        for address in self.ADDRESSES.split():
            params = authorize_params(pkce_pair()[1]) | {
                "client_id": SELF_REGISTERED,
                "redirect_uri": address,
            }
            response = signed_in.get(reverse("authorize"), params)
            assert response.status_code == HTTPStatus.BAD_REQUEST
            assert b"Invalid client_id" in response.content

    def test_its_token_is_refused(self, signed_in, mcp_user):
        token = _token(mcp_user, _application(redirect_uris=self.ADDRESSES))
        response = _list_tables(signed_in, token.token)
        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert MCPAuthRejectionLog.objects.get().reason == "bad_application"

    @pytest.mark.parametrize(
        ("name", "redirect_uris", "served"),
        [
            (SELF_REGISTERED, LOOPBACK, True),
            (SELF_REGISTERED, f"{LOOPBACK} http://localhost/", True),
            (SELF_REGISTERED + ".claude", ADDRESSES, False),
            (SELF_REGISTERED, "", False),
            # The operator's own choice of address.
            ("mcp-sql", "https://example.org/cb", True),
            ("mcp-sql-test", LOOPBACK, False),
        ],
    )
    def test_is_mcp_application(self, mcp_app, name, redirect_uris, served):
        application = Application(name=name, redirect_uris=redirect_uris)
        assert is_mcp_application(application) is served


@pytest.mark.usefixtures("mcp_mfa_on")
class TestRefresh:
    """The consumer's own clients share `/o/token/`."""

    @pytest.fixture(autouse=True)
    def _refresh_tokens_on(self, settings):
        settings.MCP_SQL = {
            **settings.MCP_SQL,
            "REFRESH_TOKEN_MAX_AGE_SECONDS": 3600,
        }

    @pytest.mark.parametrize(
        ("name", "redirect_uris", "status"),
        [
            ("mcp-sql", LOOPBACK, HTTPStatus.OK),
            (SELF_REGISTERED, LOOPBACK, HTTPStatus.OK),
            (
                SELF_REGISTERED,
                f"{LOOPBACK} http://evil.example/",
                HTTPStatus.BAD_REQUEST,
            ),
            ("a client of the project", "https://example.org/cb", HTTPStatus.OK),
        ],
    )
    def test_refresh(self, client, mcp_user, mcp_app, name, redirect_uris, status):  # noqa: PLR0913
        refresh_token = sign_in(client, mcp_user)["refresh_token"]
        Application.objects.filter(pk=mcp_app.pk).update(
            name=name, redirect_uris=redirect_uris
        )
        response = client.post(
            reverse("token"),
            {
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
                "client_id": "mcp-sql",
            },
        )
        assert response.status_code == status, response.content


class TestPasswordGrant:
    @pytest.fixture
    def user(self, mcp_user):
        mcp_user.set_password(PASSWORD)
        mcp_user.save()
        return mcp_user

    def _answer(self, client, user, password, client_id="mcp-sql"):
        response = client.post(
            reverse("token"),
            {
                "grant_type": "password",
                "username": user.get_username(),
                "password": password,
                "client_id": client_id,
            },
        )
        return response.status_code, response.content

    @pytest.mark.parametrize(
        "name",
        [
            "mcp-sql",
            SELF_REGISTERED,
            "mcp-sql-cloud.claude",  # its entry was removed from the settings
            "the project's own app",
        ],
    )
    def test_does_not_tell_whether_the_password_is_right(self, client, user, name):
        if not Application.objects.filter(name=name).exists():
            _application(name)
        right = self._answer(client, user, PASSWORD, name)
        assert right == self._answer(client, user, "wrong", name)
        assert right[0] == HTTPStatus.BAD_REQUEST

    @pytest.mark.parametrize("name", ["mcp-sql", "the project's own app"])
    def test_password_client_that_may_not_sign_in(self, client, user, settings, name):
        """An MCP client whose row was changed, or the grant is off for everyone."""
        if name != "mcp-sql":
            settings.OAUTH2_PROVIDER = {
                **settings.OAUTH2_PROVIDER,
                "COMPLIANT_BCP_RFC9700_PASSWORD_GRANT": True,
            }
        Application.objects.filter(name=name).delete()
        application = _application(name)
        application.authorization_grant_type = Application.GRANT_PASSWORD
        application.save()
        right = self._answer(client, user, PASSWORD, name)
        assert right == self._answer(client, user, "wrong", name)
        assert right[0] == HTTPStatus.BAD_REQUEST

    def test_a_password_client_of_the_project_is_not_affected(self, client, user):
        application = _application("the project's own app")
        application.authorization_grant_type = Application.GRANT_PASSWORD
        application.save()
        right = self._answer(client, user, PASSWORD, application.client_id)
        wrong = self._answer(client, user, "wrong", application.client_id)
        assert b"invalid_grant" in wrong[1]
        assert b"invalid_grant" not in right[1]


class TestMalformedRequests:
    """Each was a 500, most of them without signing in."""

    @pytest.mark.parametrize(
        "body",
        [b"\xff\xfe\x00", b"[" * 60_000, b"{", b'{"redirect_uris": "\xff"}'],
    )
    def test_registration_body(self, client, body):
        response = client.post(
            reverse("oauth_dynamic_client_registration"),
            body,
            content_type="application/json",
        )
        assert response.status_code == HTTPStatus.BAD_REQUEST
        assert response.json()["error"] == "invalid_client_metadata"

    @pytest.mark.parametrize("field", ["grant_types", "response_types"])
    @pytest.mark.parametrize("value", [None, 1, "code", [{}], [["code"]], {"code": 1}])
    def test_registration_lists(self, client, field, value):
        response = _register(client, **{field: value})
        assert response.status_code == HTTPStatus.BAD_REQUEST
        assert response.json()["error"] == "invalid_client_metadata"

    @pytest.mark.parametrize("name", [None, 1, [], {"a": 1}, ""])
    def test_registration_name_that_is_not_one(self, client, name):
        response = _register(client, client_name=name)
        assert response.status_code == HTTPStatus.CREATED
        assert response.json()["client_name"] == "Unnamed MCP client"

    def test_long_name_is_cut_in_the_answer(self, client):
        response = _register(client, client_name="n" * 50_000)
        assert response.json()["client_name"] == "n" * 200

    @pytest.mark.parametrize("view", ["authorize", "token", "revoke-token"])
    @pytest.mark.parametrize("where", ["query", "form", "name", "basic", "unquoted"])
    def test_nul(self, signed_in, view, where):
        url, data, headers = reverse(view), {"client_id": "mcp-sql"}, {}
        if where == "query":
            url += "?client_id=a%00b"
        elif where == "form":
            data["anything"] = "a\x00b"
        elif where == "name":
            data["any\x00thing"] = "a"
        else:
            nul = "%00" if where == "unquoted" else "\x00"
            credentials = base64.b64encode(f"a{nul}b:c".encode()).decode()
            headers["authorization"] = f"bAsIc {credentials}"
        response = signed_in.post(url, data, headers=headers)
        assert response.status_code == HTTPStatus.BAD_REQUEST
        # DOT also has a 400 for these requests, for what they leave out.
        assert response.content == b"Malformed request."

    @pytest.mark.parametrize("credentials", ["", "%%%", "YQ", "YTpi"])
    def test_other_basic_credentials_get_dots_answer(self, client, credentials):
        response = client.post(
            reverse("token"),
            {"grant_type": "authorization_code"},
            headers={"authorization": f"Basic {credentials}"},
        )
        assert response.status_code == HTTPStatus.BAD_REQUEST
        assert "error" in response.json()

    @pytest.mark.parametrize("view", ["token", "revoke-token"])
    @pytest.mark.parametrize("where", ["query", "basic", "surrogate", "codec"])
    def test_not_text(self, client, mcp_app, view, where):
        url, headers = reverse(view), {}
        charset = {"surrogate": "unicode_escape", "codec": "base64"}.get(where, "utf-8")
        if where == "query":
            url += "?a=%zz"
        elif where == "basic":
            headers["authorization"] = "Basic \xff"
        fields = {"grant_type": "authorization_code", "client_id": "mcp-sql"}
        fields |= {"code": "\\ud800", "token": "\\ud800"}
        response = client.generic(
            "POST",
            url,
            encode_multipart(BOUNDARY, fields),
            content_type=f"{MULTIPART_CONTENT}; charset={charset}",
            headers=headers,
        )
        assert response.status_code == HTTPStatus.BAD_REQUEST
        assert response.content == b"Malformed request."

    @pytest.mark.parametrize("resource", ["http://[x", "http://a.example http://[x"])
    def test_resource_that_cannot_be_parsed(self, signed_in, mcp_user, resource):
        params = {**authorize_params(pkce_pair()[1]), "resource": resource}
        code, verifier = consent(signed_in, mcp_user)
        for response in (
            signed_in.get(reverse("authorize"), params),
            signed_in.post(reverse("authorize"), {**params, "allow": "1"}),
            signed_in.post(
                reverse("token"),
                {
                    "grant_type": "authorization_code",
                    "client_id": "mcp-sql",
                    "code": code,
                    "code_verifier": verifier,
                    "redirect_uri": LOOPBACK,
                    "resource": resource,
                },
            ),
        ):
            assert response.status_code == HTTPStatus.BAD_REQUEST

    def test_bad_escape_in_a_silent_authorization(self, client):
        response = client.get(reverse("authorize") + "?a=%zz&prompt=none")
        assert response.status_code == HTTPStatus.BAD_REQUEST

    def test_port_that_does_not_exist(self, signed_in):
        """DOT ignores the port of a loopback address."""
        params = authorize_params(pkce_pair()[1])
        params["redirect_uri"] = "http://127.0.0.1:99999"
        response = signed_in.get(reverse("authorize"), params)
        assert response.status_code == HTTPStatus.BAD_REQUEST

    def test_nul_with_a_consent_page_of_the_projects_own(self, settings, mcp_user):
        """A project may mount a subclass itself, past our `urls.py`."""
        urlconf = ModuleType("urls_with_a_consent_page")
        mine = type("Mine", (MCPAuthorizationView,), {}).as_view()
        urlconf.urlpatterns = [path("mine/", mine), path("", include("mcp_sql.urls"))]
        settings.ROOT_URLCONF = urlconf
        client = Client()
        client.force_login(mcp_user)
        response = client.get("/mine/?client_id=a%00b")
        assert response.status_code == HTTPStatus.BAD_REQUEST

    @pytest.mark.parametrize(
        "grant_type", ["openid", "urn:ietf:params:oauth:grant-type:device_code"]
    )
    def test_refused_grant_types(self, client, mcp_app, grant_type):
        response = client.post(
            reverse("token"),
            {
                "grant_type": grant_type,
                "client_id": "mcp-sql",
                "code": "x",
                "device_code": "x",
            },
        )
        assert response.status_code == HTTPStatus.BAD_REQUEST
        assert response.json() == {"error": "unsupported_grant_type"}
        assert response["Cache-Control"] == "no-store"

    @pytest.mark.parametrize("view", ["token", "revoke-token"])
    def test_no_csrf_token_needed(self, mcp_app, view):
        response = Client(enforce_csrf_checks=True).post(
            reverse(view), {"client_id": "mcp-sql", "token": "x"}
        )
        assert response.status_code != HTTPStatus.FORBIDDEN


@pytest.mark.parametrize("method", ["get", "delete", "put"])
def test_transport_takes_only_post(signed_in, mcp_user, mcp_app, method):
    """A GET opened an event stream and held a worker for as long as it liked."""
    call = getattr(signed_in, method)
    url = reverse("mcp_sql_endpoint")
    headers = {"authorization": f"Bearer {_token(mcp_user, mcp_app).token}"}
    assert call(url, headers=headers).status_code == HTTPStatus.METHOD_NOT_ALLOWED
    response = call(url)
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert "resource_metadata" in response["WWW-Authenticate"]


class TestPKCE:
    @pytest.mark.parametrize(
        "change",
        [
            {"code_challenge_method": "plain"},
            {"code_challenge_method": ""},
            {"code_challenge_method": None},  # left out: means `plain`
            {"code_challenge": "a" * 42},
            {"code_challenge": "a" * 44},
            {"code_challenge": "a" * 42 + "="},
            {"code_challenge": "a" * 42 + "\n"},
        ],
    )
    def test_only_s256(self, signed_in, change):
        params = authorize_params(pkce_pair()[1]) | change | {"allow": "Authorize"}
        params = {name: value for name, value in params.items() if value is not None}
        # Before the consent page, and for a form that did not come from one.
        for send in (signed_in.get, signed_in.post):
            query = redirect_query(send(reverse("authorize"), params))
            assert query["error"] == ["invalid_request"]
            assert query["state"] == ["st4te"]
        assert not Grant.objects.exists()


@pytest.mark.parametrize("backslash", ["\\", "%5c", "%5C", "%255c"])
def test_prefix_client_refuses_a_backslash(backslash):
    prefix = "https://chatgpt.com/connector/oauth/"
    assert not _redirect_under_prefix(f"{prefix}..{backslash}..{backslash}x", prefix)


class TestConsentPage:
    def _page(self, client, **params):
        response = client.get(
            reverse("authorize"), authorize_params(pkce_pair()[1]) | params
        )
        assert response.status_code == HTTPStatus.OK, response.content
        return response.content.decode()

    def test_self_registered_client(self, signed_in):
        client_id = _register(signed_in, client_name="Claude Code").json()["client_id"]
        assert client_id.endswith(".claude-code")
        page = self._page(signed_in, client_id=client_id)
        assert "an app that registered itself" in page
        assert "http://127.0.0.1:9999 (a program on this computer)" in page
        assert "Continue only if you started this yourself just now." in page
        visible = page.replace(f'value="{client_id}"', "")
        assert "claude" not in visible.lower()

    @pytest.mark.parametrize(
        ("redirect_uri", "shown"),
        [
            (
                "http://[::1]:5000/cb",
                "<strong>http://[::1]:5000 (a program on this computer)</strong>",
            ),
            ("https://claude.ai/api/cb?x=1", "<strong>https://claude.ai</strong>"),
        ],
    )
    def test_destination(self, signed_in, mcp_app, redirect_uri, shown):
        Application.objects.filter(pk=mcp_app.pk).update(redirect_uris=redirect_uri)
        page = self._page(signed_in, redirect_uri=redirect_uri)
        assert shown in page
        assert "<strong>mcp-sql</strong>" in page

    def test_destination_is_the_host(self):
        address = "https://claude.ai@evil.example:8443/claude.ai"
        assert _client_destination(address) == "https://evil.example:8443"

    def test_changed_form(self, signed_in):
        response = signed_in.post(
            reverse("authorize"), {"client_id": "mcp-sql", "allow": "Authorize"}
        )
        assert response.status_code == HTTPStatus.BAD_REQUEST
        assert b"Start again from your MCP client." in response.content
        assert b'name="allow"' not in response.content


class TestClientName:
    @pytest.mark.parametrize(
        ("claimed", "suffix"),
        [
            ("Claude Code", ".claude-code"),
            ("  VS Code (Insiders) 1.9 ", ".vs-code-insiders-1-9"),
            ("a" * 40, "." + "a" * 32),
            ("a" * 31 + " b", "." + "a" * 31),
            ("<script>\r\n", ".script"),
            ("K\u212a", ""),  # the Kelvin sign: `.lower()` makes it an ASCII k
            ("\u4e2d\u6587", ""),
            ("---", ""),
            ("", ""),
            (None, ""),
            (7, ""),
        ],
    )
    def test_suffix(self, claimed, suffix):
        assert client_name_suffix(claimed) == suffix
        assert is_mcp_application_name(SELF_REGISTERED + suffix)

    @pytest.mark.parametrize(
        "suffix",
        [
            *(".", ".A", ".a.b", ".-a", ".a-", ".a--b", ".a_b", ".a\n", ".caf\xe9"),
            *("." + "a" * 33, "." + "a-" * 16 + "a", "a.b", " .a"),
        ],
    )
    def test_other_shapes_are_not_ours(self, suffix):
        assert not is_mcp_application_name(SELF_REGISTERED + suffix)

    def test_cloud_client_is_not_taken_for_one(self):
        assert not is_mcp_application_name("mcp-sql-cloud.claude")

    # The tool call writes its row on another connection.
    @pytest.mark.django_db(transaction=True)
    def test_whole_flow(self, signed_in, mcp_user):
        """Sign-in, a call, its audit row, and logout, for a client with a name."""
        client_id = _register(signed_in, client_name="Codex").json()["client_id"]
        verifier, challenge = pkce_pair()
        params = authorize_params(challenge) | {
            "client_id": client_id,
            "allow": "Authorize",
        }
        code = redirect_query(signed_in.post(reverse("authorize"), params))["code"][0]
        token = signed_in.post(
            reverse("token"),
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": LOOPBACK,
                "client_id": client_id,
                "code_verifier": verifier,
            },
        ).json()["access_token"]
        assert _list_tables(signed_in, token).status_code == HTTPStatus.OK
        row = MCPQueryLog.objects.get()
        assert row.application_name == client_id
        assert row.client_redirect == LOOPBACK


@pytest.mark.django_db(transaction=True)
class TestAuditRowsAreNotLost:
    LONG = " ".join(f"http://127.0.0.1:{port}/" for port in range(9000, 9100))

    def test_long_list_of_addresses(self, signed_in, mcp_user):
        token = _token(mcp_user, _application(redirect_uris=self.LONG))
        assert _list_tables(signed_in, token.token).status_code == HTTPStatus.OK
        row = MCPQueryLog.objects.get()
        assert len(row.client_redirect) == CLIENT_REDIRECT_MAX_LENGTH
        assert row.client_redirect.endswith("…[truncated]")
        assert row.application_name == SELF_REGISTERED

    def test_long_list_on_a_denial(self, signed_in, mcp_user, mcp_mfa_off):
        token = _token(mcp_user, _application(redirect_uris=self.LONG))
        response = _list_tables(signed_in, token.token)
        assert response.status_code == HTTPStatus.UNAUTHORIZED
        row = MCPAuthRejectionLog.objects.get()
        assert len(row.client_redirect) == CLIENT_REDIRECT_MAX_LENGTH

    def test_an_address_list_that_fits_is_kept(self):
        fits = "x" * CLIENT_REDIRECT_MAX_LENGTH
        assert AuditedClient.of(Application(redirect_uris=fits)).redirect == fits

    @pytest.mark.parametrize("address", ["1.2.3.4, 5.6.7.8", "fe80::1%eth0", "unix:"])
    def test_remote_addr_that_is_not_an_address(
        self, signed_in, mcp_user, mcp_app, address
    ):
        token = _token(mcp_user, mcp_app)
        response = _list_tables(signed_in, token.token, REMOTE_ADDR=address)
        assert response.status_code == HTTPStatus.OK
        assert MCPQueryLog.objects.get().client_ip is None

    def test_remote_addr_on_a_denial(self, signed_in, mcp_user, mcp_app, mcp_mfa_off):
        response = _list_tables(
            signed_in, _token(mcp_user, mcp_app).token, REMOTE_ADDR="1.2.3.4, 5.6.7.8"
        )
        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert MCPAuthRejectionLog.objects.get().client_ip is None


class TestPasswordChange:
    """Ends the user's MCP access, as a logout does."""

    @pytest.fixture
    def token(self, mcp_user, mcp_app):
        return _token(mcp_user, mcp_app)

    @pytest.fixture(autouse=True)
    def _run_on_commit(self, monkeypatch):
        monkeypatch.setattr(transaction, "on_commit", lambda run, using=None: run())

    @staticmethod
    def _alive(token):
        return AccessToken.objects.filter(pk=token.pk).exists()

    def test_ends_tokens_and_codes(self, client, mcp_user, mcp_app, mcp_mfa_on, token):
        code, verifier = consent(client, mcp_user)
        other = _token(get_user_model().objects.create(username="other"), mcp_app)
        mcp_user.set_password(PASSWORD)
        mcp_user.save()
        assert not self._alive(token)
        assert self._alive(other)
        assert exchange(client, code, verifier).status_code == HTTPStatus.BAD_REQUEST
        row = MCPAuthRejectionLog.objects.get()
        assert (row.user, row.reason) == (mcp_user, "password_changed")

    def test_update_fields_and_a_proxy_of_the_user_model(self, mcp_user, token):
        user = UserProxy.objects.get(pk=mcp_user.pk)
        user.set_password(PASSWORD)
        user.save(update_fields=["password"])
        assert not self._alive(token)

    def test_unusable_password(self, mcp_user, mcp_app, token):
        mcp_user.set_unusable_password()
        mcp_user.save()
        assert not self._alive(token)
        # Once more, as a project with SSO may do at every login.
        token = _token(mcp_user, mcp_app)
        mcp_user.set_unusable_password()
        mcp_user.save()
        assert self._alive(token)
        mcp_user.set_password(PASSWORD)
        mcp_user.save()
        assert not self._alive(token)

    def test_other_changes_keep_the_token(self, mcp_user, token):
        mcp_user.first_name = "New"
        mcp_user.save()
        mcp_user.password = make_password("not saved")
        mcp_user.save(update_fields=["first_name"])
        get_user_model().objects.defer("password").get(pk=mcp_user.pk).save()
        get_user_model().objects.create_user("someone-new", password=PASSWORD)
        mcp_user.save_base(raw=True)  # `loaddata`
        assert self._alive(token)
        assert not MCPAuthRejectionLog.objects.exists()

    def test_a_receiver_that_hashes_the_password(self, mcp_user, token):
        def hash_it(instance, **kwargs):
            if instance.password == PASSWORD:
                instance.set_password(PASSWORD)

        pre_save.connect(hash_it, weak=False, sender=type(mcp_user))
        try:
            mcp_user.password = PASSWORD
            mcp_user.save()
        finally:
            pre_save.disconnect(hash_it, sender=type(mcp_user))
        assert mcp_user.check_password(PASSWORD)
        assert not self._alive(token)

    @pytest.mark.parametrize("fields", [None, ["password"]])
    @pytest.mark.parametrize("fields_again", [None, ["first_name"]])
    def test_a_receiver_that_saves_the_user_again(
        self, mcp_user, token, fields, fields_again
    ):
        """Before ours: a project's `models.py` is imported before our `ready()`."""

        def save_again(instance, **kwargs):
            if instance.first_name != "Again":
                instance.first_name = "Again"
                instance.save(update_fields=fields_again)

        post_save.connect(save_again, weak=False, sender=type(mcp_user))
        try:
            post_save.receivers.insert(0, post_save.receivers.pop())
            post_save.sender_receivers_cache.clear()
            mcp_user.set_password(PASSWORD)
            mcp_user.save(update_fields=fields)
        finally:
            post_save.disconnect(save_again, sender=type(mcp_user))
        assert mcp_user.first_name == "Again"
        assert not self._alive(token)

    def test_a_subclass_with_a_key_of_its_own(self, mcp_user, mcp_app, token):
        employee = Employee.objects.create(number=mcp_user.pk, username="employee")
        own = _token(get_user_model().objects.get(username="employee"), mcp_app)
        employee.save()
        assert self._alive(own)
        employee.set_password(PASSWORD)
        employee.save()
        assert not self._alive(own)
        assert self._alive(token)

    def test_a_user_model_without_a_password_column(self, settings, monkeypatch):
        settings.AUTH_USER_MODEL = "mcp_sql_testapp.SSOUser"
        monkeypatch.setattr(signals, "User", SSOUser)
        user = SSOUser.objects.create(email="sso@example.org")
        user.save()
        with _password_unchanged(user, request=None):
            pass

    @pytest.mark.parametrize("refreshed", [True, False])
    def test_a_save_that_failed_does_not_count_later(self, mcp_user, token, refreshed):
        stored = mcp_user.password
        mcp_user.password, mcp_user.username = "changed", None
        with pytest.raises(Exception, match="null value"), transaction.atomic():
            mcp_user.save()
        if refreshed:
            mcp_user.refresh_from_db()
            assert mcp_user.password == stored
            mcp_user.save()
        else:
            mcp_user.save(update_fields=["first_name"])
        assert self._alive(token)

    def test_another_table_of_people_with_passwords(self, mcp_user, token):
        """The same key there is another person."""
        person = Person(pk=mcp_user.pk, email="p@example.org", password="x")  # noqa: S106
        person.save()
        person.set_password(PASSWORD)
        person.save()
        assert self._alive(token)
        assert not MCPAuthRejectionLog.objects.exists()

    def test_the_user_is_deleted_as_well(
        self, monkeypatch, mcp_user, token, django_capture_on_commit_callbacks
    ):
        monkeypatch.undo()
        with django_capture_on_commit_callbacks(execute=True):
            mcp_user.set_unusable_password()
            mcp_user.save()
            mcp_user.delete()
        assert not self._alive(token)

    def test_a_rolled_back_change_ends_nothing(self, monkeypatch, mcp_user, token):
        scheduled = []
        monkeypatch.setattr(
            transaction, "on_commit", lambda run, using=None: scheduled.append(using)
        )
        mcp_user.set_password(PASSWORD)
        mcp_user.save()
        assert scheduled == ["default"]
        assert self._alive(token)


class TestConsentDuringAPasswordChange:
    """Someone else in the user's old session keeps sending the consent form."""

    @staticmethod
    def _change(user):
        user = get_user_model().objects.get(pk=user.pk)
        user.set_password(PASSWORD)
        user.save()

    def test_changed_after_the_session_was_checked(
        self, signed_in, mcp_user, monkeypatch
    ):
        original = OAuth2Validator.validate_scopes

        def change_first(*args, **kwargs):
            self._change(mcp_user)
            return original(*args, **kwargs)

        monkeypatch.setattr(OAuth2Validator, "validate_scopes", change_first)
        params = authorize_params(pkce_pair()[1])
        response = signed_in.post(reverse("authorize"), {**params, "allow": "1"})
        assert redirect_query(response)["error"] == ["access_denied"]
        assert not Grant.objects.exists()

    @pytest.mark.django_db(transaction=True)
    def test_changed_while_the_code_is_saved(self, signed_in, mcp_user, monkeypatch):
        original = OAuth2Validator.save_authorization_code

        def change():
            try:
                self._change(mcp_user)
            finally:
                connections.close_all()

        other = Thread(target=change)

        def change_meanwhile(*args, **kwargs):
            other.start()
            other.join(timeout=1)  # it waits for us, so this times out
            return original(*args, **kwargs)

        monkeypatch.setattr(
            OAuth2Validator, "save_authorization_code", change_meanwhile
        )
        params = authorize_params(pkce_pair()[1])
        signed_in.post(reverse("authorize"), {**params, "allow": "1"})
        other.join(timeout=10)
        assert not other.is_alive()
        assert not Grant.objects.exists()


def test_logout_with_a_remote_addr_list(
    client, mcp_user, mcp_app, django_capture_on_commit_callbacks
):
    """The revocation runs after the response is decided: it was a 500."""
    client.force_login(mcp_user)
    _token(mcp_user, mcp_app)
    from django.contrib.auth.signals import user_logged_out

    request = SimpleNamespace(META={"REMOTE_ADDR": "1.2.3.4, 5.6.7.8"})
    with django_capture_on_commit_callbacks(execute=True):
        user_logged_out.send(type(mcp_user), request=request, user=mcp_user)
    assert MCPAuthRejectionLog.objects.get().client_ip is None
    assert not AccessToken.objects.exists()
