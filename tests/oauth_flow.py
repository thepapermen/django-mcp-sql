"""The OAuth flow as a client drives it: consent, code exchange, refresh."""

import base64
import hashlib
import secrets
from http import HTTPStatus
from urllib.parse import parse_qs
from urllib.parse import urlparse

from django.urls import reverse

LOOPBACK = "http://127.0.0.1:9999"


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode()).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def authorize_params(challenge: str, scope: str = "mcp:sql") -> dict[str, str]:
    return {
        "client_id": "mcp-sql",
        "response_type": "code",
        "redirect_uri": LOOPBACK,
        "scope": scope,
        "state": "st4te",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }


def approve(client, challenge: str, scope: str = "mcp:sql"):
    """The consent page's Authorize button; the redirect to the client."""
    return client.post(
        reverse("authorize"),
        {**authorize_params(challenge, scope), "allow": "Authorize"},
    )


def redirect_query(response) -> dict[str, list[str]]:
    assert response.status_code == HTTPStatus.FOUND, response.content
    return parse_qs(urlparse(response["Location"]).query)


def exchange(client, code: str, verifier: str):
    return client.post(
        reverse("token"),
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": LOOPBACK,
            "client_id": "mcp-sql",
            "code_verifier": verifier,
        },
    )


def consent(client, user, scope: str = "mcp:sql") -> tuple[str, str]:
    """Sign in and approve; the code and its PKCE verifier."""
    client.force_login(user)
    verifier, challenge = pkce_pair()
    return redirect_query(approve(client, challenge, scope))["code"][0], verifier


def sign_in(client, user, scope: str = "mcp:sql") -> dict:
    """The whole flow; the `/o/token/` response body."""
    response = exchange(client, *consent(client, user, scope))
    assert response.status_code == HTTPStatus.OK, response.content
    return response.json()


def refresh(client, refresh_token: str):
    return client.post(
        reverse("token"),
        {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": "mcp-sql",
        },
    )
