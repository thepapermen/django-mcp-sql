"""RFC 7591 dynamic client registration at `/o/register`. Anonymous
JSON POST mints an `mcp-sql-<token>` Application with
`skip_authorization=False` (so the client hits the consent screen,
preventing silent-consent token theft) and a loopback-only
`redirect_uri`. See `docs/architecture.md` "OAuth surface" + the
`docs/oauth.md` runbook for the full security posture."""

import json
import secrets
from http import HTTPStatus
from typing import Any

from django.http import HttpRequest
from django.http import JsonResponse
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST
from mcp_sql import throttle
from mcp_sql.conf import mcp_sql_config
from mcp_sql.conf import mcp_sql_settings
from mcp_sql.conf import supported_grant_types
from mcp_sql.consts import client_name_suffix
from mcp_sql.consts import is_loopback_redirect
from mcp_sql.models import CLIENT_REDIRECT_MAX_LENGTH
from oauth2_provider.models import Application

# Real clients send one to three. The length is that of the list as DOT stores it,
# and fits the audit column (`models.CLIENT_REDIRECT_MAX_LENGTH`).
_MAX_REDIRECT_URIS = 10
_MAX_CLIENT_NAME_ECHO = 200


def _error(
    code: str, description: str, status: int = HTTPStatus.BAD_REQUEST
) -> JsonResponse:
    """RFC 7591 §3.2.2 error response."""
    return JsonResponse(
        {"error": code, "error_description": description},
        status=status,
    )


def _is_list_of_strings(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _problem_with_redirect_uris(redirect_uris: object) -> str | None:
    if not isinstance(redirect_uris, list) or not redirect_uris:
        return "redirect_uris must be a non-empty array of URI strings"
    if len(redirect_uris) > _MAX_REDIRECT_URIS:
        return f"redirect_uris must list at most {_MAX_REDIRECT_URIS} URIs"
    for uri in redirect_uris:
        if not isinstance(uri, str) or not is_loopback_redirect(uri):
            return (
                f"redirect_uri {uri!r} is not a loopback URI "
                "(must be http://127.0.0.1, http://[::1], or http://localhost "
                "with an optional port and path)"
            )
    if len(" ".join(redirect_uris)) > CLIENT_REDIRECT_MAX_LENGTH:
        return (
            f"redirect_uris must be at most {CLIENT_REDIRECT_MAX_LENGTH} characters "
            "in all"
        )
    return None


def _registration_response(
    request: HttpRequest,
    client_id: str,
    client_name: str,
    redirect_uris: list[str],
    requested_grant_types: list[str],
) -> JsonResponse:
    """RFC 7591 §3.2.1 success body.

    Single builder so the real registration and the silent-block paths
    return a byte-shape-identical 201 — the block must not be
    distinguishable from a successful registration.
    """
    grant_types = [g for g in supported_grant_types() if g in requested_grant_types]
    return JsonResponse(
        {
            "client_id": client_id,
            "client_id_issued_at": int(timezone.now().timestamp()),
            "client_name": client_name,
            "redirect_uris": redirect_uris,
            "grant_types": grant_types,
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
            "registration_client_uri": request.build_absolute_uri(
                reverse("oauth_dynamic_client_registration")
            ),
        },
        status=HTTPStatus.CREATED,
    )


@csrf_exempt
@require_POST
def register_client(request):  # noqa: PLR0911 — each validation produces a distinct RFC 7591 error code; consolidating would obscure the spec mapping.
    """RFC 7591 §3 client registration endpoint."""
    try:
        body = json.loads(request.body)
    except (ValueError, RecursionError):  # not JSON, not UTF-8, or nested too deeply
        return _error("invalid_client_metadata", "Request body is not valid JSON")

    if not isinstance(body, dict):
        return _error("invalid_client_metadata", "Request body must be a JSON object")

    redirect_uris: Any = body.get("redirect_uris")
    if problem := _problem_with_redirect_uris(redirect_uris):
        return _error("invalid_redirect_uri", problem)

    # The client may request a superset of what we actually support
    # (Anthropic's MCP SDK sends `authorization_code` + `refresh_token`,
    # for example). Per RFC 7591 §3.2.1 the server registers the subset
    # it supports and echoes the registered values in the response — the
    # client reads the response and learns what we actually allow.
    # We require `authorization_code` + `code` to be present in the
    # request so a client asking for ONLY `client_credentials` (i.e.
    # not the OAuth 2.1 native-app pattern) is refused outright.
    requested_grant_types = body.get("grant_types", ["authorization_code"])
    requested_response_types = body.get("response_types", ["code"])
    if not (
        _is_list_of_strings(requested_grant_types)
        and _is_list_of_strings(requested_response_types)
    ):
        return _error(
            "invalid_client_metadata",
            "grant_types and response_types must be arrays of strings",
        )
    if "authorization_code" not in requested_grant_types:
        return _error(
            "invalid_client_metadata",
            "grant_types must include 'authorization_code'",
        )
    if "code" not in requested_response_types:
        return _error(
            "invalid_client_metadata",
            "response_types must include 'code'",
        )
    # Public client only. We don't accept confidential-client schemes
    # because we don't issue client_secrets. The default `"none"` for
    # native apps is what every MCP SDK sends.
    token_endpoint_auth_method = body.get("token_endpoint_auth_method", "none")
    if token_endpoint_auth_method != "none":  # noqa: S105 — "none" is the RFC 7591 §2 enum value for "public client, no client_secret", not a credential.
        return _error(
            "invalid_client_metadata",
            "Only token_endpoint_auth_method='none' is supported (public client)",
        )

    claimed_name = body.get("client_name")
    if not isinstance(claimed_name, str):
        claimed_name = ""
    client_name = claimed_name[:_MAX_CLIENT_NAME_ECHO] or "Unnamed MCP client"
    # PREFIX carries the trailing dash: `mcp-sql-<urlsafe16>.claude-code`, or without
    # the last part (`consts.client_name_suffix`).
    client_id = (
        f"{mcp_sql_settings.APPLICATION_NAME_PREFIX}{secrets.token_urlsafe(16)}"
        f"{client_name_suffix(claimed_name)}"
    )

    # Silent per-IP block (shared with the bad-token throttle on `/mcp/sql/`;
    # same `BAD_TOKEN_IP_THRESHOLD` / `_WINDOW_SECONDS` knobs, scope-separated
    # keys). Anonymous registration is unbounded `Application`-row creation;
    # once an IP crosses the threshold within the window we return a normal-
    # looking 201 but persist NO row. All validation above already ran, so a
    # blocked-but-malformed request still gets the same RFC 7591 error a non-
    # blocked one would — only well-formed requests reach here, and they get
    # a byte-shape-identical (but inert) 201. The response body + status match
    # a real registration; only timing differs (the blocked path skips the DB
    # INSERT), a side channel that does NOT let an attacker keep creating rows
    # once blocked. A visible 429 would instead let an attacker pace just under
    # the threshold and keep creating rows; silence denies that signal. The
    # synthesized client_id has no Application
    # row, so it fails at `/o/authorize/` exactly like any unknown/cleaned-up
    # client. Bounding row growth to `threshold` per IP per window; the
    # periodic cleanup of stale dynamically-registered Applications is Phase 4.
    # The IP keyed on is `REMOTE_ADDR` (proxy-stripped client IP) — see the
    # `throttle` module docstring for the edge-proxy invariant it rests on.
    ip = request.META.get("REMOTE_ADDR") or "unknown"
    cfg = mcp_sql_config()
    threshold = cfg["BAD_TOKEN_IP_THRESHOLD"]
    if throttle.is_ip_blocked(ip, scope="register", threshold=threshold):
        return _registration_response(
            request, client_id, client_name, redirect_uris, requested_grant_types
        )

    Application.objects.create(
        name=client_id,
        client_id=client_id,
        client_secret="",
        client_type=Application.CLIENT_PUBLIC,
        authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
        # Force the consent screen on every dynamically-registered client.
        # Without this, an attacker who registers their own client via this
        # endpoint and phishes a logged-in victim with a fully-formed
        # `/o/authorize/?client_id=<attacker's>&redirect_uri=http://127.0.0.1:31337/cb&...`
        # link gets the auth code 302'd silently to the (loopback) address
        # they control — any process listening on the victim's machine
        # captures the code, exchanges it at `/o/token/` with the
        # attacker's PKCE verifier, and ends up with a 6h `mcp:sql` token
        # bound to the victim. The consent screen is CSRF-POST-only, so
        # the same phished GET cannot complete the dance. The curated
        # `mcp-sql` Application requires it too (migration 0014).
        skip_authorization=False,
        redirect_uris=" ".join(redirect_uris),
        algorithm="",
    )
    throttle.record_attempt(
        ip,
        scope="register",
        window=cfg["BAD_TOKEN_IP_WINDOW_SECONDS"],
        threshold=threshold,
    )

    return _registration_response(
        request, client_id, client_name, redirect_uris, requested_grant_types
    )
