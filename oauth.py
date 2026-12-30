"""Custom DOT validator pinned to mcp-sql Applications + one MCP scope per
token (`mcp:sql`, or one tool surface's). S256-only PKCE enforcement lives
here too, and the issuance backstop that a code is only ever saved for a
scope its user is entitled to. Refresh tokens are off unless
`MCP_SQL["REFRESH_TOKEN_MAX_AGE_SECONDS"]` caps them. See
`docs/architecture.md` "OAuth surface" for the full picture
(consent, token lifetime, audience-binding policy, prefix semantics)."""

import hashlib
import re
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from datetime import timedelta
from typing import Any
from urllib.parse import unquote
from urllib.parse import urlparse

from django.contrib.auth import get_user_model
from django.db import router
from django.db import transaction
from django.utils import timezone
from mcp_sql.conf import mcp_sql_settings
from mcp_sql.conf import refresh_tokens_enabled
from mcp_sql.consts import is_mcp_application
from mcp_sql.consts import is_mcp_application_name
from mcp_sql.models import MCPRefreshTokenFamily
from mcp_sql.models import user_key_if_passwords
from oauth2_provider.models import Application
from oauth2_provider.models import get_access_token_model
from oauth2_provider.models import get_grant_model
from oauth2_provider.models import get_refresh_token_model
from oauth2_provider.oauth2_validators import OAuth2Validator
from oauthlib.oauth2.rfc6749.errors import AccessDeniedError
from oauthlib.oauth2.rfc6749.errors import InvalidGrantError
from oauthlib.oauth2.rfc6749.errors import InvalidRequestError

TOKEN_ERROR_HEADERS = {
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
}

# base64url of a SHA-256, without padding (RFC 7636 §4.2).
_S256_CHALLENGE_RE = re.compile(r"[A-Za-z0-9_-]{43}")


class TokenSourceGoneError(InvalidGrantError):
    """`invalid_grant` for a code or refresh token deleted while the request
    runs, with the headers oauthlib puts on the errors it finds itself (DOT
    would answer one raised while saving as text/html)."""

    @property
    def headers(self):
        return TOKEN_ERROR_HEADERS


@contextmanager
def _code_may_be_gone(request: Any) -> Iterator[None]:
    try:
        yield
    except get_grant_model().DoesNotExist:
        raise TokenSourceGoneError(request=request) from None


class _RefreshTokenReusedError(Exception):
    """The presented refresh token was spent while this request waited."""


def _oldest_live_consent() -> datetime:
    """Chains consented to at or before this moment are past the hard cap."""
    return timezone.now() - timedelta(
        seconds=mcp_sql_settings.REFRESH_TOKEN_MAX_AGE_SECONDS
    )


@contextmanager
def _password_unchanged(user: Any, request: Any) -> Iterator[None]:
    """Refuse a user whose password is no longer the one this request signed in with,
    and make a change wait until the block's writes are committed.

    The change deletes the codes it finds. Without this, a code saved a moment later
    would survive it. Not covered: a consent during a logout.
    """
    key = user_key_if_passwords(user)
    if key is None:
        yield
        return
    users = get_user_model()._base_manager
    using = router.db_for_write(users.model)
    with transaction.atomic(using=using):
        row = users.using(using).select_for_update(no_key=True).filter(pk=key)
        if row.values_list("password", flat=True).first() != user.password:
            raise AccessDeniedError(request=request)
        yield


def _live_families() -> Any:
    """Consent records within the cap, on the database they are written to
    (a replica could lag behind the exchange that wrote one)."""
    return MCPRefreshTokenFamily.objects.using(
        router.db_for_write(MCPRefreshTokenFamily)
    ).filter(consented_at__gt=_oldest_live_consent())


def _lock_token_source(request: Any, using: str) -> datetime:
    """Lock what this request mints its tokens from, or refuse it; when the
    consent behind it was given (now, for a code).

    Called first in the saving transaction. oauthlib validated the code or
    refresh token before that transaction, and a logout can delete it in
    between (`signals._delete_mcp_tokens` deletes codes and consent
    records before tokens). Such a request finds nothing to lock and is
    refused; one already holding the lock makes the logout wait, and so see
    and delete the new tokens too.
    """
    if request.grant_type == "authorization_code":
        code = (
            get_grant_model()
            .objects.using(using)
            .filter(code=request.code, application=request.client)
        )
        if not code.select_for_update().values_list("pk", flat=True):
            raise TokenSourceGoneError(request=request)
        return timezone.now()
    presented = request.refresh_token_instance
    families = _live_families().filter(token_family=presented.token_family)
    family = families.select_for_update().first()
    if family is None:
        raise TokenSourceGoneError(request=request)
    # Concurrent refreshes of one token serialize on the lock above. For the
    # later one DOT would return the tokens the earlier one was issued, which
    # hashed storage no longer has.
    unspent = get_refresh_token_model().objects.using(using)
    unspent = unspent.filter(pk=presented.pk, revoked__isnull=True)
    if not unspent.select_for_update().values_list("pk", flat=True):
        raise _RefreshTokenReusedError
    consented_at: datetime = family.consented_at
    return consented_at


def _record_consent(raw_refresh_token: str, consented_at: datetime, using: str) -> None:
    """Record when the chain `raw_refresh_token` starts was consented to, and
    prune the records past the cap."""
    checksum = hashlib.sha256(raw_refresh_token.encode("utf-8")).hexdigest()
    tokens = get_refresh_token_model().objects.using(using)
    family = tokens.get(token_checksum=checksum).token_family
    families = MCPRefreshTokenFamily.objects.using(
        router.db_for_write(MCPRefreshTokenFamily)
    )
    families.create(token_family=family, consented_at=consented_at)
    # `skip_locked`: a row someone else holds is being deleted or used, and
    # waiting for several of them could deadlock with a logout.
    expired = families.filter(consented_at__lte=_oldest_live_consent())
    pks = list(expired.select_for_update(skip_locked=True).values_list("pk", flat=True))
    if pks:
        families.filter(pk__in=pks).delete()


def _redirect_under_prefix(redirect_uri: str, prefix: str) -> bool:
    """True iff `redirect_uri` is a safe https URL sitting under `prefix`.

    Used only for "prefix" cloud clients (ChatGPT / Codex-cloud), whose
    callback is per-instance — `https://chatgpt.com/connector/oauth/{id}` —
    and so cannot be pre-registered as an exact URI. The match is deliberately
    strict, hardened against the classic redirect-allowlist bypasses so the
    relaxation stays bounded to the provider's own origin:

    - scheme MUST be https (no downgrade),
    - no userinfo component (`https://chatgpt.com@evil.com/...`),
    - host must EXACTLY equal the prefix host (not `endswith`, so
      `chatgpt.com.evil.com` is rejected), and port must match with only a
      MISSING port normalised to the https default (an explicit `:443` equals
      an implicit one; an explicit `:0` stays distinct),
    - no backslash, which browsers read as `/`, literal or encoded likewise,
    - no `..` path segment — literal or single/multi-level percent-encoded
      (`%2e%2e`, `%252e%252e`, ...) — above the prefix path,
    - path must start with the prefix path, anchored at a `/` segment boundary
      so a sibling like `.../oauthEVIL` cannot slip past a bare prefix (also
      enforced at config time by `validation._validate_cloud_redirect_uri`).

    The loopback counterpart is `consts.is_loopback_redirect`.
    """
    try:
        got = urlparse(redirect_uri)
        want = urlparse(prefix)
        got_port, want_port = got.port, want.port
    except ValueError:
        # Malformed authority (e.g. a non-numeric port) — reject, fail-closed.
        return False
    # Anchor the prefix to a segment boundary. Validation already requires a
    # trailing slash on a "prefix" REDIRECT_URI; this keeps the predicate
    # correct on its own even if handed a bare prefix.
    want_path = want.path if want.path.endswith("/") else want.path + "/"
    # Fully percent-decode the path (bounded) before the traversal check, so a
    # single- OR multi-encoded `..` (`%2e%2e`, `%252e%252e`, ...) can't slip
    # past. `unquote` is idempotent-converging; 5 layers is far more than any
    # real callback needs. Only the traversal check sees the decoded form —
    # `startswith` stays on the raw path, matched against the raw prefix.
    decoded_path = got.path
    for _ in range(5):
        step = unquote(decoded_path)
        if step == decoded_path:
            break
        decoded_path = step
    # Normalise only a MISSING port to the https default — an explicit `:0` is
    # falsy but not None, so keep it distinct rather than aliasing the default.
    got_port = 443 if got_port is None else got_port
    want_port = 443 if want_port is None else want_port
    return (
        got.scheme == "https"  # no downgrade
        and not got.username  # no userinfo smuggling ...
        and not got.password  # ... in either field
        and bool(got.hostname)
        and got.hostname == want.hostname  # exact host, never `endswith`
        and got_port == want_port  # exact port (:443 == implicit https)
        and "\\" not in decoded_path
        and ".." not in decoded_path.split("/")  # no traversal (literal/encoded)
        and got.path.startswith(want_path)  # under the allowlisted path
    )


class MCPOAuth2Validator(OAuth2Validator):
    """Validator pinned to the mcp-sql Application surface + the single scope."""

    def validate_client_id(self, client_id, request, *args, **kwargs):
        """Accept the request only if `client_id` resolves to an mcp-sql Application.

        DOT's default looks up by `client_id` and binds the Application onto
        `request.client`. We let it do that, then verify the resulting
        Application is a recognised mcp-sql shape via `is_mcp_application`:
        the curated `mcp-sql` row, a dynamically-registered `mcp-sql-<token>`
        row, OR a settings-declared `mcp-sql-cloud.<name>` cloud client. An
        Application whose name matches none of these (e.g. some unrelated OAuth
        client added later) is rejected here.
        """
        if not super().validate_client_id(client_id, request, *args, **kwargs):
            return False
        app = (
            getattr(request, "client", None)
            or Application.objects.filter(client_id=client_id).first()
        )
        return app is not None and is_mcp_application(app)

    def validate_redirect_uri(self, client_id, redirect_uri, request, *args, **kwargs):
        """Admit a "prefix" cloud client's per-instance callback.

        For a settings-declared cloud client whose `REDIRECT_MATCH` is
        "prefix" (ChatGPT / Codex-cloud), accept any redirect under the
        allowlisted host+path prefix via `_redirect_under_prefix`. EVERY other
        client — "exact" cloud clients, the canonical `mcp-sql` row, and every
        loopback DCR client — falls through to DOT's stock exact matching
        against the Application's stored `redirect_uris`, so this override
        neither widens nor weakens the loopback/exact paths.

        Why cloud clients need this + the exact-vs-prefix rationale:
        `docs/oauth.md` → "Cloud clients".
        """
        try:
            urlparse(redirect_uri).port  # noqa: B018 — DOT ignores it on loopback
        except ValueError:
            return False
        cloud = mcp_sql_settings.cloud_clients().get(client_id)
        if cloud is not None and cloud.redirect_match == "prefix":
            return _redirect_under_prefix(redirect_uri, cloud.redirect_uri)
        return super().validate_redirect_uri(
            client_id, redirect_uri, request, *args, **kwargs
        )

    def validate_response_type(
        self, client_id, response_type, client, request, *args, **kwargs
    ):
        """Require an S256 code challenge, which is all that discovery advertises.

        oauthlib also takes `plain`, and has no hook of its own to refuse it. It calls
        this one before the consent page and again before it issues a code.
        """
        if not super().validate_response_type(
            client_id, response_type, client, request, *args, **kwargs
        ):
            return False
        if request.code_challenge_method != "S256" or not _S256_CHALLENGE_RE.fullmatch(
            request.code_challenge or ""
        ):
            raise InvalidRequestError(
                description="An S256 code_challenge is required.", request=request
            )
        return True

    def validate_scopes(self, client_id, scopes, client, request, *args, **kwargs):
        """Admit exactly ONE MCP scope: `mcp:sql`, or one tool surface's.

        One scope per token is what keeps a token on one endpoint: `/mcp/sql/`
        and each tool surface's transport accept only their own scope, and a
        token carrying two would be accepted by both — the read-only SQL
        context and an acting tool surface reachable with one credential.
        So `{"mcp:sql", "mcp:pricing"}` is refused like any unknown scope.
        """
        if not scopes:
            return False
        # Reject anything with extra or different scopes. `scopes` is a list of strings.
        allowed = [
            {mcp_sql_settings.SCOPE},
            *({s.scope} for s in mcp_sql_settings.tool_surfaces().values()),
        ]
        if set(scopes) not in allowed:
            return False
        return super().validate_scopes(
            client_id, scopes, client, request, *args, **kwargs
        )

    def validate_user(self, username, password, client, request, *args, **kwargs):
        """No password sign-in, except for the consumer's own password clients.

        DOT checks the password before it refuses the grant, and answered a right
        and a wrong one differently: anyone could test passwords.
        """
        if is_mcp_application_name(client.name) or not self.validate_grant_type(
            client.client_id, "password", client, request
        ):
            return False
        return super().validate_user(
            username, password, client, request, *args, **kwargs
        )

    def save_authorization_code(self, client_id, code, request, *args, **kwargs):
        """Store the code only if its user is entitled to its scope.

        The backstop behind `MCPAuthorizationView`'s gate, at the one place
        every authorization code is created: the scope the code is saved
        with (`request.scopes` — the consent form's, or the query string's
        on DOT's skip-authorization path) must be one its user
        (`request.user`, DOT's `credentials["user"]`) may hold
        (`conf.MCPSQLSettings.entitled_to_scopes`): a profile for `mcp:sql`,
        the surface's permission for a tool surface's scope. The view gate
        reads the scope from the request parameters before DOT runs; this
        reads what oauthlib actually issues, so a scope that differs from
        what the gate saw (a tampered consent form, a future DOT path) is
        refused rather than minted. `access_denied` goes back to the client
        like a declined consent.
        """
        user = getattr(request, "user", None)
        if user is None or not mcp_sql_settings.entitled_to_scopes(
            user, request.scopes or []
        ):
            raise AccessDeniedError(request=request)
        with _password_unchanged(user, request):
            return super().save_authorization_code(
                client_id, code, request, *args, **kwargs
            )

    # DOT reads the code again in each of these, assuming it is still there
    # after `validate_code`: a logout in between would be a 500.

    def get_code_challenge(self, code, request):
        with _code_may_be_gone(request):
            return super().get_code_challenge(code, request)

    def get_code_challenge_method(self, code, request):
        with _code_may_be_gone(request):
            return super().get_code_challenge_method(code, request)

    def confirm_redirect_uri(
        self, client_id, code, redirect_uri, client, request, *args, **kwargs
    ):
        with _code_may_be_gone(request):
            return super().confirm_redirect_uri(
                client_id, code, redirect_uri, client, request, *args, **kwargs
            )

    def validate_refresh_token(self, refresh_token, client, request, *args, **kwargs):
        """Accept a refresh only when refresh tokens are on, and only within
        the chain's hard cap.

        Off (the default): every refresh grant is `invalid_grant`, including
        for tokens issued before this check existed. DOT alone would accept
        them forever: it reads `REFRESH_TOKEN_EXPIRE_SECONDS = 0` as "no age
        limit". On: DOT's own checks, then the chain's consent record must
        exist and be younger than `REFRESH_TOKEN_MAX_AGE_SECONDS`, and the user
        must still be active and entitled to the token's scope. One who is not
        loses the chain, so that getting access back takes a new consent.
        """
        if not refresh_tokens_enabled():
            return False
        # An MCP client by name only: it registered an address elsewhere. The
        # consumer's own clients in the same project are none of our business.
        if is_mcp_application_name(client.name) and not is_mcp_application(client):
            return False
        if not super().validate_refresh_token(
            refresh_token, client, request, *args, **kwargs
        ):
            return False
        presented = request.refresh_token_instance
        family = presented.token_family
        if family is None or not _live_families().filter(token_family=family).exists():
            return False
        scopes = presented.access_token.scope.split()
        if presented.user.is_active and mcp_sql_settings.entitled_to_scopes(
            presented.user, scopes
        ):
            return True
        get_refresh_token_model().revoke_family(family)
        return False

    def rotate_refresh_token(self, request):
        """Always rotate, whatever DOT's `ROTATE_REFRESH_TOKEN` says: reuse
        detection needs every refresh to spend the presented token."""
        return True

    def save_bearer_token(self, token, request, *args, **kwargs):
        """Issue a refresh token only when they are on and tied to a consent,
        and no access token that outlives the chain's hard cap.

        `token` is the dict oauthlib serialises as the `/o/token/` response
        after this method, so dropping `refresh_token` from it keeps the
        token out of the response as well as out of the database.
        """
        exchanging = request.grant_type == "authorization_code"
        from_consent = exchanging or request.grant_type == "refresh_token"
        if not (from_consent and refresh_tokens_enabled()):
            token.pop("refresh_token", None)
        if not from_consent:
            return super().save_bearer_token(token, request, *args, **kwargs)

        using = router.db_for_write(get_access_token_model())
        presented: Any = getattr(request, "refresh_token_instance", None)
        try:
            # The consent records' transaction is the outer one, so its lock
            # outlives the token writes (on one database they are the same).
            with (
                transaction.atomic(using=router.db_for_write(MCPRefreshTokenFamily)),
                transaction.atomic(using=using),
            ):
                consented_at = _lock_token_source(request, using)
                if "refresh_token" in token:
                    left = consented_at - _oldest_live_consent()
                    seconds_left = int(left.total_seconds())
                    if seconds_left < 1:  # the cap passed waiting for the lock
                        raise TokenSourceGoneError(request=request)
                    token["expires_in"] = min(token["expires_in"], seconds_left)
                result = super().save_bearer_token(token, request, *args, **kwargs)
                if exchanging and "refresh_token" in token:
                    _record_consent(token["refresh_token"], consented_at, using)
        except _RefreshTokenReusedError:
            # What DOT does when the second use arrives a moment later.
            # Outside the transaction above, whose rollback would undo it.
            get_refresh_token_model().revoke_family(presented.token_family)
            raise TokenSourceGoneError(request=request) from None
        return result
