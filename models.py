import ipaddress
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING
from typing import Any
from typing import Self

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import models
from mcp_sql.schemas import AuthRejectionReason

if TYPE_CHECKING:
    from oauth2_provider.models import AbstractApplication

# A lone UTF-16 surrogate survives JSON decoding (`"\ud800"` is valid JSON) but
# not UTF-8 encoding: psycopg would refuse the audit insert.
_LONE_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def storable_text(text: str) -> str:
    """`text` with what Postgres refuses replaced: NUL, and a lone surrogate."""
    return _LONE_SURROGATE_RE.sub("\ufffd", text.replace("\x00", "␀"))


def storable_ip(client_ip: str | None) -> str | None:
    """`client_ip` as an audit row's `GenericIPAddressField` stores it: one
    address, or None. `REMOTE_ADDR` is whatever the WSGI server or a
    real-IP middleware set — a forwarded list such as `"1.2.3.4, 5.6.7.8"`
    (psycopg 3's inet adapter refuses it with `ValueError`), or an IPv6
    zone (`fe80::1%eth0`, which inet has no syntax for) — and a row is not
    lost over it."""
    if not client_ip:
        return None
    try:
        address = ipaddress.ip_address(client_ip)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.scope_id:
        return None
    return str(address)


def user_key_if_passwords(user: object) -> Any:
    """The key of `user`'s row in the user table if that table stores passwords, or
    None. None also for an unsaved user and for anyone else with a password: a project
    may have a second model of people, whose keys mean other people.
    """
    model = get_user_model()
    if not isinstance(user, model) or not any(
        field.attname == "password" for field in model._meta.concrete_fields
    ):
        return None
    # Not `user.pk`: a subclass with a table of its own may have another key.
    return getattr(user, model._meta.pk.attname)


CLIENT_REDIRECT_MAX_LENGTH = 1024
_CUT_MARK = "…[truncated]"


@dataclass(frozen=True)
class AuditedClient:
    """The OAuth client behind a token, as the audit rows record it."""

    name: str
    redirect: str

    @classmethod
    def of(cls, application: "AbstractApplication") -> Self:
        """A client may have registered more addresses than the column holds, and
        must not lose its rows by that."""
        redirect = application.redirect_uris or ""
        if len(redirect) > CLIENT_REDIRECT_MAX_LENGTH:
            kept = CLIENT_REDIRECT_MAX_LENGTH - len(_CUT_MARK)
            redirect = redirect[:kept] + _CUT_MARK
        return cls(name=application.name, redirect=redirect)


class MCPQueryLog(models.Model):
    """Append-only audit row for every MCP SQL query attempt.

    Append-only is convention, not a DB trigger; admin write paths are
    deliberately absent and migration 0002 REVOKEs `mcp_readonly_role`'s
    SELECT on this table. See `docs/architecture.md` for the
    full design (audit invariant, retention notes, the curated-view
    pattern that bounds cast-error leak surface).

    Inherits from `django.db.models.Model` directly, NOT from any
    consumer base model (e.g. one adding django-simple-history tracking
    or created/updated timestamps) — a deliberate choice. Two reasons:
    (1) auditing an audit table via django-simple-history would double the
    storage cost on an already write-heavy table with no operational value
    (the audit row IS the history); (2) `created_at` / `updated_at` on an
    append-only table are misleading — `started_at` is the authoritative
    timestamp. The deviation is intentional; do not "fix" it without a
    review.
    """

    DECISION_ALLOWED = "allowed"
    DECISION_REJECTED = "rejected"
    DECISION_CHOICES = (
        (DECISION_ALLOWED, "allowed"),
        (DECISION_REJECTED, "rejected"),
    )

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="+",
    )
    # Stringified DOT `AccessToken.pk` (a `BigAutoField`). CharField, not
    # FK, so purging the live token table cannot cascade or null out the
    # audit trail. Opaque correlation handle — it links an audit row to
    # an issuance event, not to a live token. NOT a `help_text` because
    # `help_text` changes ship a Django migration for pure metadata.
    token_id = models.CharField(max_length=64, blank=True, default="")
    decision = models.CharField(max_length=16, choices=DECISION_CHOICES)
    # MCP tool that produced this row (`schemas.ToolName`): `run_query` rows
    # carry the full SQL fields; `list_tables` / `describe_table` rows are
    # metadata-only (empty `raw_sql`/SQL fields, no `duration_ms`/`row_count`)
    # and are written by `executor.audit_tool_call`. The `run_query` default
    # keeps every pre-existing row correct without a data migration — before
    # this field, the executor's `run_query` path was the only writer.
    tool = models.CharField(max_length=32, default="run_query")
    # Name of the MCP profile (access tier) this request was bound to
    # (`MCP_SQL["PROFILES"]` key, e.g. "default"). Blank default keeps every
    # pre-existing row valid without a data migration — same precedent as
    # `tool`. Per-profile attribution lets the usage-summary / volume signal
    # slice by tier.
    profile = models.CharField(max_length=64, blank=True, default="")
    rejection_reason = models.CharField(max_length=64, blank=True, default="")
    raw_sql = models.TextField()
    normalized_sql = models.TextField(blank=True, default="")
    wrapped_sql = models.TextField(blank=True, default="")
    started_at = models.DateTimeField()
    duration_ms = models.PositiveIntegerField(null=True, blank=True)
    row_count = models.PositiveIntegerField(null=True, blank=True)
    truncated = models.BooleanField(default=False)
    # What the agent got, in bytes of UTF-8: the rows as JSON, or the error text of
    # a query that ran and failed (it can quote values). NULL for a refused query
    # and a metadata tool. `row_count` is NULL for all three of those.
    result_bytes = models.PositiveIntegerField(null=True, blank=True)
    client_ip = models.GenericIPAddressField(null=True, blank=True)
    # The OAuth client the token was issued to: `mcp-sql`, `mcp-sql-cloud.<name>`, or
    # `mcp-sql-<token>[.<name it gave itself>]`, whose last part is a claim, not proof.
    # NULL on rows from before this column. Not `default=""`, for the sake of a
    # rolling deploy: the previous version does not send the column, and a NOT NULL
    # one would refuse its rows.
    application_name = models.CharField(  # noqa: DJ001 — see above
        max_length=255, null=True, blank=True
    )
    # The OAuth redirect_uri the presenting token was issued against — i.e.
    # WHERE the authorization code was delivered. For an "exact" cloud client
    # this is the provider's true callback (the "auth url cannot lie" ground
    # truth — validated + PKCE-bound at issuance, not an operator-set label);
    # for a "prefix" cloud client it's the provider host+path prefix; for the
    # canonical / loopback DCR clients it's the loopback URI. Blank on
    # pre-existing rows (no data migration). Sourced from the token's
    # `application.redirect_uris` (`AuditedClient.of`, which cuts a longer one). How
    # cloud logins produce this value: docs/oauth.md → "Cloud clients".
    client_redirect = models.CharField(
        max_length=CLIENT_REDIRECT_MAX_LENGTH, blank=True, default=""
    )
    error = models.TextField(blank=True, default="")

    class Meta:
        ordering = ("-started_at",)
        indexes = (
            models.Index(fields=("user", "started_at")),
            models.Index(fields=("decision", "started_at")),
        )
        # No static `permissions` here. Each MCP profile carries its own
        # cohort-level permission (`MCP_SQL["PROFILES"][...]["PERMISSION_CODENAME"]`)
        # that gates whether a user may obtain an MCP OAuth token for that
        # tier — but the package cannot know a consumer's profile names at
        # model-definition time, so they are created idempotently from
        # PROFILES by the `post_migrate` receiver in signals.py
        # (`provision_mcp_profiles`), each hung off THIS model's content type.
        # `MCPQueryLog` is still the subsystem's only tracked state, so it
        # remains the anchor — there is just no compile-time codename list.
        verbose_name = "MCP query log"
        verbose_name_plural = "MCP query logs"

    def __str__(self) -> str:
        return f"#{self.pk} {self.decision} {self.started_at:%Y-%m-%d %H:%M:%S}"


class MCPAuthRejectionLog(models.Model):
    """Append-only audit row for resolved-user access-ending events.

    Two event classes, both keyed to a real user (see
    `schemas.AuthRejectionReason`): per-request gate denials written by
    `MCPOAuth2Authentication.authenticate`, and token revocations on a logout
    or a password change, written by `signals._revoke_and_audit`
    (`reason=SESSION_LOGOUT` / `PASSWORD_CHANGED`). The table answers
    "when/why did this user lose MCP access?".

    Separate from `MCPQueryLog` by design. These events happen BEFORE (or
    instead of) a query being evaluated; conflating them in MCPQueryLog
    would pollute Phase 4's daily-volume "queries per user" aggregation
    with auth-rejection counts and leave ~10 SQL-shaped fields empty per
    row. Phase 4's planned revoked-credential / removed-MFA / dead-session
    probing alert reads THIS table.

    REVOKE on `mcp_readonly_role` lives in the migration that creates the
    table (same posture as `MCPQueryLog`'s migration 0002): the agent
    must not read its own rejection log.

    Every row carries a resolved `user`. Post-pivot, the anonymous /
    bad-token rejection path goes through Redis counters
    (`throttle.record_attempt` + silent IP block via `throttle.is_ip_blocked`),
    not through this table — so `user` is non-nullable. `token_pk`
    stringifies `AccessToken.pk` for the same decoupling reason as
    `MCPQueryLog.token_id`. `application_name` is a string rather than
    a FK so a future cleanup of stale dynamically-registered
    Applications (Phase 4) does not cascade or null-out audit history.
    """

    # Reason vocabulary lives in `schemas.AuthRejectionReason` (StrEnum,
    # mirrors `OutcomeReason`). Imported here only for the `choices=` kwarg
    # so admin and migration state record the closed set. Two writers
    # reference the enum directly: `auth.py` for per-request gate denials,
    # and `signals.py` for the revocation rows. Note: the
    # high-volume "bad / expired / unknown bearer" path is deliberately
    # absent from the enum and from this table — see `AuthRejectionReason`'s
    # docstring for the django-axes-on-Redis deferral rationale.
    REASON_CHOICES = tuple(
        (r.value, label)
        for r, label in (
            (
                AuthRejectionReason.BAD_APPLICATION,
                "Token not issued by an mcp-sql Application",
            ),
            (AuthRejectionReason.BAD_SCOPE, "Token does not carry mcp:sql scope"),
            (
                AuthRejectionReason.INACTIVE_OR_NON_STAFF,
                "User is not an active staff member",
            ),
            (AuthRejectionReason.NO_MFA, "User does not have a verified TOTP device"),
            (
                AuthRejectionReason.NO_PERM,
                "User holds no MCP profile permission",
            ),
            (
                AuthRejectionReason.AMBIGUOUS_PROFILE,
                "User is assigned to more than one MCP profile",
            ),
            (AuthRejectionReason.NO_SESSION, "User has no live Django session"),
            (
                AuthRejectionReason.SESSION_LOGOUT,
                "MCP tokens revoked on user logout",
            ),
            (
                AuthRejectionReason.PASSWORD_CHANGED,
                "MCP tokens revoked on password change",
            ),
        )
    )

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="+",
    )
    token_pk = models.CharField(max_length=64, blank=True, default="")
    application_name = models.CharField(max_length=255, blank=True, default="")
    # The token's Application `redirect_uris` at rejection time — the same
    # attribution as `MCPQueryLog.client_redirect`. Blank when there is no
    # token in hand (the revocation rows).
    client_redirect = models.CharField(
        max_length=CLIENT_REDIRECT_MAX_LENGTH, blank=True, default=""
    )
    reason = models.CharField(max_length=64, choices=REASON_CHOICES)
    error = models.TextField(blank=True, default="")
    client_ip = models.GenericIPAddressField(null=True, blank=True)
    started_at = models.DateTimeField()

    class Meta:
        ordering = ("-started_at",)
        indexes = (
            models.Index(fields=("user", "started_at")),
            models.Index(fields=("reason", "started_at")),
        )
        verbose_name = "MCP auth rejection log"
        verbose_name_plural = "MCP auth rejection logs"

    def __str__(self) -> str:
        who = self.user_id or "anon"
        return (
            f"#{self.pk} {self.reason} user={who} {self.started_at:%Y-%m-%d %H:%M:%S}"
        )


class MCPRefreshTokenFamily(models.Model):
    """When the consent behind a refresh-token chain was given.

    Used only when `MCP_SQL["REFRESH_TOKEN_MAX_AGE_SECONDS"]` turns refresh
    tokens on. DOT gives a refresh token a `token_family` UUID, new at the
    authorization-code exchange and inherited on each rotation; the row here
    is written at that exchange (`MCPOAuth2Validator.save_bearer_token`) and
    the hard cap is measured from it. DOT's own rows cannot carry it: the
    chain's first row need not survive `cleartokens`. A family without a row
    is refused. Rows past the cap are pruned at each new exchange.
    """

    token_family = models.UUIDField(primary_key=True)
    consented_at = models.DateTimeField(db_index=True)

    class Meta:
        verbose_name = "MCP refresh-token family"
        verbose_name_plural = "MCP refresh-token families"

    def __str__(self) -> str:
        return f"{self.token_family} (consented {self.consented_at:%Y-%m-%d %H:%M})"
