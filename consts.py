"""Which OAuth clients this server serves.

`is_mcp_application` is the check for a client; `is_mcp_application_name` is its
part that needs only the name. The names themselves are settings
(`mcp_sql_settings.APPLICATION_NAME` / `.APPLICATION_NAME_PREFIX`).
"""

import re
from typing import TYPE_CHECKING

from mcp_sql.conf import mcp_sql_settings

if TYPE_CHECKING:
    from oauth2_provider.models import Application

# What `/o/register` appends to `APPLICATION_NAME_PREFIX`: `secrets.token_urlsafe(16)`
# (always 22 characters) and, optionally, `.` + the name the client gave itself
# (`client_name_suffix`). The exact shape is required, not just the prefix, so a
# hand-created `mcp-sql-superuser` or `mcp-sql-../../x` is not recognised.
CLIENT_NAME_MAX_LENGTH = 32
_DCR_SUFFIX_RE = re.compile(
    r"[A-Za-z0-9_-]{22}"
    rf"(\.(?=[a-z0-9-]{{1,{CLIENT_NAME_MAX_LENGTH}}}\Z)[a-z0-9]+(-[a-z0-9]+)*)?"
)

# RFC 8252 §7.3: http on a loopback address, any port. It advises against
# `localhost`, which most clients use anyway. One regular expression instead of
# `urlparse` plus conditions: nothing here can be read differently by a browser.
_LOOPBACK_REDIRECT_RE = re.compile(
    r"http://(?:127\.0\.0\.1|\[::1\]|localhost)(?::([0-9]{1,5}))?(?:[/?][!-~]*)?"
)


def is_loopback_redirect(uri: str) -> bool:
    """Whether `uri` is one address on the user's own computer.

    DOT keeps an Application's addresses in one string, split on whitespace: an
    accepted `"http://127.0.0.1/cb http://evil.example/"` would be two addresses.
    """
    match = _LOOPBACK_REDIRECT_RE.fullmatch(uri)
    return (
        match is not None
        and int(match[1] or 80) <= 65535  # noqa: PLR2004 — the highest port
        and "#" not in uri
        and "\\" not in uri  # a browser reads it as `/`
    )


def client_name_suffix(client_name: object) -> str:
    """`.claude-code` for `"Claude Code"`: what a self-registered client calls itself,
    for people who read the audit log. A claim, not proof. Empty without a usable
    name (missing, not a string, not ASCII)."""
    if not isinstance(client_name, str) or not client_name.isascii():
        return ""
    words = re.sub(r"[^a-z0-9]+", "-", client_name.lower()).strip("-")
    words = words[:CLIENT_NAME_MAX_LENGTH].strip("-")
    return f".{words}" if words else ""


def is_self_registered_name(name: str) -> bool:
    """Whether `/o/register` made this Application name."""
    prefix = mcp_sql_settings.APPLICATION_NAME_PREFIX
    return name.startswith(prefix) and bool(
        _DCR_SUFFIX_RE.fullmatch(name[len(prefix) :])
    )


def is_mcp_application(application: "Application") -> bool:
    """Whether this server serves `application`: recognised by its name and, if it
    registered itself, every address it registered is on the user's own computer.

    Older versions registered others too. Such a client gets no consent page, and its
    tokens are refused.
    """
    if is_self_registered_name(application.name):
        addresses = application.redirect_uris.split()
        return bool(addresses) and all(map(is_loopback_redirect, addresses))
    return is_mcp_application_name(application.name)


def is_mcp_application_name(name: str) -> bool:
    """Return True for the canonical MCP Application or a DCR-minted one.

    The recognition predicate for "is this DOT Application part of the MCP
    surface". Two accepted shapes:

    * the exact `mcp_sql_settings.APPLICATION_NAME` — the operator-
      provisioned client from migration 0005; and
    * `APPLICATION_NAME_PREFIX` followed by a DCR token suffix. The prefix
      carries a trailing dash, so `startswith` matches ONLY dynamically-
      registered clients (`mcp-sql-<urlsafe16>`, with or without a client
      name after it), never the canonical name.

    The prefix branch additionally requires the suffix to match the DCR
    token shape (`_DCR_SUFFIX_RE`): `startswith` alone would also accept a
    hand-crafted `mcp-sql-<anything>` Application, so the shape check keeps
    recognition to the canonical name and genuinely DCR-minted names only.
    See `docs/architecture.md` ("Watch out: trailing dash on APPLICATION_NAME_PREFIX")
    for the rationale and the deliberately-looser logout-signal match.

    To decide whether to serve a client, use `is_mcp_application`.
    """
    if name == mcp_sql_settings.APPLICATION_NAME:
        return True
    # Operator-declared cloud clients (opt-in). Recognition is
    # SETTINGS-GATED: a cloud client is recognised only while its entry is
    # present in MCP_SQL["CLOUD_CLIENTS"], so removing the entry de-recognises
    # its outstanding tokens at the very next request (fail-closed). The
    # derived client_id carries a "." after "cloud", so it can never match the
    # DCR suffix shape below — the two namespaces stay disjoint and removal is
    # absolute (a removed cloud id can't leak back in via the DCR branch).
    # How cloud logins work: docs/oauth.md → "Cloud clients".
    if name in mcp_sql_settings.cloud_clients():
        return True
    return is_self_registered_name(name)
