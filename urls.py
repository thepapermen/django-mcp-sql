"""URL surface for the MCP read-only SQL pipeline.

Mounted from the project's root urlconf via `include("mcp_sql.urls")`.
Carries the seven routes the subsystem owns:

- 3 curated DOT URLs at `/o/` (authorize gated by `MCPAuthorizationView`,
  token, revoke). `/o/applications/`, `/o/authorized_tokens/`,
  `/o/introspect/`, `/o/userinfo/` are deliberately absent — no admin /
  introspection / userinfo surface is exposed.
- 1 RFC 7591 dynamic client registration endpoint at `/o/register`.
- 1 MCP transport endpoint at `/mcp/sql/`.
- 2 OAuth 2.0 discovery URLs (RFC 9728 + RFC 8414) at `.well-known/...`.
- Per configured tool surface (`MCP_SQL["TOOL_SURFACES"]`, opt-in, none by
  default): its transport at its `PATH` (plus a slash-less alias) and its
  RFC 9728 document at `.well-known/oauth-protected-resource/<PATH>` —
  `surface_urlpatterns()`, built from settings when this module is imported.

Keeping the routes here makes the entire surface mount/unmountable from
the project urlconf in one `include()` line. The URL names are the stable
contract every `reverse(...)` call site depends on.
"""

from django.urls import URLPattern
from django.urls import path
from mcp_sql.conf import mcp_sql_settings
from mcp_sql.decorators import cap_request_body
from mcp_sql.decorators import refuse_malformed
from mcp_sql.views.discovery import authorization_server_metadata
from mcp_sql.views.discovery import protected_resource_metadata
from mcp_sql.views.discovery import surface_protected_resource_metadata
from mcp_sql.views.mcp_endpoint import mcp_endpoint
from mcp_sql.views.oauth_authorize import MCPAuthorizationView
from mcp_sql.views.oauth_token import MCPTokenView
from mcp_sql.views.registration import register_client
from mcp_sql.views.surface_endpoint import build_surface_endpoint
from oauth2_provider import views as oauth2_views


def surface_urlpatterns() -> list[URLPattern]:
    """The routes of every configured tool surface, read from settings now.

    Per surface: the transport at `PATH` (named `ToolSurface.url_name`, the
    canonical spelling `reverse()` and the RFC 9728 `resource` use) plus the
    slash-less alias (for the same reason `/mcp/sql` has one: a client that
    strips the slash POSTs there, and `APPEND_SLASH` cannot redirect a POST),
    and the discovery document at `.well-known/oauth-protected-resource/`
    + `PATH` without its trailing slash — RFC 9728 §3.1 inserts the
    well-known prefix between the host and the resource path, as for
    `/mcp/sql`. The transport and the discovery document are not body-capped
    here: the transport's auth class caps its body (1 MiB), and discovery is
    GET-only.
    """
    patterns: list[URLPattern] = []
    for surface in mcp_sql_settings.tool_surfaces().values():
        endpoint = build_surface_endpoint(surface.name)
        bare = surface.path.rstrip("/")
        patterns += [
            path(surface.path, endpoint, name=surface.url_name),
            path(bare, endpoint),
            path(
                f".well-known/oauth-protected-resource/{bare}",
                surface_protected_resource_metadata,
                {"surface_name": surface.name},
                name=surface.metadata_url_name,
            ),
        ]
    return patterns


urlpatterns = [
    # Curated subset of django-oauth-toolkit URLs. Each OAuth endpoint is
    # wrapped in `cap_request_body` (64 KiB) — their bodies are sub-KB
    # form/JSON, and `/o/token/` + `/o/register` are anonymous, so the cap
    # closes an anonymous memory-amplification vector the consumer's global
    # upload limit would otherwise leave open. `/mcp/sql/` is capped
    # separately (1 MiB) in the auth class, since its body carries the SQL.
    path(
        "o/authorize/",
        cap_request_body()(MCPAuthorizationView.as_view()),
        name="authorize",
    ),
    path(
        "o/token/",
        cap_request_body()(refuse_malformed(MCPTokenView.as_view())),
        name="token",
    ),
    path(
        "o/revoke_token/",
        cap_request_body()(refuse_malformed(oauth2_views.RevokeTokenView.as_view())),
        name="revoke-token",
    ),
    # RFC 7591 dynamic client registration. Required by Claude Code's MCP
    # SDK; anonymous POST gated by loopback-only redirect_uris and
    # `skip_authorization=False` so dynamically-registered clients still
    # hit the consent screen (prevents silent-consent token theft).
    path(
        "o/register",
        cap_request_body()(register_client),
        name="oauth_dynamic_client_registration",
    ),
    # MCP read-only SQL transport endpoint. Bearer-auth via
    # `MCPOAuth2Authentication`; CSRF is exempt via decorator on the view.
    # `/mcp/sql/` is canonical (what `reverse()` + the RFC 9728 `resource`
    # advertise); the slash-less alias below accepts clients that normalise the
    # trailing slash off the connector URL (Claude.ai's web connector POSTs to
    # `/mcp/sql`). Without it, `APPEND_SLASH` can't 301-redirect a POST (that
    # would drop the body) and Django 500s instead of serving the transport.
    path("mcp/sql/", mcp_endpoint, name="mcp_sql_endpoint"),
    path("mcp/sql", mcp_endpoint),
    # OAuth 2.0 discovery surface (RFC 9728 + RFC 8414). Path layout is
    # spec-mandated: RFC 9728 inserts `.well-known/oauth-protected-resource`
    # after the host, then appends the resource path (`/mcp/sql`); RFC 8414
    # §3.1 suffixes the AS metadata path with the issuer's path component
    # (`/o`, matching DOT's mount).
    path(
        ".well-known/oauth-protected-resource/mcp/sql",
        protected_resource_metadata,
        name="mcp_sql_protected_resource_metadata",
    ),
    path(
        ".well-known/oauth-authorization-server/o",
        authorization_server_metadata,
        name="oauth_authorization_server_metadata",
    ),
    *surface_urlpatterns(),
]
