"""`/o/token/`: DOT's `TokenView`, without two grants, and with an answer for a logout
that lands just after it saved the tokens. See `docs/architecture.md` "OAuth
surface"."""

from django.http import HttpRequest
from django.http import HttpResponse
from mcp_sql.oauth import TOKEN_ERROR_HEADERS
from mcp_sql.oauth import TokenSourceGoneError
from oauth2_provider.models import get_access_token_model
from oauth2_provider.views import TokenView
from oauthlib.oauth2.rfc6749.errors import OAuth2Error
from oauthlib.oauth2.rfc6749.errors import UnsupportedGrantTypeError

# The package has no device sign-in, and `openid` is oauthlib's alias for the
# authorization code, which DOT does not handle. Both could end in a 500.
_REFUSED_GRANT_TYPES = frozenset(
    {"openid", "urn:ietf:params:oauth:grant-type:device_code"}
)


def _error_response(error: OAuth2Error) -> HttpResponse:
    return HttpResponse(
        error.json, status=error.status_code, headers=TOKEN_ERROR_HEADERS
    )


class MCPTokenView(TokenView):
    def post(
        self, request: HttpRequest, *args: object, **kwargs: object
    ) -> HttpResponse:
        if not _REFUSED_GRANT_TYPES.isdisjoint(request.POST.getlist("grant_type")):
            return _error_response(UnsupportedGrantTypeError())
        response: HttpResponse = super().post(request, *args, **kwargs)
        return response

    def authorization_flow_token_response(
        self, request: HttpRequest, *args: object, **kwargs: object
    ) -> HttpResponse:
        """DOT reads the new access token back once it is committed. A logout
        may have deleted it by then: no token is left, so say so rather than
        fail with a 500."""
        try:
            response: HttpResponse = super().authorization_flow_token_response(
                request, *args, **kwargs
            )
        except get_access_token_model().DoesNotExist:
            response = _error_response(TokenSourceGoneError())
        return response
