"""`/o/token/`: DOT's `TokenView`, except for a logout landing just after it
saved the tokens. See `docs/architecture.md` "OAuth surface"."""

from django.http import HttpRequest
from django.http import HttpResponse
from mcp_sql.oauth import TokenSourceGoneError
from oauth2_provider.models import get_access_token_model
from oauth2_provider.views import TokenView


class MCPTokenView(TokenView):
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
            error = TokenSourceGoneError()
            response = HttpResponse(
                error.json, status=error.status_code, headers=error.headers
            )
        return response
