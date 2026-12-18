"""Authentication of MCP requests with django-oauth-toolkit's access tokens."""

from urllib.parse import urlsplit, urlunsplit

from oauth2_provider.contrib.rest_framework.authentication import OAuth2ProtectedResourceAuthentication
from rest_framework import exceptions

from lasuite.future.oauth_server.permissions import is_client_allowed
from lasuite.future.oauth_server.services import get_active_consent, is_user_allowed, touch_consent

from .conf import get_resource_url


def get_resource_metadata_url(request):
    """URL of the protected resource metadata (RFC 9728) of this MCP endpoint."""
    resource = urlsplit(get_resource_url(request))
    return urlunsplit(
        (resource.scheme, resource.netloc, f"/.well-known/oauth-protected-resource{resource.path}", "", "")
    )


class MCPBearerAuthentication(OAuth2ProtectedResourceAuthentication):
    """
    Accept only DOT access tokens issued for this MCP endpoint, under an active consent.

    DOT checks the token itself (hash lookup, expiration). On top of it, the token
    must name this endpoint as its resource (RFC 8707): DOT would accept a token
    without resource anywhere. The consent must still be active, older than the token, the user still allowed
    (active, and by the product's consent handler),
    and the client still allowed by the redirect URI and CIMD allowlists.

    Meant for the MCP view alone: never add it to DEFAULT_AUTHENTICATION_CLASSES,
    or a token given to an AI client would open the product's whole API.
    """

    def authenticate(self, request):
        """Return the user and the access token, with the consent on request.mcp_consent."""
        result = super().authenticate(request)
        if result is None:
            return None
        user, access_token = result

        if user is None:
            # A grant without user, such as client_credentials: nothing to act for
            raise exceptions.AuthenticationFailed("The access token was not issued for a user.")
        if not is_client_allowed(access_token.application):
            raise exceptions.AuthenticationFailed("This application is no longer allowed on this server.")
        resource = get_resource_url(request)
        if not access_token.resource or not access_token.allows_audience(resource):
            raise exceptions.AuthenticationFailed("The access token was not issued for this resource.")
        consent = (
            get_active_consent(user, access_token.application, issued_at=access_token.created)
            if is_user_allowed(user)
            else None
        )
        if consent is None:
            raise exceptions.AuthenticationFailed("The consent of this application was revoked or has expired.")

        touch_consent(consent)
        request.mcp_consent = consent
        return user, access_token

    def get_resource_metadata_url(self, request):
        """Point the client to the metadata of this MCP endpoint, to start the authorization."""
        return get_resource_metadata_url(request)
