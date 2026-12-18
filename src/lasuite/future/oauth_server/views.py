"""
The authorization endpoint: DOT validates the request, the product's page asks for consent.

DOT's own authorization view renders a Django form. La Suite products have their
own frontend, so this view stores the validated request and sends the user there;
the consent API then hands the request back to DOT.
"""

from datetime import timedelta

from django.conf import settings
from django.http import HttpResponseRedirect, JsonResponse
from django.utils import timezone
from oauth2_provider.exceptions import OAuthToolkitError
from oauth2_provider.models import get_application_model
from oauth2_provider.oauth2_validators import is_valid_resource_uri
from oauth2_provider.views.base import BaseAuthorizationView
from oauth2_provider.views.base import TokenView as DOTTokenView
from oauth2_provider.views.dynamic_client_registration import DynamicClientRegistrationManagementView
from oauthlib.oauth2.rfc6749.errors import CustomOAuth2Error

from .conf import get_setting
from .models import AuthorizationRequest
from .permissions import (
    ALLOWED_GRANT_TYPES,
    client_metadata_error,
)

STORED_CREDENTIALS = ("client_id", "redirect_uri", "response_type", "state", "code_challenge", "code_challenge_method")


class AuthorizationView(BaseAuthorizationView):
    """Validate an authorization request with DOT, then redirect to the product's consent page."""

    def get_login_url(self):
        """Use the product's login, e.g. its OIDC authentication endpoint."""
        return get_setting("OAUTH_SERVER_LOGIN_URL") or settings.LOGIN_URL

    def get_redirect_field_name(self):
        """Use the product's parameter for the URL to come back to."""
        return get_setting("OAUTH_SERVER_LOGIN_REDIRECT_FIELD_NAME")

    def render_to_response(self, context, status=400):
        """Show errors that cannot go back to the client, whose redirect URI is not trusted."""
        error = context.get("error")
        return JsonResponse(
            {
                "error": getattr(error, "error", "invalid_request"),
                "error_description": getattr(error, "description", ""),
            },
            status=status,
        )

    def _redirect_error(self, application, credentials, error, description):
        oauth_error = OAuthToolkitError(
            error=CustomOAuth2Error(error=error, description=description, state=credentials.get("state")),
            redirect_uri=credentials["redirect_uri"],
        )
        return self.error_response(oauth_error, application)

    def get(self, request, *args, **kwargs):
        """Store the request validated by DOT and open the consent page."""
        try:
            scopes, credentials = self.validate_authorization_request(request)
        except OAuthToolkitError as error:
            return self.error_response(error, application=None)

        application = get_application_model().objects.get(client_id=credentials["client_id"])
        # RFC 9700: only S256. DOT refuses "plain" when creating the code; refusing it
        # here spares the user a consent that could not succeed.
        if credentials.get("code_challenge_method") != "S256":
            return self._redirect_error(application, credentials, "invalid_request", "PKCE with S256 is required.")
        # RFC 8707: tokens are only issued for this server's own resources. DOT treats
        # a token without resource as valid everywhere, so a resource is always set.
        allowed = get_setting("OAUTH_SERVER_RESOURCES")
        resources = request.GET.getlist("resource") or allowed[:1]
        if not resources or any(not is_valid_resource_uri(uri) or uri not in allowed for uri in resources):
            return self._redirect_error(
                application, credentials, "invalid_target", "The resource is missing or unknown."
            )

        stored = {key: credentials[key] for key in STORED_CREDENTIALS if credentials.get(key) is not None}
        stored["resource"] = resources
        authorization_request = AuthorizationRequest.objects.create(
            user=request.user,
            application=application,
            credentials=stored,
            scope=" ".join(scopes),
            expires_at=timezone.now() + timedelta(seconds=get_setting("OAUTH_SERVER_AUTHORIZATION_REQUEST_LIFETIME")),
        )
        url = get_setting("OAUTH_SERVER_CONSENT_URL").format(request_id=authorization_request.id)
        if url.startswith("/"):
            url = request.build_absolute_uri(url)
        return HttpResponseRedirect(url)


class ClientConfigurationView(DynamicClientRegistrationManagementView):
    """
    The client configuration endpoint (RFC 7592), held to the rules of registration.

    DOT checks DCR_REGISTRATION_PERMISSION_CLASSES on registration only: without this
    check, a client registered with an allowed redirect URI could replace it with any
    other one, and authorization codes would go there, or switch to a grant without user.
    """

    def put(self, request, *args, **kwargs):
        """Refuse an update registration would refuse, such as another redirect URI or grant, then let DOT apply it."""
        error = client_metadata_error(request)
        if error is not None:
            return JsonResponse({"error": error[0], "error_description": error[1]}, status=400)
        return super().put(request, *args, **kwargs)


def _error(status, error, description):
    """Return an OAuth error of the token and revocation endpoints (RFC 6749 section 5.2)."""
    response = JsonResponse({"error": error, "error_description": description}, status=status)
    response["Cache-Control"] = "no-store"
    return response


class TokenView(DOTTokenView):
    """
    The token endpoint, limited to the authorization code and refresh token grants.

    DOT serves every grant on this endpoint, and refusing the others in the
    validator comes too late: for grant_type=password, oauthlib checks the user's
    password before the grant type, and answers differently whether it is right or
    wrong. Anyone could then guess passwords here, without limit. Other grants are
    now refused before DOT and oauthlib see the request.
    """

    def post(self, request, *args, **kwargs):
        """Refuse any grant but authorization_code and refresh_token, then let DOT answer."""
        # oauthlib also reads the query string: one value in all, and an allowed one
        grant_types = request.GET.getlist("grant_type") + request.POST.getlist("grant_type")
        if len(grant_types) != 1 or grant_types[0] not in ALLOWED_GRANT_TYPES:
            return _error(
                400, "unsupported_grant_type", "Only the authorization_code and refresh_token grants are supported."
            )
        return super().post(request, *args, **kwargs)
