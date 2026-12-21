"""Resource Server Clients classes."""

from urllib.parse import quote_plus

import requests
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from joserfc.jwk import KeySet


class AuthorizationServerClient:
    """
    Client for interacting with an OAuth 2.0 authorization server.

    An authorization server issues access tokens to client applications after authenticating
    and obtaining authorization from the resource owner. It also provides endpoints for token
    introspection and JSON Web Key Sets (JWKS) to validate and decode tokens.

    This client facilitates communication with the authorization server, including:
    - Fetching token introspection responses.
    - Fetching JSON Web Key Sets (JWKS) for token validation.
    - Setting appropriate headers for secure communication as specified by RFC 7662 and RFC 9701.
    """

    _header_accept = "application/json"
    _introspection_auth_methods = frozenset({"client_secret_post", "client_secret_basic"})

    def __init__(self):
        """Require at a minimum url and url_introspection."""
        self.url = settings.OIDC_OP_URL
        self._verify_ssl = settings.OIDC_VERIFY_SSL
        self._timeout = settings.OIDC_TIMEOUT
        self._proxy = settings.OIDC_PROXY
        self._url_introspection = settings.OIDC_OP_INTROSPECTION_ENDPOINT
        self._introspection_auth_method = getattr(settings, "OIDC_RS_INTROSPECTION_AUTH_METHOD", "client_secret_post")

        missing = [
            name
            for name, value in [
                ("OIDC_OP_URL", self.url),
                ("OIDC_OP_INTROSPECTION_ENDPOINT", self._url_introspection),
            ]
            if not value
        ]

        if missing:
            raise ImproperlyConfigured(
                f"Could not instantiate {self.__class__.__name__}: missing required settings: {', '.join(missing)}"
            )

        if self._introspection_auth_method not in self._introspection_auth_methods:
            raise ImproperlyConfigured(
                f"Could not instantiate {self.__class__.__name__}: OIDC_RS_INTROSPECTION_AUTH_METHOD must be one of "
                f"{', '.join(sorted(self._introspection_auth_methods))}, got {self._introspection_auth_method!r}"
            )

    @property
    def _introspection_headers(self):
        """
        Get HTTP header for the introspection request.

        Notify the authorization server of the response format we expect by setting
        the appropriate 'Accept' header: a plain JSON object by default (RFC 7662), or
        a signed and encrypted JWT in `JWTAuthorizationServerClient`.

        The latter follows RFC 9701: https://www.rfc-editor.org/info/rfc9701.
        """
        return {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": self._header_accept,
        }

    def get_introspection(self, client_id, client_secret, token):
        """
        Retrieve introspection response about a token.

        The client authenticates with its credentials in the request body
        (client_secret_post) or in an HTTP Basic header (client_secret_basic),
        as set by OIDC_RS_INTROSPECTION_AUTH_METHOD.
        """
        data = {"token": token}
        auth = None
        if self._introspection_auth_method == "client_secret_basic":
            # RFC 6749 section 2.3.1 form-encodes both values before base64.
            # requests does not, so a ":" in the client id would break the header.
            auth = (quote_plus(client_id), quote_plus(client_secret))
        else:
            data |= {"client_id": client_id, "client_secret": client_secret}

        response = requests.post(
            self._url_introspection,
            data=data,
            auth=auth,
            headers=self._introspection_headers,
            verify=self._verify_ssl,
            timeout=self._timeout,
            proxies=self._proxy,
        )
        response.raise_for_status()
        return response.text

    def get_jwks(self):
        """Retrieve Authorization Server JWKS."""
        raise RuntimeError("get_jwks must not be used in JSON introspection mode.")

    def import_public_keys(self):
        """Retrieve and import Authorization Server JWKS."""
        raise RuntimeError("import_public_keys must not be used in JSON introspection mode.")


class JWTAuthorizationServerClient(AuthorizationServerClient):
    """
    Client for interacting with an OAuth 2.0 authorization server.

    This client is specifically designed for authorization servers that use JWTs (JSON Web Tokens)
    """

    _header_accept = "application/token-introspection+jwt"

    def __init__(self):
        """Require at a minimum url, url_jwks and url_introspection."""
        super().__init__()
        self._url_jwks = settings.OIDC_OP_JWKS_ENDPOINT

        if not self._url_jwks:
            raise ImproperlyConfigured(
                f"Could not instantiate {self.__class__.__name__}, OIDC_OP_JWKS_ENDPOINT is missing."
            )

    def get_jwks(self):
        """Retrieve Authorization Server JWKS."""
        response = requests.get(
            self._url_jwks,
            verify=self._verify_ssl,
            timeout=self._timeout,
            proxies=self._proxy,
        )
        response.raise_for_status()
        return response.json()

    def import_public_keys(self):
        """Retrieve and import Authorization Server JWKS."""
        jwks = self.get_jwks()
        return KeySet.import_key_set(jwks)
