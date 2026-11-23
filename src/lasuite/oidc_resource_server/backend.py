"""Resource Server Backend."""

import json
import logging
from json import JSONDecodeError

import httpx2
import requests
from django.conf import settings
from django.contrib import auth
from django.core.exceptions import ImproperlyConfigured, SuspiciousOperation
from django.db import transaction
from django.utils.module_loading import import_string
from joserfc import jwe as jose_jwe
from joserfc import jwt as jose_jwt
from joserfc.errors import InvalidClaimError, InvalidTokenError, MissingClaimError
from joserfc.jwt import Token
from joserfc.registry import HeaderParameter
from rest_framework.exceptions import AuthenticationFailed

from . import utils
from .clients import AuthorizationServerClient, JWTAuthorizationServerClient

logger = logging.getLogger(__name__)


class ResourceServerBackend:
    """
    Backend of an OAuth 2.0 resource server.

    This backend is designed to authenticate resource owners to our API using the access token
    they received from the authorization server.

    In the context of OAuth 2.0, a resource server is a server that hosts protected resources and
    is capable of accepting and responding to protected resource requests using access tokens.
    The resource server verifies the validity of the access tokens issued by the authorization
    server to ensure secure access to the resources.

    For more information, visit: https://www.oauth.com/oauth2-servers/the-resource-server/
    """

    authorization_server_client_class = AuthorizationServerClient

    # pylint: disable=too-many-instance-attributes
    def __init__(self):
        """Require client_id, client_secret set and authorization_server_client provided."""
        # pylint: disable=invalid-name
        self.UserModel = auth.get_user_model()

        self._client_id = settings.OIDC_RS_CLIENT_ID
        self._client_secret = settings.OIDC_RS_CLIENT_SECRET
        self._encryption_encoding = settings.OIDC_RS_ENCRYPTION_ENCODING
        self._encryption_algorithm = settings.OIDC_RS_ENCRYPTION_ALGO
        self._signing_algorithm = settings.OIDC_RS_SIGNING_ALGO
        self._scopes = settings.OIDC_RS_SCOPES
        self._create_user = getattr(settings, "OIDC_RS_CREATE_USER", False)
        self._user_creation_backend_class = getattr(
            settings,
            "OIDC_RS_USER_CREATION_BACKEND_CLASS",
            "lasuite.oidc_login.backends.OIDCAuthenticationBackend",
        )

        self._authorization_server_client = self.authorization_server_client_class()

        if not self._client_id or not self._client_secret:
            raise ImproperlyConfigured(
                f"Could not instantiate {self.__class__.__name__}: some parameters are missing.",
            )

        self._introspection_claims_registry = jose_jwt.JWTClaimsRegistry(
            iss={"essential": False, "value": self._authorization_server_client.url},
            active={"essential": True},
            # scope is optional in RFC, but mandatory here, it may be missing if `active` is False
            scope={"essential": False},  # content validated in _verify_user_info
            # audience is optional in RFC, but mandatory here: "client_id" or "aud"
            # it might be missing if `active` is False
            **{settings.OIDC_RS_AUDIENCE_CLAIM: {"essential": False}},  # content validated in _verify_user_info
        )

        # Declare the token origin audience: to know where the token comes from
        # and store it for further use in the application
        self.token_origin_audience = None

    def get_user_info_with_introspection(self, access_token):
        """
        Get user info from an access token emitted by the authorization server.

        This method will submit the access token to the authorization server for
        introspection, to ensure its validity and obtain the associated metadata.

        It follows the specifications outlined in RFC 7662 (OAuth 2.0 Token Introspection):
        https://www.rfc-editor.org/info/rfc7662.

        The introspection response defined by RFC 7662 is a plain JSON object, which is what
        this backend expects. In our eGovernment applications, this doesn't provide sufficient
        security: use `JWTResourceServerBackend` instead. It follows RFC 9701
        https://www.rfc-editor.org/info/rfc9701, which extends RFC 7662 by returning a signed
        and encrypted JWT, for stronger assurance that the authorization server issued the
        token introspection response.
        """
        self.token_origin_audience = None  # Reset the token origin audience

        jwt = self._introspect(access_token)
        claims = self._verify_claims(jwt)
        user_info = self._verify_user_info(claims)

        self.token_origin_audience = str(user_info[settings.OIDC_RS_AUDIENCE_CLAIM])

        return user_info

    def get_or_create_user(self, access_token, id_token, payload):
        """
        Maintain API compatibility with OIDCAuthentication class from mozilla-django-oidc.

        When `OIDC_RS_CREATE_USER` is enabled and no user matches the introspected
        sub, the user is fetched or created by the `OIDC_RS_USER_CREATION_BACKEND_CLASS`
        backend, with the same rules as a regular OIDC login. The introspection response
        rarely contains the user's email or name, so that backend requests the
        userinfo endpoint with the same access token.
        """
        user = self.get_user(access_token, id_token, payload)
        if user is not None or not self._create_user:
            return user

        backend = import_string(self._user_creation_backend_class)()

        # Fetch and check the userinfo before touching the database, so the network
        # call stays out of the transaction below.
        try:
            user_info = backend.get_userinfo(access_token, None, payload)
        # A custom backend may inherit mozilla-django-oidc's method, which uses requests.
        except (httpx2.HTTPStatusError, requests.exceptions.HTTPError) as err:
            message = "Could not fetch user info"
            logger.debug("%s. Exception:", message, exc_info=True)
            raise SuspiciousOperation(message) from err

        claims = backend.get_claims_from_userinfo(user_info)
        if claims[backend.OIDC_USER_SUB_FIELD] != payload["sub"]:
            logger.warning("User info sub does not match the introspected sub")
            raise SuspiciousOperation("User info does not match the introspected user")

        # A user matched by email keeps its former sub when the sub is immutable: it is
        # not the introspected user, so roll back the update of its other fields.
        with transaction.atomic():
            user = backend.get_or_create_user_from_claims(claims)
            if user is not None and getattr(user, backend.OIDC_USER_SUB_FIELD) != payload["sub"]:
                logger.warning("User matched by email does not have the introspected sub")
                raise SuspiciousOperation("User info does not match the introspected user")

        return user

    # pylint: disable=unused-argument
    def get_user(self, access_token, id_token, payload):
        """
        Get user from an access token emitted by the authorization server.

        We don't use the access token here, as we already have the 'payload' parameter
        that contains the introspected information.
        """
        sub = payload.get("sub")
        if sub is None:
            message = "User info contained no recognizable user identification"
            logger.debug(message)
            raise SuspiciousOperation(message)

        try:
            user = self.UserModel.objects.get(sub=sub)
        except self.UserModel.DoesNotExist:
            logger.debug("Login failed: No user with %s found", sub)
            return None

        return user

    def _verify_user_info(self, introspection_response):
        """
        Verify the 'introspection_response' to get valid and relevant user info.

        The 'introspection_response' should be still active, and while authenticating
        the resource owner should have requested relevant scope to access her data in
        our resource server.

        Scope should be configured to match between the AS and the RS. The AS will filter
        all the scopes the resource owner requested to expose only the relevant ones to
        our resource server.
        """
        active = introspection_response["active"]

        if not active:
            message = "Introspected user is not active"
            logger.info("Token introspection refused because user is not active")
            raise AuthenticationFailed(message)

        requested_scopes_str = introspection_response.get("scope", None)
        if requested_scopes_str is None:
            message = "Token introspection failed due to missing 'scope' claim."
            logger.warning(message)
            raise SuspiciousOperation(message)

        requested_scopes = requested_scopes_str.split(" ")
        if set(self._scopes).isdisjoint(set(requested_scopes)):
            message = "Introspection response is missing required scopes."
            logger.warning("Token introspection failed, missing required scopes: %s", requested_scopes)
            raise SuspiciousOperation(message)

        audience = introspection_response.get(settings.OIDC_RS_AUDIENCE_CLAIM, None)
        if not audience:
            logger.warning("Token introspection failed, missing %s claim", settings.OIDC_RS_AUDIENCE_CLAIM)
            raise SuspiciousOperation("Introspection response does not provide source audience.")

        return introspection_response

    def _get_introspection(self, access_token):
        """Request introspection of an access token to the authorization server."""
        try:
            introspection_response = self._authorization_server_client.get_introspection(
                self._client_id,
                self._client_secret,
                access_token,
            )
        except httpx2.HTTPStatusError as err:
            message = "Could not fetch introspection"
            logger.debug("%s. Exception:", message, exc_info=True)
            raise SuspiciousOperation(message) from err

        return introspection_response

    def _introspect(self, access_token) -> Token:
        """
        Introspect an access token to the authorization server.

        Not implemented here:
         - introspection_str might be a JWT, not a JSON
           and therefore should be decoded
         - introspection_str might be a JWS, not a JSON
           and therefore should be verified (using self._decode)
         - introspection_str might be a JWE, not a JSON
           and therefore should be decrypted (using self._decrypt)
        """
        introspection_str = self._get_introspection(access_token)
        try:
            introspection_data = json.loads(introspection_str)
        except JSONDecodeError as exc:
            raise SuspiciousOperation("Invalid JSON for introspection") from exc

        return Token({}, introspection_data)

    def _decrypt(self, encrypted_token, private_key):
        """
        Decrypt the token encrypted by the Authorization Server (AS).

        Resource Server (RS)'s public key is used for encryption, and its private
        key is used for decryption. The RS's public key is exposed to the AS via a JWKS endpoint.
        Encryption Algorithm and Encoding should be configured to match between the AS
        and the RS.
        """
        try:
            decrypted_token = jose_jwe.decrypt_compact(
                encrypted_token,
                private_key,
                registry=jose_jwe.JWERegistry(
                    header_registry={
                        # Manage extra header parameters which are not part of the JWE standard
                        # but present in the encrypted token returned by node-oidc-provider
                        "iss": HeaderParameter(
                            "Issuer",
                            "str",
                        ),
                        "aud": HeaderParameter(
                            "Issuer",
                            "str",
                        ),
                    },
                    algorithms=[self._encryption_algorithm, self._encryption_encoding],
                ),
            )
        except Exception as err:
            message = "Token decryption failed"
            logger.debug("%s. Exception:", message, exc_info=True)
            raise SuspiciousOperation(message) from err

        return decrypted_token.plaintext

    def _decode(self, encoded_token, public_key_set):
        """
        Decode the token signed by the Authorization Server (AS).

        AS's private key is used for signing, and its public key is used for decoding.
        The AS public key is exposed via a JWK endpoint.
        Signing Algorithm should be configured to match between the AS and the RS.
        """
        try:
            token = jose_jwt.decode(
                encoded_token,
                public_key_set,
                algorithms=[self._signing_algorithm],
            )
        except ValueError as err:
            message = "Token decoding failed"
            logger.debug("%s. Exception:", message, exc_info=True)
            raise SuspiciousOperation(message) from err

        return token

    def _verify_claims(self, token):
        """
        Verify the claims of the token to ensure authentication security.

        By verifying these claims, we ensure that the token was issued by a
        trusted authorization server and is intended for this specific
        resource server. This prevents various types of attacks, such as
        token substitution or misuse of tokens issued for different clients.
        """
        try:
            self._introspection_claims_registry.validate(token.claims)
        except (InvalidClaimError, InvalidTokenError, MissingClaimError) as err:
            message = "Failed to validate token's claims"
            logger.debug("%s. Exception:", message, exc_info=True)
            raise SuspiciousOperation(message) from err

        return token.claims


class JWTResourceServerBackend(ResourceServerBackend):
    """
    Backend of an OAuth 2.0 resource server.

    Override the classic ResourceServerBackend to support JWT introspection
    tokens as described in the RFC https://datatracker.ietf.org/doc/rfc9701/

    For this implementation, we expect the introspection response to be
    in JWT format, signed and encrypted.
    """

    authorization_server_client_class = JWTAuthorizationServerClient

    def __init__(self):
        """Require client_id, client_secret set and authorization_server_client provided."""
        super().__init__()

        self._introspection_claims_registry = jose_jwt.JWTClaimsRegistry(
            # Validation for the `introspection_token` claim
            # iss is not mandatory here: validated in the upper JWT
            active={"essential": True},
            # scope is optional in RFC, but mandatory here, it may be missing if `active` is False
            scope={"essential": False},  # content validated in _verify_user_info
            # audience is optional in RFC, but mandatory here: "client_id" or "aud"
            # it might be missing if `active` is False
            **{settings.OIDC_RS_AUDIENCE_CLAIM: {"essential": False}},  # content validated in _verify_user_info
        )

    def _introspect(self, access_token):
        """
        Introspect an access token to the authorization server.

        We expect here the `token_introspection` claim to contain the
        JWT information to be verified:
         - iss
         - aud
         - iat

        Not implemented here:
         - introspection_str might be a JSON, not a JWE
         - introspection_str might be a JWS, not a JWE
        """
        introspection_str = self._get_introspection(access_token)

        private_key = utils.import_private_key_from_settings()
        jws = self._decrypt(introspection_str, private_key=private_key)

        try:
            public_key_set = self._authorization_server_client.import_public_keys()
        except (TypeError, ValueError, AttributeError, httpx2.HTTPStatusError) as err:
            message = "Could not get authorization server JWKS"
            logger.debug("%s. Exception:", message, exc_info=True)
            raise SuspiciousOperation(message) from err

        jwt = self._decode(jws, public_key_set)

        token_registry = jose_jwt.JWTClaimsRegistry(
            iss={"essential": True, "value": self._authorization_server_client.url},
            aud={"essential": True, "value": self._client_id},
            token_introspection={"essential": True},
        )

        try:
            token_registry.validate(jwt.claims)
        except (InvalidClaimError, InvalidTokenError, MissingClaimError) as err:
            logger.exception("JWTResourceServerBackend: %s", err)
            raise SuspiciousOperation("Failed to validate token's claims") from err

        introspection_data = jwt.claims["token_introspection"]

        return Token({}, introspection_data)


class ResourceServerImproperlyConfiguredBackend:
    """Fallback backend for improperly configured Resource Servers."""

    token_origin_audience = None

    def get_or_create_user(self, access_token, id_token, payload):
        """Indicate that the Resource Server is improperly configured."""
        raise AuthenticationFailed("Resource Server is improperly configured")

    def get_user_info_with_introspection(self, access_token):
        """Indicate that the Resource Server is improperly configured."""
        raise AuthenticationFailed("Resource Server is improperly configured")
