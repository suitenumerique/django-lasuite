"""Settings of the La Suite layer over django-oauth-toolkit, and DOT settings to start from."""

from functools import cache

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.utils.module_loading import import_string

DEFAULTS = {
    # Resources (RFC 8707) tokens can be issued for, e.g. ["https://drive.example/mcp"].
    # Required: a token without resource would be accepted by any resource server.
    "OAUTH_SERVER_RESOURCES": [],
    # Absolute lifetime of a consent, in seconds: after it, the user connects again.
    "OAUTH_SERVER_CONSENT_LIFETIME": 90 * 24 * 60 * 60,
    "OAUTH_SERVER_AUTHORIZATION_REQUEST_LIFETIME": 10 * 60,
    # How long revoked or expired consents are kept before the purge, for history.
    "OAUTH_SERVER_CONSENT_RETENTION": 30 * 24 * 60 * 60,
    # Redirect URIs a dynamically registered client may use, e.g.
    # ["https://claude.ai/api/mcp/auth_callback", "http://localhost:*"]. Scheme, host
    # and query must be equal; ":*" after the host accepts any port; the path is an
    # fnmatch pattern, any path when empty. URIs with user information are refused.
    "OAUTH_SERVER_ALLOWED_REDIRECT_URIS": [],
    # Dynamic registrations allowed per client IP address and hour. Behind reverse
    # proxies, set REST_FRAMEWORK["NUM_PROXIES"] so that the address is read from
    # X-Forwarded-For: REMOTE_ADDR would be the proxy's, shared by every user.
    "OAUTH_SERVER_REGISTRATIONS_PER_HOUR": 10,
    # Failed client authentications allowed per client IP address and hour on the
    # token and revocation endpoints; each one costs a slow hash of a client secret.
    "OAUTH_SERVER_CLIENT_AUTH_FAILURES_PER_HOUR": 30,
    # Where the authorization endpoint sends a signed-in user to approve the request.
    # "{request_id}" is replaced. A path is resolved against the request's host.
    "OAUTH_SERVER_CONSENT_URL": "/oauth/consent/{request_id}",
    # Where anonymous users sign in, and the parameter carrying the URL to come back to.
    "OAUTH_SERVER_LOGIN_URL": None,
    "OAUTH_SERVER_LOGIN_REDIRECT_FIELD_NAME": "next",
    # Product hook that validates, stores and describes the resources chosen on the
    # consent page, such as the folders shared with the client.
    "OAUTH_SERVER_CONSENT_HANDLER": "lasuite.future.oauth_server.consent.ConsentHandler",
}


def get_setting(name):
    """Return a setting of the La Suite layer, or its default."""
    return getattr(settings, name, DEFAULTS[name])


@cache
def _load_consent_handler(path):
    return import_string(path)()


def get_consent_handler():
    """Return the consent handler of the product."""
    return _load_consent_handler(get_setting("OAUTH_SERVER_CONSENT_HANDLER"))


def oauth2_provider_settings(  # noqa: PLR0913
    *,
    issuer,
    resource,
    resource_name="",
    cimd_allowed_hosts=(),
    access_token_lifetime=60 * 60,
    refresh_token_lifetime=30 * 24 * 60 * 60,
    allow_http_loopback=False,
    **overrides,
):
    """
    Return an OAUTH2_PROVIDER setting suited to an MCP authorization server.

    It turns on every RFC 9700 safeguard of django-oauth-toolkit, including tokens
    stored only as hashes, and allows only the authorization code and refresh token
    grants. `allow_http_loopback` lets local clients such as MCP Inspector or Claude
    Code use http://localhost redirect URIs, for development.
    """
    redirect_schemes = ["https", "http"] if allow_http_loopback else ["https"]
    provider = {
        "OIDC_ISS_ENDPOINT": issuer,
        "OAUTH2_VALIDATOR_CLASS": "lasuite.future.oauth_server.validators.ConsentOAuth2Validator",
        "OAUTH2_RESPONSE_TYPES_SUPPORTED": ["code"],
        "OAUTH2_GRANT_TYPES_SUPPORTED": ["authorization_code", "refresh_token"],
        # MCP clients are mostly public clients, which rely on PKCE instead of a secret
        "OAUTH2_TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED": ["none", "client_secret_basic", "client_secret_post"],
        "SCOPES": {"mcp": "Use the MCP tools on your behalf"},
        "DEFAULT_SCOPES": ["mcp"],
        "PKCE_REQUIRED": True,
        "ACCESS_TOKEN_EXPIRE_SECONDS": access_token_lifetime,
        "REFRESH_TOKEN_EXPIRE_SECONDS": refresh_token_lifetime,
        "ROTATE_REFRESH_TOKEN": True,
        "REFRESH_TOKEN_REUSE_PROTECTION": True,
        "REFRESH_TOKEN_GRACE_PERIOD_SECONDS": 0,
        "ALLOWED_REDIRECT_URI_SCHEMES": redirect_schemes,
        "ALLOW_LOCALHOST_LOOPBACK": allow_http_loopback,
        "ALLOW_URI_WILDCARDS": False,
        "REQUEST_APPROVAL_PROMPT": "force",
        "COMPLIANT_BCP_RFC9700_IMPLICIT_GRANT": True,
        "COMPLIANT_BCP_RFC9700_PASSWORD_GRANT": True,
        "COMPLIANT_BCP_RFC9700_PKCE_METHOD": True,
        "COMPLIANT_BCP_RFC9700_ACCESS_TOKEN_TRANSPORT": True,
        "COMPLIANT_BCP_RFC9700_AUTHZ_RESPONSE_ISS": True,
        "COMPLIANT_BCP_RFC9700_TOKEN_STORAGE": True,
        "COMPLIANT_BCP_RFC9700_REFRESH_TOKEN": True,
        "COMPLIANT_BCP_RFC9700_REDIRECT_URI_SCHEME": not allow_http_loopback,
        "COMPLIANT_BCP_RFC9700_REDIRECT_URI_MATCHING": True,
        "COMPLIANT_BCP_RFC9700_PKCE_REQUIRED": True,
        "DCR_ENABLED": True,
        "DCR_REGISTRATION_PERMISSION_CLASSES": (
            "lasuite.future.oauth_server.permissions.AllowedRedirectUrisDCRPermission",
        ),
        "CIMD_ENABLED": bool(cimd_allowed_hosts),
        "CIMD_REGISTRATION_PERMISSION_CLASSES": ("oauth2_provider.cimd.HostAllowlistCIMDPermission",),
        "CIMD_ALLOWED_HOSTS": list(cimd_allowed_hosts),
        "OAUTH2_PROTECTED_RESOURCE_IDENTIFIER": resource,
        "OAUTH2_PROTECTED_RESOURCE_AUTHORIZATION_SERVERS": [issuer],
        "OAUTH2_PROTECTED_RESOURCE_NAME": resource_name,
    }
    provider.update(overrides)
    _check_cimd_allowed_hosts(provider["CIMD_ALLOWED_HOSTS"])
    return provider


def _check_cimd_allowed_hosts(hosts):
    """
    Refuse CIMD hosts that cover more than one known host.

    Whoever can publish a metadata document on an allowed host registers a client
    under that host's name, shown as verified on the consent page: "*" would let
    any site do so, and ".example.com" every subdomain, including user-hosted ones.
    """
    for host in hosts:
        if not isinstance(host, str) or not host or "*" in host or host.startswith("."):
            raise ImproperlyConfigured(f"CIMD allowed hosts must be exact hostnames, not {host!r}.")
