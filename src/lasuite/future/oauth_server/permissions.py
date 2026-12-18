"""Who may register a client dynamically (RFC 7591)."""

import json
import re
from dataclasses import dataclass
from fnmatch import fnmatchcase
from urllib.parse import unquote, urlsplit

from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured
from oauth2_provider.settings import oauth2_settings
from rest_framework.settings import api_settings
from rest_framework.throttling import BaseThrottle, SimpleRateThrottle

from .conf import get_setting

DEFAULT_PORTS = {"http": 80, "https": 443}
ANY_PORT = ":*"
# Whitespace, control characters and backslashes: browsers and Python do not split
# such URIs the same way, so the host Python reads may not be the one a browser visits.
MAX_DECODING_ROUNDS = 3
UNSAFE_CHARACTERS = re.compile(r"[\s\x00-\x1f\x7f\\]")


@dataclass(frozen=True)
class RedirectUriPattern:
    """One entry of OAUTH_SERVER_ALLOWED_REDIRECT_URIS, split into the parts compared."""

    scheme: str
    hostname: str
    port: int | None  # None: any port, for loopback clients (RFC 8252 section 7.3)
    path: str  # fnmatch pattern of the path; empty: any path
    query: str

    @classmethod
    def parse(cls, pattern):
        """Split a pattern such as "http://localhost:*" or "https://claude.ai/api/mcp/auth_callback"."""
        parts = urlsplit(pattern)
        netloc, any_port = parts.netloc, parts.netloc.endswith(ANY_PORT)
        if any_port:
            netloc = netloc.removesuffix(ANY_PORT)
        authority = urlsplit(f"//{netloc}")
        if not parts.scheme or not authority.hostname or "@" in netloc:
            raise ImproperlyConfigured(f"Invalid pattern in OAUTH_SERVER_ALLOWED_REDIRECT_URIS: {pattern!r}")
        port = None if any_port else authority.port or DEFAULT_PORTS.get(parts.scheme)
        return cls(parts.scheme, authority.hostname, port, parts.path, parts.query)

    def matches(self, uri):
        """Whether a redirect URI, already split and checked, matches the pattern."""
        port = uri.port or DEFAULT_PORTS.get(uri.scheme)
        return (
            uri.scheme == self.scheme
            and uri.hostname == self.hostname
            and (self.port is None or port == self.port)
            and (not self.path or fnmatchcase(uri.path, self.path))
            and uri.query == self.query
        )


def has_dot_segments(path):
    """
    Whether a path has "." or ".." segments, even percent-encoded, which move it elsewhere.

    The pattern "https://client.example/oauth/*" matches "/oauth/../evil", which a
    browser opens as "/evil". The path is decoded until it is stable, to catch
    "%2e%2e" and "%252e%252e"; ";" starts parameters some servers ignore ("..;").
    """
    for _ in range(MAX_DECODING_ROUNDS):
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    else:
        return True  # Still encoded after several rounds: nobody sends that in good faith
    return any(segment.split(";", 1)[0] in {".", ".."} for segment in path.split("/"))


def is_redirect_uri_allowed(redirect_uri):
    """
    Whether a redirect URI matches one of the patterns of OAUTH_SERVER_ALLOWED_REDIRECT_URIS.

    The URI is split before it is compared: scheme, host and query must equal the
    pattern's, the port too unless the pattern ends its host with ":*", and the path
    must match the pattern's path, as an fnmatch pattern. A wildcard can therefore
    never reach the host: "http://localhost:1@attacker.example/" has the host
    attacker.example, and URIs with user information are refused anyway. Paths with
    "." or ".." segments are refused, so that a path wildcard cannot leave its prefix.
    """
    if not isinstance(redirect_uri, str) or UNSAFE_CHARACTERS.search(redirect_uri):
        return False
    try:
        uri = urlsplit(redirect_uri)
        uri.port  # noqa: B018  # raises ValueError on an invalid port
    except ValueError:
        return False
    if "@" in uri.netloc or "#" in redirect_uri or not uri.hostname or has_dot_segments(uri.path):
        return False
    patterns = [RedirectUriPattern.parse(pattern) for pattern in get_setting("OAUTH_SERVER_ALLOWED_REDIRECT_URIS")]
    return any(pattern.matches(uri) for pattern in patterns)


def is_client_allowed(application, redirect_uri=None):
    """
    Whether the current settings still allow a client, and the redirect URI it uses.

    The allowlists are checked again every time a client is used, not only when it
    registers: removing an entry from OAUTH_SERVER_ALLOWED_REDIRECT_URIS, or a host
    from CIMD_ALLOWED_HOSTS, cuts off the clients that relied on it. Clients that
    identify with a metadata document (CIMD) are held to the redirect URI allowlist
    too: DOT only checks that their document is well formed, so anyone able to
    publish one on an allowed host would choose where the codes go. Clients
    created by hand in the admin are trusted as they are.
    """
    source = application.registration_source
    if source == application.RegistrationSource.CIMD:
        # Exact hostnames only, even if CIMD_ALLOWED_HOSTS was set without
        # oauth2_provider_settings: DOT also accepts "*" and ".example.com"
        allowed_hosts = {host.lower() for host in oauth2_settings.CIMD_ALLOWED_HOSTS or [] if isinstance(host, str)}
        if not oauth2_settings.CIMD_ENABLED or urlsplit(application.client_id).hostname not in allowed_hosts:
            return False
    elif source != application.RegistrationSource.DCR:
        return True
    redirect_uris = application.redirect_uris.split()
    if not redirect_uris or not all(is_redirect_uri_allowed(uri) for uri in redirect_uris):
        return False
    # DOT accepts any port on loopback redirect URIs: the one used must be allowed too
    return redirect_uri is None or is_redirect_uri_allowed(redirect_uri)


# Grants a client may use: a user always signs in and consents. DOT does not enforce
# OAUTH2_GRANT_TYPES_SUPPORTED, which only fills the server metadata.
ALLOWED_GRANT_TYPES = {"authorization_code", "refresh_token"}


def client_metadata_error(request):
    """
    Check the client metadata in the body of a registration or update request.

    Return None when it is acceptable, else an (RFC 7591 error, description) pair:
    every redirect URI must be allowed, and the client may only use the
    authorization code grant, so that no token is ever issued without a user.
    """
    try:
        metadata = json.loads(request.body or b"{}")
    except ValueError:
        return "invalid_client_metadata", "The body is not valid JSON."
    if not isinstance(metadata, dict):
        return "invalid_client_metadata", "The body must be a JSON object."

    grant_types = metadata.get("grant_types", ["authorization_code"])
    if (
        not isinstance(grant_types, list)
        or "authorization_code" not in grant_types
        or not all(isinstance(grant, str) and grant in ALLOWED_GRANT_TYPES for grant in grant_types)
    ):
        return "invalid_client_metadata", "Only the authorization_code and refresh_token grants are allowed."

    redirect_uris = metadata.get("redirect_uris")
    if (
        not isinstance(redirect_uris, list)
        or not redirect_uris
        or not all(is_redirect_uri_allowed(uri) for uri in redirect_uris)
    ):
        return "invalid_redirect_uri", "The redirect URIs are not allowed on this server."
    return None


CLIENT_AUTH_FAILURES_WINDOW = 60 * 60


def get_client_address(request):
    """
    Return the address of the client that sent the request, as DRF identifies it.

    Behind reverse proxies, REMOTE_ADDR is the proxy's address, shared by every user:
    set REST_FRAMEWORK["NUM_PROXIES"] so that the address is read from
    X-Forwarded-For. Without NUM_PROXIES, X-Forwarded-For is ignored: unlike DRF's
    default, which would trust it as sent and let anyone pick a fresh address.
    """
    if api_settings.NUM_PROXIES is None:
        return request.META.get("REMOTE_ADDR", "")
    return BaseThrottle().get_ident(request)


def _client_auth_failures_key(request):
    return f"oauth-server-client-auth-failures:{get_client_address(request)}"


def too_many_client_auth_failures(request):
    """
    Whether this address failed client authentication too often in the last hour.

    Each failed attempt costs the server a slow password hash of the client secret,
    on endpoints anyone can call. Only failures count: AI platforms refresh the
    tokens of all their users from a few addresses, and must never be throttled.
    """
    limit = get_setting("OAUTH_SERVER_CLIENT_AUTH_FAILURES_PER_HOUR")
    return cache.get(_client_auth_failures_key(request), 0) >= limit


def record_client_auth_failure(request):
    """Count a failed client authentication of this address, for an hour from the first one."""
    key = _client_auth_failures_key(request)
    cache.add(key, 0, timeout=CLIENT_AUTH_FAILURES_WINDOW)
    try:
        cache.incr(key)
    except ValueError:  # expired between add and incr
        cache.set(key, 1, timeout=CLIENT_AUTH_FAILURES_WINDOW)


class RegistrationRateThrottle(SimpleRateThrottle):
    """Limit dynamic registrations per client IP address, see get_client_address."""

    scope = "oauth_server_registration"

    def get_rate(self):
        """Read the rate from OAUTH_SERVER_REGISTRATIONS_PER_HOUR."""
        return f"{get_setting('OAUTH_SERVER_REGISTRATIONS_PER_HOUR')}/hour"

    def get_ident(self, request):
        """Return the client address, see get_client_address."""
        return get_client_address(request)

    def get_cache_key(self, request, view):
        """One bucket per client address."""
        return self.cache_format % {"scope": self.scope, "ident": self.get_ident(request)}


class AllowedRedirectUrisDCRPermission:
    """
    Let anyone register, but only with allowed redirect URIs and the authorization code grant, and a few times per hour.

    Dynamic registration cannot prove who the client is: anyone can call itself
    "Claude". The allowlist makes sure the authorization code can only be sent to
    the redirect URIs of known clients.
    """

    def has_permission(self, request) -> bool:
        """Check the client metadata of the registration request, then the rate per IP address."""
        if client_metadata_error(request) is not None:
            return False

        return RegistrationRateThrottle().allow_request(request, None)
