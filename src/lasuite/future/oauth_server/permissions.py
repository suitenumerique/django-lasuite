"""Who may register a client dynamically (RFC 7591)."""

import json
from fnmatch import fnmatchcase

from django.core.cache import cache

from .conf import get_setting


def is_redirect_uri_allowed(redirect_uri):
    """Whether a redirect URI matches one of the patterns of OAUTH_SERVER_ALLOWED_REDIRECT_URIS."""
    return isinstance(redirect_uri, str) and any(
        fnmatchcase(redirect_uri, pattern) for pattern in get_setting("OAUTH_SERVER_ALLOWED_REDIRECT_URIS")
    )


class AllowedRedirectUrisDCRPermission:
    """
    Let anyone register, but only with allowed redirect URIs, and a few times per hour.

    Dynamic registration cannot prove who the client is: anyone can call itself
    "Claude". The allowlist makes sure the authorization code can only be sent to
    the redirect URIs of known clients.
    """

    def has_permission(self, request) -> bool:
        """Check the redirect URIs of the registration request and the rate per IP address."""
        try:
            metadata = json.loads(request.body or b"{}")
        except ValueError:
            return False
        redirect_uris = metadata.get("redirect_uris") if isinstance(metadata, dict) else None
        if not isinstance(redirect_uris, list) or not redirect_uris:
            return False
        if not all(is_redirect_uri_allowed(uri) for uri in redirect_uris):
            return False

        key = f"oauth-server-dcr:{request.META.get('REMOTE_ADDR', '')}"
        cache.add(key, 0, timeout=60 * 60)
        try:
            count = cache.incr(key)
        except ValueError:
            count = 1
        return count <= get_setting("OAUTH_SERVER_REGISTRATIONS_PER_HOUR")
