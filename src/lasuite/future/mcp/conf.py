"""Settings of the MCP server, with their defaults."""

from django.conf import settings
from django.urls import reverse

DEFAULTS = {
    "MCP_SERVER_NAME": "lasuite-mcp",
    "MCP_SERVER_TITLE": None,
    "MCP_SERVER_VERSION": "1.0.0",
    # Shown to the model by server/discover and initialize: how to use the tools.
    "MCP_SERVER_INSTRUCTIONS": "",
    # Canonical URL of the MCP endpoint, the audience of its tokens. Must equal a
    # resource of OAUTH_SERVER_RESOURCES. Deduced from the request when unset.
    "MCP_SERVER_RESOURCE_URL": None,
    "MCP_SERVER_RESOURCE_NAME": None,
    # Browser origins allowed to call the endpoint; requests without Origin header
    # (clients calling from their servers) are always accepted.
    "MCP_SERVER_ALLOWED_ORIGINS": [],
    "MCP_SERVER_THROTTLE_RATE": "120/minute",
    # Cache hints of server/discover and tools/list, in milliseconds.
    "MCP_SERVER_DISCOVER_TTL_MS": 60 * 60 * 1000,
    "MCP_SERVER_TOOLS_LIST_TTL_MS": 5 * 60 * 1000,
}

LATEST_PROTOCOL_VERSION = "2026-07-28"
# Earlier revisions, still spoken by some clients: they start with initialize.
LEGACY_PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26"]
SUPPORTED_PROTOCOL_VERSIONS = [LATEST_PROTOCOL_VERSION, *LEGACY_PROTOCOL_VERSIONS]


def get_setting(name):
    """Return a setting of the MCP server, or its default."""
    return getattr(settings, name, DEFAULTS[name])


def get_resource_url(request):
    """Return the canonical URL of the MCP endpoint."""
    return get_setting("MCP_SERVER_RESOURCE_URL") or request.build_absolute_uri(reverse("mcp"))


def get_server_info():
    """Return the server's identity, as an MCP Implementation object."""
    info = {"name": get_setting("MCP_SERVER_NAME"), "version": get_setting("MCP_SERVER_VERSION")}
    if get_setting("MCP_SERVER_TITLE"):
        info["title"] = get_setting("MCP_SERVER_TITLE")
    return info
