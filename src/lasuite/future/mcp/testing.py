"""Helpers to test a product's MCP tools without going through the OAuth flow."""

import secrets
from datetime import timedelta

from django.urls import reverse
from django.utils import timezone
from oauth2_provider.models import get_access_token_model, get_application_model, set_token_value

from lasuite.future.oauth_server.models import Consent

from .conf import LATEST_PROTOCOL_VERSION


def create_application(client_id="test-client", name="Test client"):
    """Create, or return, a public client registered by hand."""
    application, _created = get_application_model().objects.get_or_create(
        client_id=client_id,
        defaults={
            "name": name,
            "client_type": "public",
            "authorization_grant_type": "authorization-code",
            "redirect_uris": "https://client.example/callback",
        },
    )
    return application


def create_consent(user, application=None, **kwargs):
    """Create an active consent of a user to a client, with a test client if none is given."""
    return Consent.objects.create(
        user=user,
        application=application or create_application(),
        expires_at=timezone.now() + timedelta(days=1),
        **kwargs,
    )


def create_access_token(consent, resource):
    """Create a DOT access token for the consent's client and user, and return it in clear."""
    token = secrets.token_urlsafe(32)
    access_token = get_access_token_model()(
        user=consent.user,
        application=consent.application,
        expires=timezone.now() + timedelta(hours=1),
        scope="mcp",
        resource=[resource],
    )
    set_token_value(access_token, token)
    access_token.save()
    return token


class MCPTestClient:
    """Send JSON-RPC messages to the MCP endpoint with a bearer token, as a modern client does."""

    def __init__(self, client, token):
        """Wrap a Django test client and an access token."""
        self.client = client
        self.token = token
        self._next_id = 0

    def request(self, method, params=None, headers=None):
        """Send a request and return the HTTP response."""
        self._next_id += 1
        params = dict(params or {})
        params.setdefault("_meta", {"io.modelcontextprotocol/protocolVersion": LATEST_PROTOCOL_VERSION})
        all_headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": LATEST_PROTOCOL_VERSION,
            "Mcp-Method": method,
            **(headers or {}),
        }
        return self.client.post(
            reverse("mcp"),
            data={"jsonrpc": "2.0", "id": self._next_id, "method": method, "params": params},
            content_type="application/json",
            headers=all_headers,
        )

    def call_tool(self, name, arguments=None):
        """Call a tool and return the JSON-RPC result."""
        response = self.request("tools/call", {"name": name, "arguments": arguments or {}}, {"Mcp-Name": name})
        return response.json()["result"]
