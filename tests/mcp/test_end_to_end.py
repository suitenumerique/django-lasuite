"""The whole journey of a client: discovery, registration, consent, tools, refresh, revocation."""

import json

import pytest
from django.core.cache import cache

from lasuite.future.mcp.testing import MCPTestClient
from tests.oauth_flow import full_flow, refresh

pytestmark = pytest.mark.django_db


def test_client_journey(logged_client, client, user):
    """A client discovers the server, registers, gets a token through the user's consent, then uses it."""
    cache.clear()
    challenge = client.post("/mcp", {}, content_type="application/json")
    metadata_url = challenge["WWW-Authenticate"].split('resource_metadata="')[1].split('"')[0]
    resource_metadata = client.get(metadata_url.removeprefix("http://testserver")).json()
    server_metadata = client.get("/.well-known/oauth-authorization-server").json()
    assert resource_metadata["authorization_servers"] == [server_metadata["issuer"]]

    registration = client.post(
        server_metadata["registration_endpoint"].removeprefix("http://testserver"),
        json.dumps(
            {
                "client_name": "Le Chat",
                "redirect_uris": ["https://client.example/callback"],
                "token_endpoint_auth_method": "none",
            }
        ),
        content_type="application/json",
    ).json()
    from oauth2_provider.models import get_application_model  # noqa: PLC0415

    oauth_client = get_application_model().objects.get(client_id=registration["client_id"])

    logged_client.force_login(user)
    tokens = full_flow(logged_client, oauth_client)
    mcp = MCPTestClient(client, tokens["access_token"])
    assert mcp.call_tool("whoami")["structuredContent"] == {"user": user.sub, "client": oauth_client.client_id}

    refreshed = refresh(client, oauth_client, tokens["refresh_token"]).json()
    assert MCPTestClient(client, refreshed["access_token"]).request("tools/list").status_code == 200

    consent_id = logged_client.get("/api/oauth/consents/").json()[0]["id"]
    logged_client.delete(f"/api/oauth/consents/{consent_id}/")
    assert MCPTestClient(client, refreshed["access_token"]).request("tools/list").status_code == 401
    assert refresh(client, oauth_client, refreshed["refresh_token"]).json()["error"] == "invalid_grant"
