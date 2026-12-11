"""Tests of the Streamable HTTP transport and the authentication of the MCP endpoint."""

from datetime import timedelta

import pytest
from django.utils import timezone

from lasuite.future.mcp.testing import MCPTestClient, create_access_token, create_consent
from lasuite.future.oauth_server.models import Consent
from tests.factories import UserFactory
from tests.oauth_flow import RESOURCE

pytestmark = pytest.mark.django_db

RESOURCE_METADATA = 'resource_metadata="http://testserver/.well-known/oauth-protected-resource/mcp"'


def test_protected_resource_metadata(client):
    """RFC 9728 metadata names the MCP endpoint and its authorization server, at both paths."""
    for path in ("/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"):
        metadata = client.get(path).json()

        assert metadata["resource"] == "http://testserver/mcp"
        assert metadata["authorization_servers"] == ["http://testserver"]
        assert metadata["bearer_methods_supported"] == ["header"]


def test_missing_token_points_to_the_metadata(client):
    """Without token, the 401 tells the client where to start the authorization."""
    response = client.post("/mcp", {}, content_type="application/json")

    assert response.status_code == 401
    assert RESOURCE_METADATA in response["WWW-Authenticate"]


def test_invalid_token_is_rejected(client):
    """An unknown token gets 401 too."""
    assert MCPTestClient(client, "unknown").request("tools/list").status_code == 401


@pytest.mark.parametrize("resource", ["http://testserver/other-mcp", None])
def test_token_for_another_or_no_resource_is_rejected(client, consent, resource):
    """A token issued for another audience, or for none, is refused: no token passthrough."""
    token = create_access_token(consent, resource or RESOURCE)
    if resource is None:
        from oauth2_provider.models import get_access_token_model  # noqa: PLC0415

        get_access_token_model().objects.update(resource=[])

    assert MCPTestClient(client, token).request("tools/list").status_code == 401


@pytest.mark.parametrize(
    "change", [{"revoked_at": timezone.now()}, {"expires_at": timezone.now() - timedelta(seconds=1)}]
)
def test_revoked_or_expired_consent_is_rejected(client, consent, change):
    """Revoking or expiring the consent cuts its tokens immediately."""
    token = create_access_token(consent, RESOURCE)
    Consent.objects.filter(pk=consent.pk).update(**change)

    assert MCPTestClient(client, token).request("tools/list").status_code == 401


def test_inactive_user_is_rejected(client):
    """A deactivated account cannot use a token anymore."""
    user = UserFactory()
    token = create_access_token(create_consent(user), RESOURCE)
    type(user).objects.filter(pk=user.pk).update(is_active=False)

    assert MCPTestClient(client, token).request("tools/list").status_code == 401


def test_use_is_recorded_on_the_consent(mcp, consent):
    """last_used_at shows the user when a client last used its access."""
    mcp.request("tools/list")

    consent.refresh_from_db()
    assert consent.last_used_at is not None


@pytest.mark.parametrize("method", ["get", "delete", "put"])
def test_only_post_is_allowed(client, method):
    """GET streams and DELETE sessions no longer exist."""
    assert getattr(client, method)("/mcp").status_code == 405


def test_origin_must_be_allowed(mcp, settings):
    """Browser origins must be explicitly allowed (DNS rebinding)."""
    settings.MCP_SERVER_ALLOWED_ORIGINS = ["http://localhost:6274"]

    assert mcp.request("tools/list", headers={"Origin": "https://attacker.example"}).status_code == 403
    assert mcp.request("tools/list", headers={"Origin": "http://localhost:6274"}).status_code == 200


def test_rate_limit_per_consent(mcp, settings):
    """A looping agent is slowed down."""
    settings.MCP_SERVER_THROTTLE_RATE = "2/minute"

    assert [mcp.request("tools/list").status_code for _ in range(3)] == [200, 200, 429]


def test_json_rpc_errors(mcp):
    """Parse errors, batches, header mismatches and unknown versions or methods."""
    headers = {"Authorization": f"Bearer {mcp.token}"}
    parse_error = mcp.client.post("/mcp", "{not json", content_type="application/json", headers=headers)
    batch = mcp.client.post("/mcp", [{"jsonrpc": "2.0"}], content_type="application/json", headers=headers)
    notification = mcp.client.post(
        "/mcp",
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        content_type="application/json",
        headers=headers,
    )
    mismatch = mcp.request("tools/list", headers={"Mcp-Method": "tools/call"})
    unsupported = mcp.request(
        "tools/list",
        {"_meta": {"io.modelcontextprotocol/protocolVersion": "2030-01-01"}},
        headers={"MCP-Protocol-Version": "2030-01-01"},
    )
    unknown = mcp.request("resources/list")

    assert (parse_error.status_code, parse_error.json()["error"]["code"]) == (400, -32700)
    assert (batch.status_code, batch.json()["error"]["code"]) == (400, -32600)
    assert notification.status_code == 202
    assert (mismatch.status_code, mismatch.json()["error"]["code"]) == (400, -32020)
    assert (unsupported.status_code, unsupported.json()["error"]["code"]) == (400, -32022)
    assert (unknown.status_code, unknown.json()["error"]["code"]) == (404, -32601)
