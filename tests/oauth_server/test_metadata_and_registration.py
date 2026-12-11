"""Tests of the server metadata (RFC 8414) and of dynamic registration (RFC 7591)."""

import json

import pytest
from django.core.cache import cache
from oauth2_provider.models import get_application_model

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def _clear_cache():
    """Start every test with empty registration counters."""
    cache.clear()


def test_authorization_server_metadata(client):
    """The metadata advertises DOT's endpoints and every safeguard MCP clients rely on."""
    metadata = client.get("/.well-known/oauth-authorization-server").json()

    assert metadata["issuer"] == "http://testserver"
    assert metadata["authorization_endpoint"] == "http://testserver/oauth/authorize/"
    assert metadata["token_endpoint"] == "http://testserver/oauth/token/"
    assert metadata["registration_endpoint"] == "http://testserver/oauth/register/"
    assert metadata["code_challenge_methods_supported"] == ["S256"]
    assert metadata["response_types_supported"] == ["code"]
    assert metadata["grant_types_supported"] == ["authorization_code", "refresh_token"]
    assert metadata["authorization_response_iss_parameter_supported"] is True
    assert metadata["client_id_metadata_document_supported"] is True
    assert "none" in metadata["token_endpoint_auth_methods_supported"]


def register(client, metadata):
    """Call the registration endpoint."""
    return client.post("/oauth/register/", json.dumps(metadata), content_type="application/json")


def test_registration_with_allowed_redirect_uris(client):
    """An anonymous client registers when its redirect URIs are allowed."""
    response = register(
        client,
        {
            "client_name": "Le Chat",
            "redirect_uris": ["https://client.example/callback"],
            "token_endpoint_auth_method": "none",
        },
    )

    assert response.status_code == 201, response.content
    application = get_application_model().objects.get(client_id=response.json()["client_id"])
    assert application.name == "Le Chat"
    assert application.registration_source == "dcr"


@pytest.mark.parametrize(
    "redirect_uris",
    [["https://lechat.attacker.example/cb"], [], "https://client.example/callback"],
)
def test_registration_refuses_other_redirect_uris(client, redirect_uris):
    """The name proves nothing: only allowed redirect URIs can receive codes."""
    response = register(client, {"client_name": "Le Chat", "redirect_uris": redirect_uris})

    assert response.status_code == 401
    assert not get_application_model().objects.exists()


def test_registration_rate_limit(client, settings):
    """Registrations are limited per IP address."""
    settings.OAUTH_SERVER_REGISTRATIONS_PER_HOUR = 2
    metadata = {"redirect_uris": ["http://localhost:6274/oauth/callback"], "token_endpoint_auth_method": "none"}

    statuses = [register(client, metadata).status_code for _ in range(3)]

    assert statuses == [201, 201, 401]
