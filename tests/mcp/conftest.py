"""Fixtures of the MCP server tests."""

import pytest
from django.core.cache import cache

from lasuite.future.mcp.testing import MCPTestClient, create_access_token, create_consent
from tests.factories import UserFactory
from tests.oauth_flow import RESOURCE


@pytest.fixture(autouse=True)
def _clear_throttle_cache():
    """Start every test with empty rate limit buckets."""
    cache.clear()


@pytest.fixture(name="consent")
def consent_fixture():
    """Create an active consent of a user to the test client."""
    return create_consent(UserFactory())


@pytest.fixture(name="mcp")
def mcp_fixture(client, consent):
    """Return a modern MCP client holding a valid access token."""
    return MCPTestClient(client, create_access_token(consent, RESOURCE))


@pytest.fixture(name="user")
def user_fixture():
    """Create a user of the product."""
    return UserFactory()


@pytest.fixture(name="logged_client")
def logged_client_fixture(client, user):
    """Return a Django test client signed in as the user."""
    client.force_login(user)
    return client
