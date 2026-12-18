"""Fixtures of the OAuth server tests."""

import pytest
from django.core.cache import cache
from test_project import mcp_consent

from tests.factories import UserFactory


@pytest.fixture(name="user")
def user_fixture():
    """Create a user of the product."""
    return UserFactory()


@pytest.fixture(name="logged_client")
def logged_client_fixture(client, user):
    """Return a Django test client signed in as the user."""
    client.force_login(user)
    return client


@pytest.fixture(autouse=True)
def _clear_cache():
    """Start every test with empty rate limit and failure counters."""
    cache.clear()


@pytest.fixture(autouse=True)
def _reset_shared_folders():
    """Forget the folders shared and the users blocked by previous tests."""
    mcp_consent.SHARED.clear()
    mcp_consent.BLOCKED_USERS.clear()
