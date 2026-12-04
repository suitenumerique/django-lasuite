"""Fixtures for audit logging tests."""

import pytest

from lasuite.future.logging.audit.request import request_id_context
from lasuite.future.logging.audit.testing import capture_audit


@pytest.fixture
def isolated_request_id():
    """Keep request IDs from middleware tests local to the test."""
    token = request_id_context.set(None)
    try:
        yield
    finally:
        request_id_context.reset(token)


@pytest.fixture
def audit_events():
    """Collect events emitted during the test."""
    with capture_audit() as events:
        yield events
