"""Test the marketing tasks."""

from unittest import mock

from lasuite.marketing import tasks
from lasuite.marketing.backends import ContactData
from lasuite.marketing.exceptions import ContactCreationError, ContactCreationTransientError


def test_create_or_update_contact_success():
    """Test the create_or_update_contact task."""
    with mock.patch.object(tasks, "marketing") as mock_marketing:
        mock_marketing.create_or_update_contact = mock.MagicMock()

        contact_data = ContactData(
            email="test@example.com",
            attributes={"first_name": "Test"},
            list_ids=[1, 2],
            update_enabled=True,
        )

        tasks.create_or_update_contact(
            email="test@example.com", attributes={"first_name": "Test"}, list_ids=[1, 2], update_enabled=True
        )

        mock_marketing.create_or_update_contact.assert_called_once_with(contact_data, None)


def test_create_or_update_contact_with_timeout():
    """Test the create_or_update_contact task."""
    with mock.patch.object(tasks, "marketing") as mock_marketing:
        mock_marketing.create_or_update_contact = mock.MagicMock()

        contact_data = ContactData(
            email="test@example.com",
            attributes={"first_name": "Test"},
            list_ids=[1, 2],
            update_enabled=True,
        )

        tasks.create_or_update_contact(
            email="test@example.com",
            attributes={"first_name": "Test"},
            list_ids=[1, 2],
            update_enabled=True,
            timeout=30,
        )

        mock_marketing.create_or_update_contact.assert_called_once_with(contact_data, 30)


def test_create_or_update_contact_retries_on_transient_error():
    """A transient error should be retried, then raised once retries are exhausted."""
    with mock.patch.object(tasks, "marketing") as mock_marketing:
        mock_marketing.create_or_update_contact.side_effect = ContactCreationTransientError("boom")

        result = tasks.create_or_update_contact.apply(kwargs={"email": "test@example.com"})

        assert isinstance(result.result, ContactCreationTransientError)
        assert mock_marketing.create_or_update_contact.call_count == tasks.create_or_update_contact.max_retries + 1


def test_create_or_update_contact_does_not_retry_on_permanent_error():
    """A permanent error should fail the task right away."""
    with mock.patch.object(tasks, "marketing") as mock_marketing:
        mock_marketing.create_or_update_contact.side_effect = ContactCreationError("boom")

        result = tasks.create_or_update_contact.apply(kwargs={"email": "test@example.com"})

        assert isinstance(result.result, ContactCreationError)
        mock_marketing.create_or_update_contact.assert_called_once()
