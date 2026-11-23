"""Brevo marketing automation integration."""

import json
import logging
from http import HTTPStatus
from urllib.parse import quote_plus

import httpx2

from lasuite.marketing.backends import ContactData
from lasuite.marketing.exceptions import ContactCreationError, ContactCreationTransientError

from .base import BaseBackend

logger = logging.getLogger(__name__)

RETRYABLE_STATUS_CODES = frozenset({408, 425, 429, 500, 502, 503, 504})


def _is_transient(err: Exception) -> bool:
    """Return True when the request failed for a reason worth retrying."""
    if isinstance(err, httpx2.HTTPStatusError):
        return err.response.status_code in RETRYABLE_STATUS_CODES
    # Network failures and timeouts; an unsupported scheme is a configuration error.
    return isinstance(err, httpx2.TransportError) and not isinstance(err, httpx2.UnsupportedProtocol)


class BrevoBackend(BaseBackend):
    """
    Brevo marketing automation integration.

    Handles:
    - Contact management and segmentation
    - Marketing campaigns and automation
    - Email communications
    """

    def __init__(self, api_key: str, api_contact_list_ids: list[int], api_contact_attributes: dict | None = None):
        """Configure the Brevo backend."""
        self._api_key = api_key
        self.api_contact_attributes = api_contact_attributes or {}
        self.api_contact_list_ids = api_contact_list_ids

    def create_or_update_contact(self, contact_data: ContactData, timeout: int = None) -> dict:
        """
        Create or update a Brevo contact.

        Args:
            contact_data: Contact information and attributes
            timeout: API request timeout in seconds

        Returns:
            dict: Brevo API response

        Raises:
            ContactCreationError: If contact creation fails
            ContactCreationTransientError: If it fails for a temporary reason
                (server error, rate limit, network error or timeout)
            ImproperlyConfigured: If required settings are missing

        Note:
            Contact attributes must be pre-configured in Brevo.
            Changes to attributes can impact existing workflows.

        """
        # First try to retrieve the contact by email
        try:
            email = quote_plus(contact_data.email)
            url = f"https://api.brevo.com/v3/contacts/{email}"
            response = httpx2.get(
                url,
                params={"identifierType": "email_id"},
                headers={"api-key": self._api_key},
                timeout=timeout or 10,
                follow_redirects=False,
            )
            response.raise_for_status()
            contact = response.json()
        except (httpx2.HTTPError, json.JSONDecodeError):
            pass
        else:
            # Add the list_ids from the contact in the contact_data
            list_ids = contact.get("listIds", [])
            contact_data.list_ids = (contact_data.list_ids or []) + list_ids

        attributes = {
            **self.api_contact_attributes,
            **(contact_data.attributes or {}),
        }

        # Use a set to avoid duplicates
        list_ids = set((contact_data.list_ids or []) + self.api_contact_list_ids)

        payload = {
            "email": contact_data.email,
            "updateEnabled": contact_data.update_enabled,
            "listIds": list(list_ids),
            "attributes": attributes,
        }

        try:
            response = httpx2.post(
                "https://api.brevo.com/v3/contacts",
                json=payload,
                headers={"api-key": self._api_key},
                timeout=timeout or 10,
                follow_redirects=False,
            )
            response.raise_for_status()
        except httpx2.HTTPError as err:
            error_class = ContactCreationTransientError if _is_transient(err) else ContactCreationError
            raise error_class("Failed to create contact in Brevo") from err

        if response.status_code == HTTPStatus.CREATED:
            return response.json()

        return {}
