"""
The product's part of the consent: which resources the user shares with the client.

A product subclasses ConsentHandler and points OAUTH_SERVER_CONSENT_HANDLER at it.
Drive, for instance, asks for folders and a mode for each, and refuses an empty
selection by setting requires_resources.
"""


class ConsentHandler:
    """Default handler: no resource to choose, the consent covers what the user can do."""

    # Refuse a consent, or an update of a consent, that shares no resource.
    requires_resources = False

    def validate_resources(self, user, resources):
        """
        Check the resources sent from the consent page, and return them normalised.

        Called before anything is written. Raise rest_framework.exceptions.ValidationError
        to refuse the whole selection, for instance a resource the user cannot access,
        or more rights than the user has on it.
        """
        return resources or []

    def save_resources(self, consent, resources):
        """Store the validated resources of a new consent, in the same transaction."""

    def replace_resources(self, consent, resources):
        """Replace the resources of an existing consent with a validated selection."""

    def describe_resources(self, consent):
        """Return the resources of a consent as JSON-serialisable data, for the user's list."""
        return []
