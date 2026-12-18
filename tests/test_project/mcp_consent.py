"""A consent handler for tests: the user shares named folders with the client."""

from rest_framework.exceptions import ValidationError

from lasuite.future.oauth_server.consent import ConsentHandler

FOLDERS = {"budget", "archives"}

# Folders shared by each consent, keyed by consent id. A product stores them in its database.
SHARED = {}

# Ids of users who lost the right to use AI clients, such as a revoked entitlement.
BLOCKED_USERS = set()


class FolderConsentHandler(ConsentHandler):
    """Require at least one known folder."""

    requires_resources = True

    def is_user_allowed(self, user):
        """Refuse the users the tests block."""
        return user.pk not in BLOCKED_USERS

    def validate_resources(self, user, resources):
        """Accept a list of known folder names."""
        if not isinstance(resources, list) or not all(isinstance(name, str) for name in resources):
            raise ValidationError({"resources": "Send a list of folder names."})
        unknown = set(resources) - FOLDERS
        if unknown:
            raise ValidationError({"resources": f"Unknown folders: {sorted(unknown)}"})
        return sorted(set(resources))

    def save_resources(self, consent, resources):
        """Remember the folders of the consent."""
        SHARED[consent.pk] = resources

    def replace_resources(self, consent, resources):
        """Replace the folders of the consent."""
        SHARED[consent.pk] = resources

    def describe_resources(self, consent):
        """List the folders of the consent."""
        return [{"name": name} for name in SHARED.get(consent.pk, [])]
