"""Application configuration of the OAuth authorization server."""

from django.apps import AppConfig


class OAuthServerConfig(AppConfig):
    """Revoke the grants of a user as soon as the account is deactivated."""

    name = "lasuite.future.oauth_server"
    label = "oauth_server"
    verbose_name = "OAuth authorization server"
    default_auto_field = "django.db.models.BigAutoField"

    def ready(self):
        """Connect the receiver that revokes the grants of deactivated users, and register the checks."""
        from . import checks, signals  # noqa: F401, PLC0415
