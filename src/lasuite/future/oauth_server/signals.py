"""Revoke the consents of an account as soon as it is deactivated."""

from django.conf import settings
from django.db.models.signals import post_save
from django.dispatch import receiver

from .services import revoke_user_consents


@receiver(post_save, sender=settings.AUTH_USER_MODEL, dispatch_uid="oauth_server_revoke_inactive_user_consents")
def revoke_consents_of_inactive_user(sender, instance, **kwargs):
    """Revoke the consents of a deactivated account, so that no refresh token keeps it working."""
    if getattr(instance, "is_active", True) is False:
        revoke_user_consents(instance)
