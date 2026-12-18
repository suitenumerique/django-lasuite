"""
Models of the La Suite layer: what django-oauth-toolkit does not keep.

Tokens, codes and clients are DOT's models. A Consent records that a user let a
client in, for how long, and is where products attach what was shared.
"""

import uuid

from django.conf import settings
from django.db import models
from django.utils import timezone
from oauth2_provider.settings import oauth2_settings


class AuthorizationRequestStatus(models.TextChoices):
    """Where an authorization request stands."""

    PENDING = "pending", "Pending"
    APPROVED = "approved", "Approved"
    DENIED = "denied", "Denied"


class AuthorizationRequest(models.Model):
    """
    An authorization request validated by DOT, waiting for the user's decision.

    The request parameters are kept here while the user is on the product's consent
    page, then handed back to DOT to issue the code.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="+")
    application = models.ForeignKey(oauth2_settings.APPLICATION_MODEL, on_delete=models.CASCADE, related_name="+")
    credentials = models.JSONField()
    scope = models.CharField(max_length=2048, blank=True)
    status = models.CharField(
        max_length=10,
        choices=AuthorizationRequestStatus.choices,
        default=AuthorizationRequestStatus.PENDING,
    )
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()

    def __str__(self):
        """Return a short description of the request."""
        return f"{self.application} for {self.user} ({self.status})"

    @property
    def is_pending(self):
        """Whether the request still waits for a decision."""
        return self.status == AuthorizationRequestStatus.PENDING and self.expires_at > timezone.now()


class ConsentQuerySet(models.QuerySet):
    """Queries on consents."""

    def active(self):
        """Consents neither revoked nor expired."""
        return self.filter(revoked_at__isnull=True, expires_at__gt=timezone.now())


class Consent(models.Model):
    """
    A user's consent to a client, such as Claude or Le Chat.

    There is at most one active consent per user and client: consenting again
    updates it. The tokens of the client for that user only work while it is active.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="oauth_consents")
    application = models.ForeignKey(
        oauth2_settings.APPLICATION_MODEL, on_delete=models.CASCADE, related_name="lasuite_consents"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    expires_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True, blank=True)

    objects = ConsentQuerySet.as_manager()

    class Meta:  # noqa: D106
        constraints = [
            models.UniqueConstraint(
                fields=["user", "application"],
                condition=models.Q(revoked_at__isnull=True),
                name="oauth_server_one_active_consent_per_client",
            ),
        ]

    def __str__(self):
        """Return a short description of the consent."""
        return f"{self.application} for {self.user}"

    @property
    def is_active(self):
        """Whether the client can still act for the user."""
        return self.revoked_at is None and self.expires_at > timezone.now()
