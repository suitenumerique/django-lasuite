"""Consents: approving, checking, revoking and purging them. Tokens are left to DOT."""

import logging
from datetime import timedelta
from urllib.parse import urlencode, urlsplit, urlunsplit

from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from oauth2_provider.models import get_access_token_model, get_grant_model, get_refresh_token_model
from oauth2_provider.settings import oauth2_settings
from oauth2_provider.views.mixins import OAuthLibMixin

from .conf import get_setting
from .models import AuthorizationRequest, AuthorizationRequestStatus, Consent

logger = logging.getLogger(__name__)


def _with_query(url, params):
    parts = urlsplit(url)
    query = urlencode({key: value for key, value in params.items() if value not in (None, "")})
    query = f"{parts.query}&{query}" if parts.query else query
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def get_active_consent(user, application):
    """Return the active consent of a user to a client, or None."""
    return Consent.objects.active().filter(user=user, application=application).first()


def approve(request, authorization_request, resources, consent_handler):
    """
    Record the consent, then let DOT issue the authorization code; return the redirect URL.

    Consenting again to the same client updates its consent: the resources are
    replaced and the lifetime starts again. Everything is rolled back if DOT refuses.
    """
    now = timezone.now()
    expires_at = now + timedelta(seconds=get_setting("OAUTH_SERVER_CONSENT_LIFETIME"))
    user, application = authorization_request.user, authorization_request.application
    with transaction.atomic():
        Consent.objects.filter(user=user, application=application, revoked_at__isnull=True, expires_at__lte=now).update(
            revoked_at=now
        )
        consent, created = Consent.objects.get_or_create(
            user=user, application=application, revoked_at=None, defaults={"expires_at": expires_at}
        )
        if created:
            consent_handler.save_resources(consent, resources)
        else:
            consent.expires_at = expires_at
            consent.save(update_fields=["expires_at"])
            consent_handler.replace_resources(consent, resources)

        uri, _headers, _body, _status = OAuthLibMixin().create_authorization_response(
            request=request,
            scopes=authorization_request.scope,
            credentials=dict(authorization_request.credentials),
            allow=True,
        )
        authorization_request.status = AuthorizationRequestStatus.APPROVED
        authorization_request.save(update_fields=["status"])
    logger.info("Consent %s given to client %s", consent.id, application.client_id)
    return uri


def deny(request, authorization_request):
    """Record the refusal and return the redirect URL carrying access_denied, the state and the issuer."""
    authorization_request.status = AuthorizationRequestStatus.DENIED
    authorization_request.save(update_fields=["status"])
    credentials = authorization_request.credentials
    return _with_query(
        credentials["redirect_uri"],
        {
            "error": "access_denied",
            "state": credentials.get("state"),
            "iss": oauth2_settings.oauth2_authorization_server_issuer(request),
        },
    )


def revoke_consent(consent):
    """Revoke a consent and every token and code of its client for its user."""
    filters = {"user": consent.user, "application": consent.application}
    with transaction.atomic():
        if consent.revoked_at is None:
            consent.revoked_at = timezone.now()
            consent.save(update_fields=["revoked_at"])
        for refresh_token in get_refresh_token_model().objects.filter(**filters, revoked__isnull=True):
            refresh_token.revoke()
        get_access_token_model().objects.filter(**filters).delete()
        get_grant_model().objects.filter(**filters).delete()
    logger.info("Consent %s revoked", consent.id)


def revoke_user_consents(user):
    """Revoke every consent of a user, for instance when the account is deactivated."""
    for consent in Consent.objects.filter(user=user, revoked_at__isnull=True):
        revoke_consent(consent)


def touch_consent(consent, every=timedelta(minutes=1)):
    """Record that a consent was used, writing at most once per minute."""
    now = timezone.now()
    if consent.last_used_at is None or consent.last_used_at < now - every:
        Consent.objects.filter(pk=consent.pk).update(last_used_at=now)
        consent.last_used_at = now


def purge_expired():
    """Delete expired authorization requests and old consents; DOT's cleartokens handles tokens."""
    now = timezone.now()
    cutoff = now - timedelta(seconds=get_setting("OAUTH_SERVER_CONSENT_RETENTION"))
    counts = {
        "authorization_requests": AuthorizationRequest.objects.filter(expires_at__lt=now).delete()[0],
        "consents": Consent.objects.filter(Q(revoked_at__lt=cutoff) | Q(expires_at__lt=cutoff)).delete()[0],
    }
    logger.info("Purged OAuth consents and requests: %s", counts)
    return counts
