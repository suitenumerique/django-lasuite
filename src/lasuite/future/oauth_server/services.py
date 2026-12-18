"""Consents: approving, checking, revoking and purging them. Tokens are left to DOT."""

import logging
from datetime import timedelta
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from oauth2_provider.models import get_access_token_model, get_grant_model, get_refresh_token_model
from oauth2_provider.settings import oauth2_settings
from oauth2_provider.views.mixins import OAuthLibMixin

from .conf import get_consent_handler, get_setting
from .models import AuthorizationRequest, AuthorizationRequestStatus, Consent

logger = logging.getLogger(__name__)


def _with_query(url, params):
    parts = urlsplit(url)
    query = urlencode({key: value for key, value in params.items() if value not in (None, "")})
    query = f"{parts.query}&{query}" if parts.query else query
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


class AuthorizationRequestNotPendingError(Exception):
    """The authorization request was answered, possibly by a concurrent request, or expired."""


class ConsentNotActiveError(Exception):
    """The consent was revoked or expired, possibly by a concurrent request."""


def _lock_pending(authorization_request):
    """Lock the request row until the end of the transaction; refuse it unless still pending."""
    locked = AuthorizationRequest.objects.select_for_update().get(pk=authorization_request.pk)
    if not locked.is_pending:
        raise AuthorizationRequestNotPendingError
    return locked


def is_user_allowed(user):
    """Whether a user may act through AI clients: active, and allowed by the product's handler."""
    return bool(user is not None and user.is_active and get_consent_handler().is_user_allowed(user))


def get_active_consent(user, application, issued_at=None):
    """
    Return the active consent of a user to a client, or None.

    With issued_at, the creation date of a token, the consent must be older than the
    token: a token of an expired consent must not come back to life when the user
    connects the client again, which creates a new consent.
    """
    consents = Consent.objects.active().filter(user=user, application=application)
    if issued_at is not None:
        consents = consents.filter(created_at__lte=issued_at)
    return consents.first()


def _revoke_tokens(user, application):
    """Revoke every token and code of a client for a user."""
    filters = {"user": user, "application": application}
    for refresh_token in get_refresh_token_model().objects.filter(**filters, revoked__isnull=True):
        refresh_token.revoke()
    get_access_token_model().objects.filter(**filters).delete()
    get_grant_model().objects.filter(**filters).delete()


def approve(request, authorization_request, resources, consent_handler):
    """
    Let DOT issue the authorization code, then record the consent; return the redirect URL.

    Consenting again to the same client updates its consent: the resources are
    replaced and the lifetime starts again. A consent that expired is closed with the
    tokens issued under it, and a new one starts. Everything is rolled back if DOT
    issues no code: the request is then closed and the URL carries DOT's error.
    """
    try:
        return _approve(request, authorization_request, resources, consent_handler)
    except _NoCodeIssuedError as error:
        AuthorizationRequest.objects.filter(
            pk=authorization_request.pk, status=AuthorizationRequestStatus.PENDING
        ).update(status=AuthorizationRequestStatus.DENIED)
        logger.warning("No code issued to client %s: %s", authorization_request.application.client_id, error.error)
        return error.uri


class _NoCodeIssuedError(Exception):
    """DOT answered with an error redirect, which rolls the consent back."""

    def __init__(self, uri, error):
        super().__init__(error)
        self.uri = uri
        self.error = error


def _approve(request, authorization_request, resources, consent_handler):
    now = timezone.now()
    expires_at = now + timedelta(seconds=get_setting("OAUTH_SERVER_CONSENT_LIFETIME"))
    user, application = authorization_request.user, authorization_request.application
    with transaction.atomic():
        # Two approvals of one request, such as a double click, must not issue two codes
        authorization_request = _lock_pending(authorization_request)
        # Before the code is issued: closing an expired consent deletes the client's codes
        expired = Consent.objects.filter(
            user=user, application=application, revoked_at__isnull=True, expires_at__lte=now
        ).update(revoked_at=now)
        if expired:
            _revoke_tokens(user, application)

        uri, _headers, _body, _status = OAuthLibMixin().create_authorization_response(
            request=request,
            scopes=authorization_request.scope,
            credentials=dict(authorization_request.credentials),
            allow=True,
        )
        # oauthlib raises only for errors it must not send to the client; the others,
        # such as a client no longer allowed the authorization code grant, come back
        # as a redirect without code. The product's handler is not called then.
        params = parse_qs(urlsplit(uri or "").query)
        if "code" not in params or "error" in params:
            raise _NoCodeIssuedError(uri, (params.get("error") or ["no code"])[0])

        consent, created = Consent.objects.get_or_create(
            user=user, application=application, revoked_at=None, defaults={"expires_at": expires_at}
        )
        if created:
            consent_handler.save_resources(consent, resources)
        else:
            consent.expires_at = expires_at
            consent.save(update_fields=["expires_at"])
            consent_handler.replace_resources(consent, resources)
        authorization_request.status = AuthorizationRequestStatus.APPROVED
        authorization_request.save(update_fields=["status"])
    logger.info("Consent %s given to client %s", consent.id, application.client_id)
    return uri


def deny(request, authorization_request):
    """Record the refusal and return the redirect URL carrying access_denied, the state and the issuer."""
    with transaction.atomic():
        authorization_request = _lock_pending(authorization_request)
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


def replace_resources(consent, resources, consent_handler):
    """Replace what an active consent shares, atomically, unless it was revoked meanwhile."""
    with transaction.atomic():
        consent = Consent.objects.select_for_update().get(pk=consent.pk)
        if not consent.is_active:
            raise ConsentNotActiveError
        consent_handler.replace_resources(consent, resources)
    return consent


def revoke_consent(consent):
    """Revoke a consent and every token and code of its client for its user."""
    with transaction.atomic():
        if consent.revoked_at is None:
            consent.revoked_at = timezone.now()
            consent.save(update_fields=["revoked_at"])
        _revoke_tokens(consent.user, consent.application)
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
