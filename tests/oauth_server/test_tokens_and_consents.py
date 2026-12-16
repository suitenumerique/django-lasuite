"""Tests of the token endpoint with DOT, and of the consents that gate it."""

import base64
from datetime import timedelta

import pytest
from django.core.management import call_command
from django.utils import timezone
from oauth2_provider.models import get_access_token_model, get_refresh_token_model

from lasuite.future.oauth_server.models import AuthorizationRequest, Consent
from lasuite.future.oauth_server.services import purge_expired
from tests.factories import UserFactory
from tests.oauth_flow import (
    RESOURCE,
    approve,
    create_confidential_client,
    create_public_client,
    exchange,
    full_flow,
    refresh,
    start_authorization,
    token_request,
)

pytestmark = pytest.mark.django_db


def test_tokens_are_stored_hashed_and_bound_to_the_resource(logged_client):
    """RFC 9700 storage: DOT keeps only checksums; tokens carry the MCP resource (RFC 8707)."""
    body = full_flow(logged_client, create_public_client())

    access_token = get_access_token_model().objects.get()
    assert body["token_type"] == "Bearer"
    assert body["refresh_token"]
    assert access_token.token == ""
    assert body["access_token"] not in access_token.token_checksum
    assert access_token.resource == [RESOURCE]


def test_code_exchange_needs_the_pkce_verifier(logged_client):
    """A stolen code is useless without the verifier."""
    client = create_public_client()
    code = approve(logged_client, start_authorization(logged_client, client))

    assert exchange(logged_client, client, code, verifier="a" * 43).json()["error"] == "invalid_grant"
    assert exchange(logged_client, client, code, verifier=None).status_code == 400
    assert not get_access_token_model().objects.exists()


def test_code_is_single_use(logged_client):
    """A code works once."""
    client = create_public_client()
    code = approve(logged_client, start_authorization(logged_client, client))
    exchange(logged_client, client, code)

    assert exchange(logged_client, client, code).json()["error"] == "invalid_grant"


def test_code_of_another_client_is_refused(logged_client):
    """A code is bound to the client it was issued to."""
    client, other = create_public_client(), create_public_client(client_id="other-client")
    code = approve(logged_client, start_authorization(logged_client, client))

    assert exchange(logged_client, other, code).status_code in (400, 401)


def test_confidential_client_must_authenticate(logged_client):
    """A confidential client proves itself with its secret."""
    client = create_confidential_client(secret="s3cret")
    code = approve(logged_client, start_authorization(logged_client, client))

    without_secret = exchange(logged_client, client, code)
    basic = base64.b64encode(b"confidential-client:s3cret").decode()
    with_secret = token_request(
        logged_client,
        {
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            "redirect_uri": "https://client.example/callback",
        },
        HTTP_AUTHORIZATION=f"Basic {basic}",
    )

    assert without_secret.status_code == 401
    assert with_secret.status_code == 200, with_secret.content


def test_refresh_rotates_and_detects_reuse(logged_client):
    """Each refresh rotates the token; a consumed token presented again revokes the family."""
    client = create_public_client()
    first = full_flow(logged_client, client)

    second = refresh(logged_client, client, first["refresh_token"]).json()
    reused = refresh(logged_client, client, first["refresh_token"])

    assert second["refresh_token"] != first["refresh_token"]
    assert reused.json()["error"] == "invalid_grant"
    assert refresh(logged_client, client, second["refresh_token"]).json()["error"] == "invalid_grant"


@pytest.mark.parametrize(
    "change", [{"revoked_at": timezone.now()}, {"expires_at": timezone.now() - timedelta(seconds=1)}]
)
def test_refresh_needs_an_active_consent(logged_client, change):
    """The consent caps the client's life: once revoked or expired, refreshing fails."""
    client = create_public_client()
    tokens = full_flow(logged_client, client)
    Consent.objects.update(**change)

    assert refresh(logged_client, client, tokens["refresh_token"]).json()["error"] == "invalid_grant"


def test_consents_api_lists_changes_and_revokes(logged_client, user):
    """The user sees connected clients, changes their resources, and revokes them with their tokens."""
    full_flow(logged_client, create_public_client(), resources=["budget"])
    Consent.objects.create(
        user=UserFactory(), application=create_public_client(client_id="x"), expires_at=timezone.now() + timedelta(1)
    )
    consent = Consent.objects.get(user=user)

    listed = logged_client.get("/api/oauth/consents/").json()
    changed = logged_client.patch(
        f"/api/oauth/consents/{consent.id}/", {"resources": ["archives"]}, content_type="application/json"
    )
    empty = logged_client.patch(
        f"/api/oauth/consents/{consent.id}/", {"resources": []}, content_type="application/json"
    )
    revoked = logged_client.delete(f"/api/oauth/consents/{consent.id}/")

    assert [item["client"]["name"] for item in listed] == ["Public client"]
    assert listed[0]["resources"] == [{"name": "budget"}]
    assert changed.json()["resources"] == [{"name": "archives"}]
    assert empty.status_code == 400
    assert revoked.status_code == 204
    consent.refresh_from_db()
    assert consent.revoked_at is not None
    assert not get_access_token_model().objects.filter(user=user).exists()
    assert not get_refresh_token_model().objects.filter(user=user, revoked__isnull=True).exists()


def test_other_users_consents_are_hidden(client):
    """A user cannot revoke someone else's consent."""
    consent = Consent.objects.create(
        user=UserFactory(), application=create_public_client(), expires_at=timezone.now() + timedelta(days=1)
    )
    client.force_login(UserFactory())

    assert client.delete(f"/api/oauth/consents/{consent.id}/").status_code == 404


def test_deactivating_a_user_revokes_their_consents(logged_client, user):
    """A deactivated account keeps no access through a client's refresh token."""
    full_flow(logged_client, create_public_client())

    user.is_active = False
    user.save()

    assert Consent.objects.get().revoked_at is not None
    assert not get_access_token_model().objects.exists()


def test_purge(logged_client, user):
    """Expired requests and old consents are deleted, active ones kept."""
    client = create_public_client()
    full_flow(logged_client, client)
    AuthorizationRequest.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
    Consent.objects.create(
        user=UserFactory(),
        application=client,
        expires_at=timezone.now() - timedelta(days=40),
        revoked_at=timezone.now() - timedelta(days=40),
    )

    counts = purge_expired()

    assert counts == {"authorization_requests": 1, "consents": 1}
    assert Consent.objects.filter(user=user).exists()


def test_purge_command(capsys):
    """The command clears DOT's tokens then the consents."""
    call_command("purge_oauth_server")

    assert "consents: 0" in capsys.readouterr().out
