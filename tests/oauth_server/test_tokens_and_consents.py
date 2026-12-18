"""Tests of the token endpoint with DOT, and of the consents that gate it."""

import base64
from datetime import timedelta
from urllib.parse import urlencode

import pytest
from django.core.management import call_command
from django.utils import timezone
from oauth2_provider import oauth2_validators
from oauth2_provider.models import (
    get_access_token_model,
    get_application_model,
    get_grant_model,
    get_refresh_token_model,
)
from oauthlib.common import Request as OAuthlibRequest
from test_project import mcp_consent

from lasuite.future.oauth_server.conf import get_consent_handler
from lasuite.future.oauth_server.consent import ConsentHandler
from lasuite.future.oauth_server.models import AuthorizationRequest, Consent
from lasuite.future.oauth_server.services import ConsentNotActiveError, purge_expired, replace_resources
from lasuite.future.oauth_server.validators import ConsentOAuth2Validator
from tests.factories import UserFactory
from tests.oauth_flow import (
    FORM,
    RESOURCE,
    approve,
    consent_url,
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


@pytest.mark.parametrize("resource", [RESOURCE, None])
def test_client_credentials_grant_is_refused(client, resource):
    """No token without a user, even for a client_credentials client created by hand."""
    get_application_model().objects.create(
        client_id="machine",
        name="Machine",
        client_type="confidential",
        client_secret="s3cret",
        authorization_grant_type="client-credentials",
    )

    response = token_request(
        client,
        {
            "grant_type": "client_credentials",
            "client_id": "machine",
            "client_secret": "s3cret",
            "resource": resource,
        },
    )

    assert response.status_code == 400
    assert response.json()["error"] == "unsupported_grant_type"
    assert not get_access_token_model().objects.exists()


def test_validator_refuses_grants_without_user():
    """Second layer, for a product that would mount DOT's own token view: the validator refuses too."""
    application = get_application_model().objects.create(
        client_id="machine", client_type="confidential", authorization_grant_type="client-credentials"
    )
    request = OAuthlibRequest("http://testserver/oauth/token/")
    request.client = application

    assert not ConsentOAuth2Validator().validate_grant_type("machine", "client_credentials", application, request)


@pytest.fixture(name="authenticate_calls")
def authenticate_calls_fixture(monkeypatch):
    """Record the password checks DOT would make, accepting "right-password" only."""
    calls = []

    def authenticate(_request=None, **credentials):
        calls.append(credentials["username"])
        return UserFactory() if credentials.get("password") == "right-password" else None

    monkeypatch.setattr("oauth2_provider.oauth2_validators.authenticate", authenticate)
    return calls


def test_password_grant_cannot_tell_right_passwords_from_wrong_ones(client, authenticate_calls):
    """The token endpoint must not be a password oracle: no password is ever checked."""
    public_client = create_public_client()

    def try_password(password):
        return token_request(
            client,
            {
                "grant_type": "password",
                "client_id": public_client.client_id,
                "username": "admin@example.com",
                "password": password,
            },
        )

    wrong, right = try_password("wrong-password"), try_password("right-password")

    assert (wrong.status_code, wrong.content) == (right.status_code, right.content)
    assert right.status_code == 400
    assert right.json()["error"] == "unsupported_grant_type"
    assert right["Cache-Control"] == "no-store"
    assert authenticate_calls == []
    assert not get_access_token_model().objects.exists()


def test_validator_never_checks_passwords(authenticate_calls):
    """Second layer: the validator refuses users without calling authenticate()."""
    request = OAuthlibRequest("http://testserver/oauth/token/")

    assert not ConsentOAuth2Validator().validate_user("admin@example.com", "right-password", None, request)
    assert authenticate_calls == []


@pytest.mark.parametrize(
    ("query", "data"),
    [
        # DOT reads params["device_code"] before oauthlib: a server error without this check
        ("", {"grant_type": "urn:ietf:params:oauth:grant-type:device_code"}),
        ("", {"grant_type": "implicit"}),
        ("", {"grant_type": "unknown"}),
        ("", {"client_id": "public-client"}),
        # oauthlib also reads the query string
        ("?grant_type=password", {"username": "admin@example.com", "password": "right-password"}),
        ("?grant_type=password", {"grant_type": "authorization_code"}),
    ],
)
def test_token_endpoint_refuses_other_grants_before_dot(client, authenticate_calls, query, data):
    """Every grant but authorization_code and refresh_token is refused before DOT and oauthlib run."""
    create_public_client()

    response = client.post(f"/oauth/token/{query}", urlencode(data), content_type=FORM)

    assert response.status_code == 400
    assert response.json()["error"] == "unsupported_grant_type"
    assert authenticate_calls == []


@pytest.fixture(name="secret_checks")
def secret_checks_fixture(monkeypatch):
    """Count the client secrets DOT checks with a password hash."""
    calls = []
    check_password = oauth2_validators.check_password

    def counting_check_password(*args, **kwargs):
        calls.append(args[0])
        return check_password(*args, **kwargs)

    monkeypatch.setattr(oauth2_validators, "check_password", counting_check_password)
    return calls


def wrong_secret(http_client, path="/oauth/token/", **extra):
    """Present a wrong secret for the confidential client."""
    data = {"grant_type": "refresh_token", "refresh_token": "x"} if path == "/oauth/token/" else {"token": "x"}
    return http_client.post(
        path,
        urlencode({**data, "client_id": "confidential-client", "client_secret": "wrong"}),
        content_type=FORM,
        **extra,
    )


def test_failed_client_authentications_are_limited_per_address(client, settings, secret_checks):
    """Anyone can make the server hash secrets here: past the limit, an address gets no more hashes."""
    settings.OAUTH_SERVER_CLIENT_AUTH_FAILURES_PER_HOUR = 2
    create_confidential_client()

    statuses = [wrong_secret(client).status_code, wrong_secret(client, "/oauth/revoke_token/").status_code]
    hashes_before_limit = len(secret_checks)
    limited = [wrong_secret(client), wrong_secret(client, "/oauth/revoke_token/")]

    assert statuses == [401, 401]
    assert [response.status_code for response in limited] == [429, 429]
    assert limited[0].json()["error"] == "invalid_client"
    assert hashes_before_limit > 0
    assert len(secret_checks) == hashes_before_limit


def test_failed_client_authentications_are_counted_per_client_address(client, settings):
    """Behind proxies (NUM_PROXIES), one address reaching the limit does not block the others."""
    settings.OAUTH_SERVER_CLIENT_AUTH_FAILURES_PER_HOUR = 1
    settings.REST_FRAMEWORK = {"NUM_PROXIES": 1}
    create_confidential_client()

    def from_address(address):
        return wrong_secret(client, REMOTE_ADDR="10.0.0.1", HTTP_X_FORWARDED_FOR=address).status_code

    assert [from_address("203.0.113.1"), from_address("203.0.113.1"), from_address("203.0.113.2")] == [401, 429, 401]


def test_public_clients_are_never_limited(logged_client, settings):
    """Successes, and requests without secret such as AI platforms' refreshes, never count nor get limited."""
    settings.OAUTH_SERVER_CLIENT_AUTH_FAILURES_PER_HOUR = 1
    client = create_public_client()
    tokens = full_flow(logged_client, client)
    create_confidential_client()
    wrong_secret(logged_client)  # the address reaches the limit for clients with a secret

    unknown = token_request(logged_client, {"grant_type": "refresh_token", "client_id": "nobody", "refresh_token": "x"})
    refreshed = refresh(logged_client, client, tokens["refresh_token"])

    assert unknown.status_code == 401
    assert refreshed.status_code == 200
    assert wrong_secret(logged_client).status_code == 429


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


def test_reconnecting_after_expiry_does_not_revive_old_tokens(logged_client):
    """A new consent after an expired one revokes the old tokens: they stay refused."""
    client = create_public_client()
    old = full_flow(logged_client, client)
    Consent.objects.update(expires_at=timezone.now() - timedelta(seconds=1))

    new = full_flow(logged_client, client)

    assert refresh(logged_client, client, old["refresh_token"]).json()["error"] == "invalid_grant"
    assert get_refresh_token_model().objects.filter(revoked__isnull=True).count() == 1
    assert refresh(logged_client, client, new["refresh_token"]).status_code == 200


def test_tokens_older_than_the_consent_are_refused(logged_client):
    """Even when the old consent is gone (purged), a token issued before the new consent is refused."""
    client = create_public_client()
    old = full_flow(logged_client, client)
    Consent.objects.all().delete()

    full_flow(logged_client, client)

    assert refresh(logged_client, client, old["refresh_token"]).json()["error"] == "invalid_grant"


def test_consenting_again_keeps_the_tokens_of_an_active_consent(logged_client):
    """Updating an active consent changes what is shared, not the client's tokens."""
    client = create_public_client()
    first = full_flow(logged_client, client)

    approve(logged_client, start_authorization(logged_client, client), ("archives",))

    assert refresh(logged_client, client, first["refresh_token"]).status_code == 200


def test_user_no_longer_allowed_by_the_product_cannot_approve(logged_client, user):
    """A user the product's handler refuses sees no consent page and cannot approve, but can deny."""
    client = create_public_client()
    request_id = start_authorization(logged_client, client)
    mcp_consent.BLOCKED_USERS.add(user.pk)

    shown = logged_client.get(consent_url(request_id))
    approved = logged_client.post(
        consent_url(request_id), {"decision": "allow", "resources": ["budget"]}, content_type="application/json"
    )
    denied = logged_client.post(consent_url(request_id), {"decision": "deny"}, content_type="application/json")

    assert shown.status_code == 403
    assert approved.status_code == 403
    assert not Consent.objects.exists()
    assert not get_grant_model().objects.exists()
    assert denied.status_code == 200


def test_code_of_a_user_no_longer_allowed_is_not_exchanged(logged_client, user):
    """A user refused between approval and code exchange gets no token."""
    client = create_public_client()
    code = approve(logged_client, start_authorization(logged_client, client))

    mcp_consent.BLOCKED_USERS.add(user.pk)

    assert exchange(logged_client, client, code).json()["error"] == "invalid_grant"
    assert not get_access_token_model().objects.exists()


def test_user_no_longer_allowed_cannot_refresh_until_allowed_again(logged_client, user):
    """The product cuts a user off at once, without revoking: access resumes if it allows them again."""
    client = create_public_client()
    tokens = full_flow(logged_client, client)

    mcp_consent.BLOCKED_USERS.add(user.pk)
    refused = refresh(logged_client, client, tokens["refresh_token"])
    mcp_consent.BLOCKED_USERS.clear()
    allowed = refresh(logged_client, client, tokens["refresh_token"])

    assert refused.json()["error"] == "invalid_grant"
    assert allowed.status_code == 200


def test_default_handler_allows_every_active_user(user):
    """Without a product rule, being active is enough."""
    assert ConsentHandler().is_user_allowed(user)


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


def test_changing_resources_is_atomic(logged_client, user, monkeypatch):
    """A handler failing halfway through a change leaves the consent as it was."""
    full_flow(logged_client, create_public_client())
    consent = Consent.objects.get(user=user)

    def replace_then_fail(_handler, consent, _resources):
        Consent.objects.filter(pk=consent.pk).update(last_used_at=timezone.now())
        raise RuntimeError("Storage unavailable")

    monkeypatch.setattr(mcp_consent.FolderConsentHandler, "replace_resources", replace_then_fail)

    with pytest.raises(RuntimeError):
        logged_client.patch(
            f"/api/oauth/consents/{consent.id}/", {"resources": ["archives"]}, content_type="application/json"
        )
    consent.refresh_from_db()
    assert consent.last_used_at is None


def test_resources_of_a_consent_revoked_meanwhile_are_not_changed(logged_client, user):
    """A change racing with a revocation does not touch the revoked consent."""
    full_flow(logged_client, create_public_client(), resources=["budget"])
    consent = Consent.objects.get(user=user)
    Consent.objects.filter(pk=consent.pk).update(revoked_at=timezone.now())

    with pytest.raises(ConsentNotActiveError):
        replace_resources(consent, ["archives"], get_consent_handler())
    assert mcp_consent.SHARED[consent.pk] == ["budget"]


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
