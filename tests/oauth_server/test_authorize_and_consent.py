"""Tests of the authorization endpoint and of the consent API."""

from datetime import timedelta

import pytest
from django.test import RequestFactory
from django.utils import timezone
from oauth2_provider.models import get_grant_model
from test_project import mcp_consent

from lasuite.future.oauth_server import services
from lasuite.future.oauth_server.conf import get_consent_handler
from lasuite.future.oauth_server.models import AuthorizationRequest, AuthorizationRequestStatus, Consent
from tests.factories import UserFactory
from tests.oauth_flow import (
    ISSUER,
    REDIRECT_URI,
    RESOURCE,
    approve,
    authorize_params,
    consent_url,
    create_public_client,
    query,
    start_authorization,
)

pytestmark = pytest.mark.django_db


def test_authorize_anonymous_user_is_sent_to_login(client):
    """An anonymous user signs in first, then comes back to the same authorization request."""
    response = client.get("/oauth/authorize/", authorize_params(create_public_client()))

    assert response.status_code == 302
    assert response["Location"].startswith("/login/?next=/oauth/authorize/%3F")


def test_authorize_uses_configured_login_url(client, settings):
    """Products set their own login URL and redirect parameter."""
    settings.OAUTH_SERVER_LOGIN_URL = "/api/v1.0/authenticate/"
    settings.OAUTH_SERVER_LOGIN_REDIRECT_FIELD_NAME = "returnTo"

    response = client.get("/oauth/authorize/", authorize_params(create_public_client()))

    assert response["Location"].startswith("/api/v1.0/authenticate/?returnTo=")


def test_authorize_unknown_client_or_redirect_uri_is_not_redirected(logged_client):
    """Without a trusted redirect URI, the error is shown here, never sent elsewhere."""
    client = create_public_client()

    unknown = logged_client.get("/oauth/authorize/", authorize_params(client, client_id="nobody"))
    attacker = logged_client.get(
        "/oauth/authorize/", authorize_params(client, redirect_uri="https://attacker.example/callback")
    )

    assert unknown.status_code == 400
    assert attacker.status_code == 400
    assert "attacker" not in attacker.get("Location", "")


@pytest.mark.parametrize(
    ("overrides", "error"),
    [
        ({"code_challenge": None}, "invalid_request"),
        ({"code_challenge_method": "plain"}, "invalid_request"),
        ({"resource": "https://other.example/mcp"}, "invalid_target"),
    ],
)
def test_authorize_errors_go_back_with_state_and_issuer(logged_client, overrides, error):
    """PKCE S256 and a known resource are required; errors carry the state and iss (RFC 9207)."""
    response = logged_client.get("/oauth/authorize/", authorize_params(create_public_client(), **overrides))

    assert response.status_code == 302
    assert response["Location"].startswith(REDIRECT_URI)
    params = query(response["Location"])
    assert params["error"] == error
    assert params["state"] == "xyz123"
    assert not AuthorizationRequest.objects.exists()


def test_authorize_without_resource_defaults_to_the_mcp_endpoint(logged_client):
    """A token is never issued without resource: DOT would accept it everywhere."""
    request_id = start_authorization(logged_client, create_public_client(), resource=None)

    assert AuthorizationRequest.objects.get(pk=request_id).credentials["resource"] == [RESOURCE]


def test_authorize_opens_the_consent_page(logged_client, user):
    """A valid request is stored and the user is sent to the product's consent page."""
    client = create_public_client()

    response = logged_client.get("/oauth/authorize/", authorize_params(client))

    authorization_request = AuthorizationRequest.objects.get()
    assert response["Location"] == f"http://testserver/oauth/consent/{authorization_request.id}"
    assert authorization_request.user == user
    assert authorization_request.application == client
    assert authorization_request.credentials["state"] == "xyz123"


def test_consent_describes_the_request(logged_client):
    """The consent page shows the client, where the user goes back, and that a choice is required."""
    request_id = start_authorization(logged_client, create_public_client())

    body = logged_client.get(consent_url(request_id)).json()

    assert body["client"] == {
        "client_id": "public-client",
        "name": "Public client",
        "origin": "manual",
        "verified_domain": None,
    }
    assert body["redirect_domain"] == "client.example"
    assert body["requires_resources"] is True


def test_consent_is_private_to_its_user(logged_client, client):
    """Another user can neither read nor answer the request."""
    request_id = start_authorization(logged_client, create_public_client())
    client.force_login(UserFactory())

    assert client.get(consent_url(request_id)).status_code == 404
    assert (
        client.post(consent_url(request_id), {"decision": "deny"}, content_type="application/json").status_code == 404
    )


def test_consent_deny(logged_client):
    """Denying creates nothing and sends access_denied back with the state and issuer."""
    request_id = start_authorization(logged_client, create_public_client())

    response = logged_client.post(consent_url(request_id), {"decision": "deny"}, content_type="application/json")

    assert query(response.json()["redirect_to"]) == {"error": "access_denied", "state": "xyz123", "iss": ISSUER}
    assert not Consent.objects.exists()
    assert AuthorizationRequest.objects.get().status == AuthorizationRequestStatus.DENIED


@pytest.mark.parametrize("resources", [[], ["unknown"], "budget"])
def test_consent_refuses_invalid_resources_without_writing(logged_client, resources):
    """An empty or invalid selection is refused before any consent or code exists."""
    request_id = start_authorization(logged_client, create_public_client())

    response = logged_client.post(
        consent_url(request_id), {"decision": "allow", "resources": resources}, content_type="application/json"
    )

    assert response.status_code == 400
    assert not Consent.objects.exists()
    assert not get_grant_model().objects.exists()


def test_consent_allow_records_the_consent_and_issues_a_code(logged_client, user):
    """Approval records the consent with its resources, and DOT issues a code with state and iss."""
    request_id = start_authorization(logged_client, create_public_client())

    response = logged_client.post(
        consent_url(request_id), {"decision": "allow", "resources": ["budget"]}, content_type="application/json"
    )

    params = query(response.json()["redirect_to"])
    assert params["state"] == "xyz123"
    assert params["iss"] == ISSUER
    assert params["code"]
    consent = Consent.objects.get()
    assert consent.user == user
    assert mcp_consent.SHARED[consent.pk] == ["budget"]
    assert get_grant_model().objects.get().resource == [RESOURCE]


def test_consenting_again_updates_the_consent(logged_client):
    """There is one consent per user and client: consenting again replaces its resources."""
    client = create_public_client()
    for resources in (["budget"], ["archives"]):
        request_id = start_authorization(logged_client, client)
        logged_client.post(
            consent_url(request_id), {"decision": "allow", "resources": resources}, content_type="application/json"
        )

    consent = Consent.objects.get()
    assert mcp_consent.SHARED[consent.pk] == ["archives"]


def test_consent_cannot_be_answered_twice_or_late(logged_client):
    """Answered or expired requests are no longer pending."""
    client = create_public_client()
    answered = start_authorization(logged_client, client)
    logged_client.post(consent_url(answered), {"decision": "deny"}, content_type="application/json")
    late = start_authorization(logged_client, client)
    AuthorizationRequest.objects.filter(pk=late).update(expires_at=timezone.now() - timedelta(seconds=1))

    assert logged_client.get(consent_url(answered)).status_code == 400
    assert logged_client.get(consent_url(late)).status_code == 400


def test_request_answered_meanwhile_is_not_answered_again(logged_client, user):
    """Two answers racing on one request, such as a double click: the second one issues nothing."""
    client = create_public_client()
    request_id = start_authorization(logged_client, client)
    # The three answers read the request while it was still pending
    first, second, third = (AuthorizationRequest.objects.get(pk=request_id) for _ in range(3))
    http_request = RequestFactory().post("/")
    http_request.user = user

    services.approve(http_request, first, ["budget"], get_consent_handler())

    with pytest.raises(services.AuthorizationRequestNotPendingError):
        services.approve(http_request, second, ["budget"], get_consent_handler())
    with pytest.raises(services.AuthorizationRequestNotPendingError):
        services.deny(http_request, third)
    assert get_grant_model().objects.count() == 1
    assert AuthorizationRequest.objects.get(pk=request_id).status == AuthorizationRequestStatus.APPROVED


def test_consent_is_not_recorded_when_no_code_is_issued(logged_client, user):
    """A client changed meanwhile to another grant gets an error redirect, and nothing is recorded."""
    client = create_public_client()
    request_id = start_authorization(logged_client, client)
    # E.g. through its configuration endpoint or the admin, between authorize and approval
    type(client).objects.filter(pk=client.pk).update(authorization_grant_type="client-credentials")

    response = logged_client.post(
        consent_url(request_id), {"decision": "allow", "resources": ["budget"]}, content_type="application/json"
    )

    assert query(response.json()["redirect_to"])["error"] == "unauthorized_client"
    assert not Consent.objects.exists()
    assert not mcp_consent.SHARED
    assert not get_grant_model().objects.exists()
    assert AuthorizationRequest.objects.get(pk=request_id).status == AuthorizationRequestStatus.DENIED


def test_existing_consent_is_kept_when_no_code_is_issued(logged_client, user):
    """Without a code, an existing consent keeps its resources and its lifetime."""
    client = create_public_client()
    approve(logged_client, start_authorization(logged_client, client), ["budget"])
    consent = Consent.objects.get()
    request_id = start_authorization(logged_client, client)
    type(client).objects.filter(pk=client.pk).update(authorization_grant_type="client-credentials")

    logged_client.post(
        consent_url(request_id), {"decision": "allow", "resources": ["archives"]}, content_type="application/json"
    )

    assert Consent.objects.get().expires_at == consent.expires_at
    assert mcp_consent.SHARED[consent.pk] == ["budget"]
