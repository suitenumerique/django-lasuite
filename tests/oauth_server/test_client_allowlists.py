"""Tests of the allowlists checked every time a client is used, not only at registration."""

import base64
import json
from types import SimpleNamespace
from urllib.parse import quote_plus, urlencode

import pytest
from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured
from oauth2_provider import cimd
from oauth2_provider.models import get_application_model, get_grant_model

from lasuite.future.oauth_server.conf import oauth2_provider_settings
from lasuite.future.oauth_server.models import Consent
from tests.oauth_flow import (
    FORM,
    ISSUER,
    REDIRECT_URI,
    RESOURCE,
    approve,
    authorize_params,
    consent_url,
    exchange,
    full_flow,
    refresh,
    start_authorization,
)

pytestmark = pytest.mark.django_db

CIMD_CLIENT_ID = "https://client.example/mcp/client.json"
OTHER_ALLOWLIST = ["https://other.example/callback"]


@pytest.fixture(autouse=True)
def _clear_cache():
    """Start every test with empty registration counters."""
    cache.clear()


def register_client(http_client, redirect_uri=REDIRECT_URI):
    """Register a public client dynamically (RFC 7591) and return it."""
    response = http_client.post(
        "/oauth/register/",
        json.dumps({"redirect_uris": [redirect_uri], "token_endpoint_auth_method": "none"}),
        content_type="application/json",
    )
    assert response.status_code == 201, response.content
    return get_application_model().objects.get(client_id=response.json()["client_id"])


@pytest.fixture(name="cimd_document")
def cimd_document_fixture(monkeypatch):
    """Serve the metadata document of a CIMD client; return it so that tests can change it."""
    document = {
        "client_id": CIMD_CLIENT_ID,
        "client_name": "Claude",
        "redirect_uris": [REDIRECT_URI],
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
    }
    monkeypatch.setattr(cimd.SafeMetadataFetcher, "fetch", lambda _self, _client_id: (dict(document), 300))
    return document


def assert_refused_without_redirect(response):
    """Check the authorization endpoint answered with an error, without sending the user to the client."""
    assert response.status_code == 400
    assert "Location" not in response
    assert "error" in response.json()


def test_removing_a_redirect_uri_from_the_allowlist_cuts_off_its_clients(logged_client, settings):
    """A client registered under a removed entry can neither authorize nor refresh."""
    client = register_client(logged_client)
    tokens = full_flow(logged_client, client)

    settings.OAUTH_SERVER_ALLOWED_REDIRECT_URIS = OTHER_ALLOWLIST

    assert_refused_without_redirect(logged_client.get("/oauth/authorize/", authorize_params(client)))
    assert refresh(logged_client, client, tokens["refresh_token"]).json()["error"] == "invalid_grant"


def test_pending_request_of_a_client_no_longer_allowed_is_not_approved(logged_client, settings):
    """An allowlist change while the user is on the consent page stops the approval."""
    client = register_client(logged_client)
    request_id = start_authorization(logged_client, client)

    settings.OAUTH_SERVER_ALLOWED_REDIRECT_URIS = OTHER_ALLOWLIST
    response = logged_client.post(
        consent_url(request_id), {"decision": "allow", "resources": ["budget"]}, content_type="application/json"
    )

    assert response.status_code == 400
    assert not Consent.objects.exists()
    assert not get_grant_model().objects.exists()


def test_code_of_a_client_no_longer_allowed_is_not_exchanged(logged_client, settings):
    """An allowlist change between approval and code exchange stops the exchange."""
    client = register_client(logged_client)
    code = approve(logged_client, start_authorization(logged_client, client))

    settings.OAUTH_SERVER_ALLOWED_REDIRECT_URIS = OTHER_ALLOWLIST

    assert exchange(logged_client, client, code).json()["error"] == "invalid_grant"


def test_loopback_port_must_be_allowed(logged_client, settings):
    """DOT accepts any port on loopback redirect URIs: the allowlist decides which ones."""
    settings.OAUTH_SERVER_ALLOWED_REDIRECT_URIS = ["http://127.0.0.1:8080/callback"]
    client = register_client(logged_client, "http://127.0.0.1:8080/callback")

    other_port = logged_client.get(
        "/oauth/authorize/", authorize_params(client, redirect_uri="http://127.0.0.1:9999/callback")
    )
    same_port = logged_client.get(
        "/oauth/authorize/", authorize_params(client, redirect_uri="http://127.0.0.1:8080/callback")
    )

    assert_refused_without_redirect(other_port)
    assert same_port.status_code == 302
    assert "/oauth/consent/" in same_port["Location"]


def test_cimd_client_with_an_allowed_redirect_uri(logged_client, cimd_document):
    """A client identified by its metadata document connects when its redirect URI is allowed."""
    tokens = full_flow(logged_client, SimpleNamespace(client_id=CIMD_CLIENT_ID))

    assert "access_token" in tokens
    application = get_application_model().objects.get(client_id=CIMD_CLIENT_ID)
    assert application.registration_source == application.RegistrationSource.CIMD


def test_cimd_client_cannot_use_a_redirect_uri_outside_the_allowlist(logged_client, cimd_document):
    """Anyone able to publish a document on an allowed host does not choose where codes go."""
    cimd_document["redirect_uris"] = ["https://attacker.example/steal"]

    response = logged_client.get(
        "/oauth/authorize/",
        authorize_params(SimpleNamespace(client_id=CIMD_CLIENT_ID), redirect_uri="https://attacker.example/steal"),
    )

    assert_refused_without_redirect(response)
    assert not get_grant_model().objects.exists()


def test_removing_a_cimd_host_cuts_off_its_clients(logged_client, cimd_document, settings):
    """A host removed from CIMD_ALLOWED_HOSTS stops its clients, even with a cached document."""
    client = SimpleNamespace(client_id=CIMD_CLIENT_ID)
    tokens = full_flow(logged_client, client)

    settings.OAUTH2_PROVIDER = {**settings.OAUTH2_PROVIDER, "CIMD_ALLOWED_HOSTS": ["other.example"]}

    assert_refused_without_redirect(logged_client.get("/oauth/authorize/", authorize_params(client)))
    assert refresh(logged_client, client, tokens["refresh_token"]).json()["error"] == "invalid_grant"


def test_clients_created_by_hand_are_not_held_to_the_allowlist(logged_client, settings):
    """The allowlist governs anonymous registrations; clients created in the admin are trusted."""
    client = get_application_model().objects.create(
        client_id="manual",
        name="Manual",
        client_type="public",
        authorization_grant_type="authorization-code",
        redirect_uris=REDIRECT_URI,
    )
    settings.OAUTH_SERVER_ALLOWED_REDIRECT_URIS = OTHER_ALLOWLIST

    assert "access_token" in full_flow(logged_client, client)


@pytest.mark.parametrize("host", ["*", ".example", "*.example", ""])
def test_cimd_allowed_hosts_must_be_exact(host):
    """A wildcard CIMD host would let any site register a client under a verified-looking name."""
    with pytest.raises(ImproperlyConfigured):
        oauth2_provider_settings(issuer=ISSUER, resource=RESOURCE, cimd_allowed_hosts=["client.example", host])


@pytest.mark.parametrize("hosts", [["*"], [".example"]])
def test_cimd_clients_need_an_exact_host_at_use(logged_client, cimd_document, settings, hosts):
    """Wildcards set without oauth2_provider_settings are not honoured either."""
    settings.OAUTH2_PROVIDER = {**settings.OAUTH2_PROVIDER, "CIMD_ALLOWED_HOSTS": hosts}

    response = logged_client.get("/oauth/authorize/", authorize_params(SimpleNamespace(client_id=CIMD_CLIENT_ID)))

    assert_refused_without_redirect(response)


@pytest.fixture(name="fetches")
def fetches_fixture(monkeypatch):
    """Record the metadata documents the server tries to fetch; none exists."""
    calls = []

    def fetch(_self, client_id):
        calls.append(client_id)
        raise cimd.CIMDError("404")

    monkeypatch.setattr(cimd.SafeMetadataFetcher, "fetch", fetch)
    return calls


def basic_auth(client_id, secret):
    """Encode client credentials for HTTP Basic authentication (RFC 6749 section 2.3.1)."""
    credentials = f"{quote_plus(client_id)}:{quote_plus(secret)}".encode()
    return f"Basic {base64.b64encode(credentials).decode()}"


UNKNOWN_CIMD_CLIENT_ID = "https://client.example/anything/42"
TOKEN_REQUEST = {"grant_type": "authorization_code", "code": "x", "redirect_uri": REDIRECT_URI}


@pytest.mark.parametrize(
    ("path", "data", "headers"),
    [
        ("/oauth/token/", {**TOKEN_REQUEST, "client_id": UNKNOWN_CIMD_CLIENT_ID}, {}),
        ("/oauth/token/", TOKEN_REQUEST, {"Authorization": basic_auth(UNKNOWN_CIMD_CLIENT_ID, "secret")}),
        (f"/oauth/token/?client_id={UNKNOWN_CIMD_CLIENT_ID}", TOKEN_REQUEST, {}),
        ("/oauth/revoke_token/", {"token": "x", "client_id": UNKNOWN_CIMD_CLIENT_ID}, {}),
    ],
)
def test_unknown_cimd_client_is_not_fetched_outside_authorization(client, fetches, path, data, headers):
    """Anonymous token or revocation requests cannot make the server fetch URLs of the CIMD hosts."""
    response = client.post(path, urlencode(data), content_type=FORM, headers=headers)

    assert response.status_code == 401
    assert response.json()["error"] == "invalid_client"
    assert fetches == []


def test_registered_cimd_client_still_refreshes_and_revokes(logged_client, cimd_document):
    """A CIMD client registered at authorization keeps using the token and revocation endpoints."""
    client = SimpleNamespace(client_id=CIMD_CLIENT_ID)
    tokens = full_flow(logged_client, client)

    refreshed = refresh(logged_client, client, tokens["refresh_token"])
    revoked = logged_client.post(
        "/oauth/revoke_token/",
        urlencode({"token": refreshed.json()["refresh_token"], "client_id": CIMD_CLIENT_ID}),
        content_type=FORM,
    )

    assert refreshed.status_code == 200
    assert revoked.status_code == 200
