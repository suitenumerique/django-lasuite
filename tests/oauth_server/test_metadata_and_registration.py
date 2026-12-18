"""Tests of the server metadata (RFC 8414) and of dynamic registration (RFC 7591)."""

import json

import pytest
from django.core.cache import cache
from django.core.checks import run_checks
from django.core.exceptions import ImproperlyConfigured
from django.test import Client
from oauth2_provider.models import get_application_model

from lasuite.future.oauth_server.permissions import is_redirect_uri_allowed

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def _clear_cache():
    """Start every test with empty registration counters."""
    cache.clear()


def test_authorization_server_metadata(client):
    """The metadata advertises DOT's endpoints and every safeguard MCP clients rely on."""
    metadata = client.get("/.well-known/oauth-authorization-server").json()

    assert metadata["issuer"] == "http://testserver"
    assert metadata["authorization_endpoint"] == "http://testserver/oauth/authorize/"
    assert metadata["token_endpoint"] == "http://testserver/oauth/token/"
    assert metadata["registration_endpoint"] == "http://testserver/oauth/register/"
    assert metadata["code_challenge_methods_supported"] == ["S256"]
    assert metadata["response_types_supported"] == ["code"]
    assert metadata["grant_types_supported"] == ["authorization_code", "refresh_token"]
    assert metadata["authorization_response_iss_parameter_supported"] is True
    assert metadata["client_id_metadata_document_supported"] is True
    assert "none" in metadata["token_endpoint_auth_methods_supported"]


def register(client, metadata, **extra):
    """Call the registration endpoint."""
    return client.post("/oauth/register/", json.dumps(metadata), content_type="application/json", **extra)


def test_registration_with_allowed_redirect_uris(client):
    """An anonymous client registers when its redirect URIs are allowed."""
    response = register(
        client,
        {
            "client_name": "Le Chat",
            "redirect_uris": ["https://client.example/callback"],
            "token_endpoint_auth_method": "none",
        },
    )

    assert response.status_code == 201, response.content
    application = get_application_model().objects.get(client_id=response.json()["client_id"])
    assert application.name == "Le Chat"
    assert application.registration_source == "dcr"


@pytest.mark.parametrize(
    "redirect_uris",
    [["https://lechat.attacker.example/cb"], [], "https://client.example/callback"],
)
def test_registration_refuses_other_redirect_uris(client, redirect_uris):
    """The name proves nothing: only allowed redirect URIs can receive codes."""
    response = register(client, {"client_name": "Le Chat", "redirect_uris": redirect_uris})

    assert response.status_code == 401
    assert not get_application_model().objects.exists()


def test_registration_rate_limit(client, settings):
    """Registrations are limited per IP address."""
    settings.OAUTH_SERVER_REGISTRATIONS_PER_HOUR = 2
    metadata = {"redirect_uris": ["http://localhost:6274/oauth/callback"], "token_endpoint_auth_method": "none"}

    statuses = [register(client, metadata).status_code for _ in range(3)]

    assert statuses == [201, 201, 401]


def test_registration_rate_limit_per_client_behind_proxies(client, settings):
    """Behind a proxy, each client has its own budget, read from X-Forwarded-For per NUM_PROXIES."""
    settings.OAUTH_SERVER_REGISTRATIONS_PER_HOUR = 2
    settings.REST_FRAMEWORK = {"NUM_PROXIES": 1}
    metadata = {"redirect_uris": ["http://localhost:6274/oauth/callback"], "token_endpoint_auth_method": "none"}

    def register_from(address):
        return register(client, metadata, REMOTE_ADDR="10.0.0.1", HTTP_X_FORWARDED_FOR=address).status_code

    statuses = [register_from(f"203.0.113.{index}") for index in range(5)]
    assert statuses == [201] * 5
    assert [register_from("203.0.113.0") for _ in range(2)] == [201, 401]


def test_registration_rate_limit_ignores_forwarded_for_without_num_proxies(client, settings):
    """Without NUM_PROXIES, X-Forwarded-For cannot be trusted: spoofing it gives no fresh budget."""
    settings.OAUTH_SERVER_REGISTRATIONS_PER_HOUR = 2
    settings.REST_FRAMEWORK = {"NUM_PROXIES": None}
    metadata = {"redirect_uris": ["http://localhost:6274/oauth/callback"], "token_endpoint_auth_method": "none"}

    statuses = [
        register(client, metadata, REMOTE_ADDR="198.51.100.7", HTTP_X_FORWARDED_FOR=f"203.0.113.{index}").status_code
        for index in range(3)
    ]

    assert statuses == [201, 201, 401]


def update_registration(registration, redirect_uris):
    """Replace the redirect URIs of a client on its configuration endpoint (RFC 7592)."""
    http_client = Client(enforce_csrf_checks=True)
    return http_client.put(
        registration["registration_client_uri"],
        json.dumps({"client_name": "Le Chat", "redirect_uris": redirect_uris, "token_endpoint_auth_method": "none"}),
        content_type="application/json",
        headers={"Authorization": f"Bearer {registration['registration_access_token']}"},
    )


@pytest.mark.parametrize(
    "redirect_uris",
    [["https://lechat.attacker.example/cb"], ["https://client.example/callback", "https://attacker.example/cb"], []],
)
def test_configuration_update_refuses_other_redirect_uris(client, redirect_uris):
    """A registered client cannot swap its allowed redirect URI for another one afterwards."""
    registration = register(
        client,
        {"client_name": "Le Chat", "redirect_uris": ["https://client.example/callback"]},
    ).json()

    response = update_registration(registration, redirect_uris)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_redirect_uri"
    application = get_application_model().objects.get(client_id=registration["client_id"])
    assert application.redirect_uris == "https://client.example/callback"


def test_configuration_update_with_allowed_redirect_uris(client):
    """An update within the allowlist is still applied by DOT, without CSRF token."""
    registration = register(
        client,
        {"client_name": "Le Chat", "redirect_uris": ["https://client.example/callback"]},
    ).json()

    response = update_registration(registration, ["http://localhost:6274/oauth/callback"])

    assert response.status_code == 200, response.content
    application = get_application_model().objects.get(client_id=registration["client_id"])
    assert application.redirect_uris == "http://localhost:6274/oauth/callback"


ALLOWLIST = ["https://client.example/callback", "http://localhost:*", "https://app.example/oauth/*"]


@pytest.mark.parametrize(
    "redirect_uri",
    [
        "https://client.example/callback",
        "https://client.example:443/callback",
        "https://CLIENT.example/callback",
        "http://localhost:6274/oauth/callback",
        "http://localhost/callback",
        "https://app.example/oauth/callback",
        "https://app.example/oauth/v1.2/..callback",
    ],
)
def test_redirect_uri_allowed(settings, redirect_uri):
    """Scheme, host, port and path are compared with the pattern's, ports being any for ":*"."""
    settings.OAUTH_SERVER_ALLOWED_REDIRECT_URIS = ALLOWLIST

    assert is_redirect_uri_allowed(redirect_uri)


@pytest.mark.parametrize(
    "redirect_uri",
    [
        # User information: the host is the part after "@", which a wildcard must not reach
        "http://localhost:1@attacker.example/callback",
        "http://localhost:6274@attacker.example/callback",
        "http://user@localhost:6274/callback",
        "https://client.example@attacker.example/callback",
        # Backslashes and whitespace, which browsers and Python split differently
        "http://localhost:6274\\@attacker.example/callback",
        "http://attacker.example\\@localhost:6274/callback",
        "https://client.example/callback ",
        "https://client.example/call\tback",
        # Another host, scheme, port, path, query or fragment
        "http://localhost.attacker.example:6274/callback",
        "https://client.example.attacker.example/callback",
        "https://app.example.attacker.example/oauth/callback",
        "http://client.example/callback",
        "https://client.example:8443/callback",
        "https://client.example/callback/../other",
        "https://app.example/other/callback",
        "https://client.example/callback?next=https://attacker.example",
        "https://client.example/callback#fragment",
        "http://[::1]:6274/callback",
        # Dot segments, which a browser resolves: a path wildcard must not leave its prefix
        "https://app.example/oauth/../evil",
        "https://app.example/oauth/x/../../evil",
        "https://app.example/oauth/%2e%2e/evil",
        "https://app.example/oauth/%2E%2E/evil",
        "https://app.example/oauth/%252e%252e/evil",
        "https://app.example/oauth/..;/evil",
        "https://app.example/oauth/./callback",
        "https://app.example/oauth/%25252525252e%25252525252e/evil",
        "http://localhost:6274/../callback",
        # Not a URI
        "http://localhost:99999/callback",
        "/callback",
        42,
    ],
)
def test_redirect_uri_refused(settings, redirect_uri):
    """A redirect URI is refused unless every part of it matches a pattern."""
    settings.OAUTH_SERVER_ALLOWED_REDIRECT_URIS = ALLOWLIST

    assert not is_redirect_uri_allowed(redirect_uri)


def test_registration_refuses_user_information_in_redirect_uris(client):
    """The host of "http://localhost:1@attacker.example/" is attacker.example, which is not allowed."""
    response = register(client, {"redirect_uris": ["http://localhost:1@attacker.example/callback"]})

    assert response.status_code == 401
    assert not get_application_model().objects.exists()


@pytest.mark.parametrize("pattern", ["localhost:*", "https://", "https://user@client.example/callback"])
def test_invalid_redirect_uri_pattern_is_reported(settings, pattern):
    """A pattern the server cannot read is a configuration error, not a silent refusal."""
    settings.OAUTH_SERVER_ALLOWED_REDIRECT_URIS = [pattern]

    with pytest.raises(ImproperlyConfigured):
        is_redirect_uri_allowed("https://client.example/callback")


@pytest.mark.parametrize(
    "grant_types",
    [
        ["client_credentials"],
        ["password"],
        ["implicit"],
        ["urn:ietf:params:oauth:grant-type:device_code"],
        ["authorization_code", "client_credentials"],
        ["refresh_token"],
        "authorization_code",
    ],
)
def test_registration_refuses_grants_without_user(client, grant_types):
    """Only the authorization code grant may be registered: other grants issue tokens without consent."""
    response = register(
        client,
        {
            "redirect_uris": ["https://client.example/callback"],
            "grant_types": grant_types,
            "token_endpoint_auth_method": "client_secret_post",
        },
    )

    assert response.status_code == 401
    assert not get_application_model().objects.exists()


def test_registration_with_authorization_code_and_refresh_token(client):
    """The grants MCP clients declare are accepted."""
    response = register(
        client,
        {
            "redirect_uris": ["https://client.example/callback"],
            "grant_types": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_method": "none",
        },
    )

    assert response.status_code == 201, response.content


def test_configuration_update_refuses_grants_without_user(client):
    """A registered client cannot switch to client_credentials afterwards."""
    registration = register(
        client,
        {"client_name": "Le Chat", "redirect_uris": ["https://client.example/callback"]},
    ).json()

    response = Client(enforce_csrf_checks=True).put(
        registration["registration_client_uri"],
        json.dumps({"redirect_uris": ["https://client.example/callback"], "grant_types": ["client_credentials"]}),
        content_type="application/json",
        headers={"Authorization": f"Bearer {registration['registration_access_token']}"},
    )

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_client_metadata"
    application = get_application_model().objects.get(client_id=registration["client_id"])
    assert application.authorization_grant_type == "authorization-code"


def test_registration_refuses_dot_segments_under_a_path_wildcard(client, settings):
    """Under "/oauth/*", "/oauth/../evil" would send the code to "/evil": it cannot be registered."""
    settings.OAUTH_SERVER_ALLOWED_REDIRECT_URIS = ["https://client.example/oauth/*"]

    response = register(client, {"redirect_uris": ["https://client.example/oauth/../evil"]})

    assert response.status_code == 401
    assert not get_application_model().objects.exists()


@pytest.mark.parametrize(("num_proxies", "warned"), [(None, True), (0, False), (1, False)])
def test_check_warns_when_client_addresses_may_be_the_proxys(settings, num_proxies, warned):
    """Without NUM_PROXIES, per-address limits may count every client behind a proxy as one."""
    settings.REST_FRAMEWORK = {"NUM_PROXIES": num_proxies}

    warnings = [message.id for message in run_checks(tags=["security"])]

    assert ("lasuite_oauth_server.W001" in warnings) is warned
