"""Helpers to drive the OAuth flow of lasuite.future.oauth_server (django-oauth-toolkit) in tests."""

from urllib.parse import parse_qs, urlencode, urlsplit

from oauth2_provider.models import get_application_model

REDIRECT_URI = "https://client.example/callback"
RESOURCE = "http://testserver/mcp"
ISSUER = "http://testserver"
VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
FORM = "application/x-www-form-urlencoded"


def create_public_client(client_id="public-client", **kwargs):
    """Create a public client registered by hand."""
    return get_application_model().objects.create(
        client_id=client_id,
        name=kwargs.pop("name", "Public client"),
        client_type="public",
        authorization_grant_type="authorization-code",
        redirect_uris=REDIRECT_URI,
        **kwargs,
    )


def create_confidential_client(secret="s3cret"):
    """Create a confidential client with a known secret, hashed by DOT."""
    return get_application_model().objects.create(
        client_id="confidential-client",
        name="Confidential client",
        client_type="confidential",
        client_secret=secret,
        authorization_grant_type="authorization-code",
        redirect_uris=REDIRECT_URI,
    )


def authorize_params(client, **overrides):
    """Query parameters of a valid authorization request."""
    params = {
        "response_type": "code",
        "client_id": client.client_id,
        "redirect_uri": REDIRECT_URI,
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
        "state": "xyz123",
        "resource": RESOURCE,
    }
    params.update(overrides)
    return {key: value for key, value in params.items() if value is not None}


def query(url):
    """Return the query parameters of a URL as a flat dict."""
    return {key: values[0] for key, values in parse_qs(urlsplit(url).query).items()}


def start_authorization(http_client, client, **overrides):
    """Call /oauth/authorize/ as a signed-in user and return the pending request id."""
    response = http_client.get("/oauth/authorize/", authorize_params(client, **overrides))
    assert response.status_code == 302, response.content
    assert "/oauth/consent/" in response["Location"], response["Location"]
    return response["Location"].rsplit("/", 1)[-1]


def consent_url(request_id):
    """URL of the consent API for an authorization request."""
    return f"/api/oauth/consent-requests/{request_id}/"


def approve(http_client, request_id, resources=("budget",)):
    """Approve a pending request and return the authorization code."""
    response = http_client.post(
        consent_url(request_id),
        {"decision": "allow", "resources": list(resources)},
        content_type="application/json",
    )
    assert response.status_code == 200, response.content
    return query(response.json()["redirect_to"])["code"]


def token_request(http_client, data, **headers):
    """POST a form to the token endpoint."""
    return http_client.post(
        "/oauth/token/", urlencode({k: v for k, v in data.items() if v is not None}), content_type=FORM, **headers
    )


def exchange(http_client, client, code, verifier=VERIFIER, **extra):
    """Exchange a code on the token endpoint and return the response."""
    return token_request(
        http_client,
        {
            "grant_type": "authorization_code",
            "client_id": client.client_id,
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": REDIRECT_URI,
            "resource": RESOURCE,
            **extra,
        },
    )


def refresh(http_client, client, refresh_token):
    """Rotate a refresh token on the token endpoint."""
    return token_request(
        http_client, {"grant_type": "refresh_token", "client_id": client.client_id, "refresh_token": refresh_token}
    )


def full_flow(http_client, client, resources=("budget",)):
    """Run authorize, consent and code exchange; return the token response body."""
    code = approve(http_client, start_authorization(http_client, client), resources)
    response = exchange(http_client, client, code)
    assert response.status_code == 200, response.content
    return response.json()
