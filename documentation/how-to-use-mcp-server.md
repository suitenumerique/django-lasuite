# MCP server and OAuth authorization server

`lasuite.future.mcp` exposes a [Model Context Protocol](https://modelcontextprotocol.io/specification/2026-07-28)
server, so that AI clients such as Claude or Le Chat can use tools of your product
on behalf of a user. `lasuite.future.oauth_server` makes your product the OAuth 2.1
authorization server of that MCP endpoint, as the MCP authorization specification
requires.

The OAuth protocol itself is [django-oauth-toolkit](https://django-oauth-toolkit.readthedocs.io/)'s
(DOT, 3.4 or later): tokens, PKCE, refresh token rotation, Client ID Metadata
Documents, Dynamic Client Registration, RFC 8414 and RFC 9728 metadata, RFC 8707
resource indicators and the RFC 9207 `iss` parameter. La Suite adds:

- an authorization endpoint that hands over to **your** consent page, where the
  user chooses what the client may reach;
- a `Consent` per user and client, with an absolute lifetime, checked on every
  refresh and on every MCP call;
- an API for the consent page and the user's connected applications;
- the MCP protocol layer and its tool registry.

Both live under `lasuite.future`: their API may change in any release.

## How it works

1. The AI client calls `POST /mcp` without token and gets a `401` pointing to
   `/.well-known/oauth-protected-resource/mcp` (RFC 9728).
2. It reads `/.well-known/oauth-authorization-server` (RFC 8414) and identifies
   itself with a Client ID Metadata Document, or registers on `/oauth/register/`.
3. It sends the user to `/oauth/authorize/`. DOT validates the request, the user
   signs in with your existing login, then lands on your consent page.
4. The consent page posts the decision; DOT issues the code, the client exchanges
   it on `/oauth/token/` and calls the tools.

Tokens are stored as hashes, bound to the MCP endpoint as their resource, and only
accepted there.

## Install

```sh
pip install 'django-lasuite[future-mcp]'
```

```python
from lasuite.future.oauth_server.conf import oauth2_provider_settings

INSTALLED_APPS = [
    ...,
    # Installed even when MCP is disabled, so that their migrations always run
    "oauth2_provider",
    "lasuite.future.oauth_server",
    "lasuite.future.mcp",
]

# DOT's migrations depend on these swappable settings
OAUTH2_PROVIDER_APPLICATION_MODEL = "oauth2_provider.Application"
OAUTH2_PROVIDER_ACCESS_TOKEN_MODEL = "oauth2_provider.AccessToken"
OAUTH2_PROVIDER_REFRESH_TOKEN_MODEL = "oauth2_provider.RefreshToken"
OAUTH2_PROVIDER_ID_TOKEN_MODEL = "oauth2_provider.IDToken"
OAUTH2_PROVIDER_GRANT_MODEL = "oauth2_provider.Grant"
OAUTH2_PROVIDER_DEVICE_GRANT_MODEL = "oauth2_provider.DeviceGrant"

OAUTH2_PROVIDER = oauth2_provider_settings(
    issuer="https://drive.example",
    resource="https://drive.example/mcp",
    resource_name="Drive",
    cimd_allowed_hosts=["claude.ai"],
)
OAUTH_SERVER_RESOURCES = ["https://drive.example/mcp"]
MCP_SERVER_RESOURCE_URL = "https://drive.example/mcp"
OAUTH_SERVER_ALLOWED_REDIRECT_URIS = ["https://claude.ai/api/mcp/auth_callback"]
OAUTH_SERVER_CONSENT_URL = "/mcp/consent/{request_id}"
OAUTH_SERVER_CONSENT_HANDLER = "myapp.mcp.MyConsentHandler"
```

`oauth2_provider_settings` turns on every RFC 9700 safeguard of DOT, including
token storage as hashes, and allows only the authorization code and refresh token
grants. Pass `allow_http_loopback=True` in development, for MCP Inspector or
Claude Code. Run `python manage.py check --deploy` to see DOT's security checks.

Mount the URLs at the root of the site, and the frontend API under your API prefix.
Mount them only when the feature is enabled, so that disabled instances answer 404:

```python
from lasuite.future.mcp.urls import urlpatterns as mcp_urls
from lasuite.future.oauth_server.urls import api_urlpatterns as oauth_api_urls
from lasuite.future.oauth_server.urls import urlpatterns as oauth_urls

if settings.MCP_ENABLED:
    urlpatterns += [*oauth_urls, *mcp_urls, path("api/v1.0/", include(oauth_api_urls))]
```

Your reverse proxy must route `/mcp`, `/oauth/` and `/.well-known/oauth-*` to the backend.
Behind reverse proxies, set `REST_FRAMEWORK["NUM_PROXIES"]` to their number (`0` when
there is none): the registration rate limit and the failed client authentication
limit read the client address from `X-Forwarded-For` with it. Without it, they use
`REMOTE_ADDR`, the proxy's address, shared by every user, and the system check
`lasuite_oauth_server.W001` warns about it.

The token and revocation endpoints refuse, before DOT runs, grants other than the
authorization code and refresh token, clients identified by a metadata document that
were never seen at authorization (DOT would fetch their document for anyone), and,
past `OAUTH_SERVER_CLIENT_AUTH_FAILURES_PER_HOUR` failures from an address, requests
carrying a client secret: each failure costs a slow hash. Requests without secret,
such as AI platforms refreshing for their users, are never limited.

### Redirect URIs of dynamically registered clients

Anyone can register a client and call it "Claude": only its redirect URIs say where
the authorization codes go. `OAUTH_SERVER_ALLOWED_REDIRECT_URIS` lists the ones
accepted, at registration and on the client configuration endpoint (RFC 7592).
Each entry is compared part by part, never as plain text:

- scheme, host and query must be equal;
- `:*` after the host accepts any port, for loopback clients (RFC 8252), e.g.
  `http://localhost:*`; otherwise the port must be equal;
- the path is an fnmatch pattern, e.g. `/oauth/*`; an entry without path accepts any;
- URIs with user information (`http://localhost:1@attacker.example/`, whose host is
  `attacker.example`), backslashes, whitespace, or `.` and `..` path segments, even
  percent-encoded, are refused.

Prefer exact paths, such as `https://claude.ai/api/mcp/auth_callback`: a wildcard path,
or an entry without path, lets codes reach every matching page of the host, including
one that would redirect elsewhere. Keep `http://localhost:*` for development.

The allowlist is checked every time a client is used, not only when it registers:
removing an entry stops at once the clients that relied on it, at authorization, code
exchange, refresh and on `/mcp`. Clients that identify with a metadata document
(`cimd_allowed_hosts`) are held to it too, since anyone able to publish a document on
an allowed host would otherwise choose where the codes go; list their redirect URIs,
such as Claude's callback. `cimd_allowed_hosts` takes exact hostnames only, not `"*"` or
`".example.com"`. Clients you create in the admin are trusted as they are.

Registered clients may only use the authorization code grant, with refresh tokens:
registration, updates and the token endpoint refuse `client_credentials` and the
other grants, which would issue tokens without a user.

## Settings of the La Suite layer

| Setting | Default | Description |
| --- | --- | --- |
| `OAUTH_SERVER_RESOURCES` | `[]` | Resources tokens are issued for; required |
| `OAUTH_SERVER_ALLOWED_REDIRECT_URIS` | `[]` | Redirect URIs dynamically registered clients may use, see above |
| `OAUTH_SERVER_REGISTRATIONS_PER_HOUR` | `10` | Dynamic registrations per client IP address, see `NUM_PROXIES` |
| `OAUTH_SERVER_CLIENT_AUTH_FAILURES_PER_HOUR` | `30` | Failed client authentications per client IP address on the token and revocation endpoints |
| `OAUTH_SERVER_CONSENT_URL` | `/oauth/consent/{request_id}` | Your consent page; a path is resolved against the request's host |
| `OAUTH_SERVER_CONSENT_HANDLER` | no resource selection | Your `ConsentHandler` subclass |
| `OAUTH_SERVER_CONSENT_LIFETIME` | 90 days | Absolute lifetime of a consent, in seconds |
| `OAUTH_SERVER_LOGIN_URL` | `LOGIN_URL` | Where anonymous users sign in |
| `OAUTH_SERVER_LOGIN_REDIRECT_FIELD_NAME` | `next` | Parameter carrying the URL to come back to |
| `MCP_SERVER_RESOURCE_URL` | from the request | Canonical URL of the MCP endpoint |
| `MCP_SERVER_NAME`, `MCP_SERVER_VERSION`, `MCP_SERVER_TITLE` | | Server identity |
| `MCP_SERVER_INSTRUCTIONS` | `""` | Guidance shown to the model |
| `MCP_SERVER_ALLOWED_ORIGINS` | `[]` | Browser origins allowed to call `/mcp` |
| `MCP_SERVER_THROTTLE_RATE` | `120/minute` | Calls per consent |

## Choose what a client accesses

Subclass `ConsentHandler` to let users choose resources on the consent page.
`requires_resources = True` refuses consents without any:

```python
from rest_framework.exceptions import ValidationError
from lasuite.future.oauth_server.consent import ConsentHandler


class FolderConsentHandler(ConsentHandler):
    requires_resources = True

    def validate_resources(self, user, resources):
        # Check every resource before anything is written; never grant more than the user has.
        ...

    def save_resources(self, consent, resources): ...
    def replace_resources(self, consent, resources): ...
    def describe_resources(self, consent): ...

    def is_user_allowed(self, user):
        # E.g. the user's entitlement, if it is only checked at login: cache it
        return has_entitlement(user)
```

`is_user_allowed` lets you cut off a user who can no longer use the product, while
the account stays active. It is checked at approval, code exchange, every refresh
and every MCP call, so the AI client loses access at once instead of when the consent
expires; access comes back if it returns `True` again. It runs on every call: keep it
fast and cache what it fetches. Inactive users are always refused.

Your consent page reads `GET /api/.../oauth/consent-requests/<request_id>/`, then
posts `{"decision": "allow", "resources": [...]}` or `{"decision": "deny"}` and
sends the browser to the returned `redirect_to`. Your "connected applications"
page uses `GET`, `PATCH` and `DELETE` on `/api/.../oauth/consents/`.

## Declare tools

Put tools in an `mcp_tools.py` module of any installed app:

```python
from rest_framework import serializers
from lasuite.future.mcp.registry import ToolError, mcp_tool


class ListFolderInput(serializers.Serializer):
    folder_id = serializers.UUIDField(help_text="UUID of a folder shared with you")


@mcp_tool(
    name="list_folder",
    description="List the content of a folder the user shared with you.",
    input_serializer=ListFolderInput,
    annotations={"readOnlyHint": True},
)
def list_folder(request, folder_id):
    consent = request.mcp_consent  # to look up what was shared
    if not shared(consent, folder_id):
        raise ToolError("This folder is not shared with this application.")
    return "notes.md (text, 5 KB)"
```

A tool returns text, a dict (also sent as structured content) or a `ToolResult`.
`ToolError` messages reach the model; other exceptions are hidden behind a generic
message. `is_available=lambda request: ...` hides a tool for some consents.

Never add `MCPBearerAuthentication` to `DEFAULT_AUTHENTICATION_CLASSES`: a token
given to an AI client would then open your whole API.

## Protocol support

The endpoint speaks the stateless revision 2026-07-28 (`server/discover`,
`tools/list`, `tools/call`, version in each request) and answers clients of
2025-03-26 to 2025-11-25, which start with `initialize`. Responses are always
JSON, which keeps synchronous WSGI workers free.

## Test

```python
from lasuite.future.mcp.testing import MCPTestClient, create_access_token, create_consent

consent = create_consent(user)
token = create_access_token(consent, "http://testserver/mcp")
result = MCPTestClient(client, token).call_tool("list_folder", {"folder_id": ...})
```

## Maintenance

Schedule `python manage.py purge_oauth_server` daily: it runs DOT's `cleartokens`,
then deletes expired authorization requests and old consents. Deactivating a user
revokes their consents and tokens.
