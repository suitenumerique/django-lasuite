"""
OAuth 2.1 authorization server for the MCP servers of La Suite products.

The protocol itself is django-oauth-toolkit's (tokens, PKCE, refresh rotation,
Client ID Metadata Documents, Dynamic Client Registration, RFC 8414, RFC 8707,
RFC 9207). This module only adds what La Suite products need on top of it:

- the authorization endpoint hands over to the product's own consent page, where
  the user chooses what the client may reach;
- a Consent records that choice for a user and a client, with an absolute
  lifetime, and is checked on every refresh;
- an API for the consent page and the user's connected applications.
"""
