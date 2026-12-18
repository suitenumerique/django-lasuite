"""
URLs of the MCP server, to mount at the root of the site.

The endpoint path is part of the resource URL the tokens are issued for; the
metadata path follows RFC 9728 and inserts /.well-known/oauth-protected-resource
before it.
"""

from django.urls import path

from . import views

urlpatterns = [
    path("mcp", views.MCPView.as_view(), name="mcp"),
    path(
        ".well-known/oauth-protected-resource",
        views.ProtectedResourceMetadataView.as_view(),
        name="mcp-protected-resource-metadata",
    ),
    path(
        ".well-known/oauth-protected-resource/<path:path>",
        views.ProtectedResourceMetadataView.as_view(),
        name="mcp-protected-resource-metadata-path",
    ),
]
