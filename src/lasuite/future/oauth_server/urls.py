"""
URLs of the authorization server.

``urlpatterns`` must be mounted at the root of the site: clients read the metadata
under /.well-known/ and call the endpoints under /oauth/. They live in DOT's
``oauth2_provider`` namespace, which its metadata view uses to build the endpoint
URLs. ``api_urlpatterns`` serve the product's frontend and go under its API prefix.
"""

from django.urls import include, path
from oauth2_provider import views as dot_views
from rest_framework.routers import SimpleRouter

from . import api, views

oauth_endpoints = [
    path("authorize/", views.AuthorizationView.as_view(), name="authorize"),
    path("token/", dot_views.TokenView.as_view(), name="token"),
    path("revoke_token/", dot_views.RevokeTokenView.as_view(), name="revoke-token"),
    path("register/", dot_views.DynamicClientRegistrationView.as_view(), name="dcr-register"),
    path(
        "register/<str:client_id>/",
        dot_views.DynamicClientRegistrationManagementView.as_view(),
        name="dcr-register-management",
    ),
]

urlpatterns = [
    path(
        ".well-known/oauth-authorization-server",
        dot_views.OAuthServerMetadataView.as_view(),
        name="oauth-authorization-server-metadata",
    ),
    path("oauth/", include((oauth_endpoints, "oauth2_provider"))),
]

_router = SimpleRouter()
_router.register("oauth/consents", api.ConsentViewSet, basename="oauth-consents")

api_urlpatterns = [
    path("oauth/consent-requests/<uuid:request_id>/", api.ConsentRequestView.as_view(), name="oauth-consent-request"),
    *_router.urls,
]
