"""Test project URL configuration."""

from django.urls import include, path
from rest_framework.routers import DefaultRouter
from test_project.oidc_resource_server.views import UserViewSet

from lasuite.future.mcp.urls import urlpatterns as mcp_urls
from lasuite.future.oauth_server.urls import api_urlpatterns as oauth_api_urls
from lasuite.future.oauth_server.urls import urlpatterns as oauth_urls
from lasuite.oidc_login.urls import urlpatterns as oidc_urls
from lasuite.oidc_resource_server.urls import urlpatterns as resource_server_urls

router = DefaultRouter()
router.register("users", UserViewSet, basename="users")


urlpatterns = [
    path(
        "",
        include(
            [
                *oidc_urls,
                *resource_server_urls,
                *router.urls,
            ]
        ),
    ),
    *oauth_urls,
    *mcp_urls,
    path("api/", include(oauth_api_urls)),
]
