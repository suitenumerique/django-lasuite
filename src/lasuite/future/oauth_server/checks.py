"""System checks of the authorization server."""

from django.core.checks import Tags, Warning, register  # noqa: A004
from oauth2_provider.settings import oauth2_settings
from rest_framework.settings import api_settings


@register(Tags.security)
def check_client_addresses(app_configs, **kwargs):
    """
    Warn when client addresses may all be the proxy's.

    The dynamic registration rate limit and the failed client authentication limit
    count per client address. Behind reverse proxies without NUM_PROXIES, every
    request seems to come from the proxy: a few requests then block registration
    for everyone.
    """
    if oauth2_settings.DCR_ENABLED and api_settings.NUM_PROXIES is None:
        return [
            Warning(
                "Client addresses are read from REMOTE_ADDR: behind reverse proxies, every "
                "client shares the dynamic registration and client authentication limits.",
                hint='Set REST_FRAMEWORK["NUM_PROXIES"] to the number of proxies in front of the server, '
                "or to 0 when there is none.",
                id="lasuite_oauth_server.W001",
            )
        ]
    return []
