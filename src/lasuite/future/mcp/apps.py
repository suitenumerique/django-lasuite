"""Application configuration of the MCP server."""

from django.apps import AppConfig
from django.utils.module_loading import autodiscover_modules


class MCPConfig(AppConfig):
    """Load the tools declared in the ``mcp_tools`` module of every installed app."""

    name = "lasuite.future.mcp"
    label = "lasuite_mcp"
    verbose_name = "MCP server"

    def ready(self):
        """Import every ``mcp_tools`` module, which registers its tools."""
        autodiscover_modules("mcp_tools")
