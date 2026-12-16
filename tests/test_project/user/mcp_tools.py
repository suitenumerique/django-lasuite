"""MCP tools of the test project, found by autodiscovery."""

from rest_framework import serializers

from lasuite.future.mcp.registry import ToolError, ToolResult, mcp_tool


class EchoInput(serializers.Serializer):
    """Arguments of the echo tool."""

    text = serializers.CharField(max_length=100, help_text="Text to send back")
    times = serializers.IntegerField(min_value=1, max_value=3, default=1)


@mcp_tool(
    name="echo",
    description="Send the text back.",
    input_serializer=EchoInput,
    annotations={"readOnlyHint": True},
)
def echo(request, text, times):
    """Repeat the text."""
    return " ".join([text] * times)


@mcp_tool(name="whoami", description="Describe the current user and consent.")
def whoami(request):
    """Return structured content."""
    return {"user": request.user.sub, "client": request.mcp_consent.application.client_id}


@mcp_tool(name="summary", description="Return text and structured content.")
def summary(request):
    """Return a ToolResult."""
    return ToolResult(text="2 folders", structured={"count": 2})


@mcp_tool(name="refuse", description="Always refuse.")
def refuse(request):
    """Raise an error for the model."""
    raise ToolError("This folder is not shared with you.")


@mcp_tool(name="crash", description="Always crash.")
def crash(request):
    """Raise an unexpected error."""
    raise RuntimeError("secret detail")


@mcp_tool(name="hidden", description="Never available.", is_available=lambda request: False)
def hidden(request):
    """Never listed nor callable."""
    return "hidden"
