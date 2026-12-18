"""
Declaration of MCP tools.

A tool is a function taking the request and its validated arguments::

    class ListFolderInput(serializers.Serializer):
        folder_id = serializers.UUIDField(help_text="UUID of the folder")

    @mcp_tool(
        name="list_folder",
        description="List the content of a folder the user shared with you.",
        input_serializer=ListFolderInput,
        annotations={"readOnlyHint": True},
    )
    def list_folder(request, folder_id):
        ...
        return "notes.md (text, 5 KB)"

It returns text, a dict (sent as structured content), or a ToolResult, and raises
ToolError for an error the model should read, such as a folder outside its scope.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .schema import input_schema


class ToolError(Exception):
    """An error shown to the model as the tool's result, so that it can explain it or retry."""


@dataclass
class ToolResult:
    """A tool's result with both text for the model and structured content."""

    text: str
    structured: dict | None = None


@dataclass
class Tool:
    """A registered tool."""

    name: str
    description: str
    func: Callable
    input_serializer: Any = None
    title: str | None = None
    annotations: dict = field(default_factory=dict)
    # Whether the tool is listed and callable for this request, for instance only
    # when the grant shares a folder in write mode.
    is_available: Callable | None = None

    def available_for(self, request):
        """Whether the tool can be listed and called for this request."""
        return self.is_available is None or bool(self.is_available(request))

    def definition(self):
        """Return the tool as listed by tools/list."""
        definition = {
            "name": self.name,
            "description": self.description,
            "inputSchema": input_schema(self.input_serializer),
        }
        if self.title:
            definition["title"] = self.title
        if self.annotations:
            definition["annotations"] = self.annotations
        return definition


_tools: dict[str, Tool] = {}


def mcp_tool(*, name, description, input_serializer=None, title=None, annotations=None, is_available=None):  # noqa: PLR0913
    """Register a function as an MCP tool."""

    def decorator(func):
        if name in _tools:
            raise ValueError(f"An MCP tool named {name!r} is already registered.")
        _tools[name] = Tool(
            name=name,
            description=description,
            func=func,
            input_serializer=input_serializer,
            title=title,
            annotations=annotations or {},
            is_available=is_available,
        )
        return func

    return decorator


def get_tools():
    """Return the registered tools, sorted by name so that tools/list is deterministic."""
    return [_tools[name] for name in sorted(_tools)]


def get_tool(name):
    """Return a registered tool, or None."""
    return _tools.get(name)


def unregister(name):
    """Remove a tool; meant for tests."""
    _tools.pop(name, None)
