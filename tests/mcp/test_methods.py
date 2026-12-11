"""Tests of the MCP methods: discovery, tools, and the handshake of earlier revisions."""

import pytest

pytestmark = pytest.mark.django_db

SERVER_INFO = {"io.modelcontextprotocol/serverInfo": {"name": "test-project", "version": "1.0.0"}}


def test_server_discover(mcp):
    """server/discover gives versions, capabilities, instructions and cache hints."""
    response = mcp.request("server/discover")

    assert response.status_code == 200
    assert response.json() == {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "resultType": "complete",
            "supportedVersions": ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"],
            "capabilities": {"tools": {}},
            "instructions": "Start with list_folders.",
            "ttlMs": 3600000,
            "cacheScope": "public",
            "_meta": SERVER_INFO,
        },
    }


def test_tools_list_is_sorted_private_and_hides_unavailable_tools(mcp):
    """The list is deterministic, depends on the grant, and skips tools not available to it."""
    result = mcp.request("tools/list").json()["result"]

    assert [tool["name"] for tool in result["tools"]] == ["crash", "echo", "refuse", "summary", "whoami"]
    assert result["cacheScope"] == "private"
    assert result["resultType"] == "complete"


def test_tools_list_describes_inputs_from_serializers(mcp):
    """The input schema comes from the tool's DRF serializer."""
    tools = {tool["name"]: tool for tool in mcp.request("tools/list").json()["result"]["tools"]}

    assert tools["echo"] == {
        "name": "echo",
        "description": "Send the text back.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "maxLength": 100, "description": "Text to send back"},
                "times": {"type": "integer", "minimum": 1, "maximum": 3, "default": 1},
            },
            "required": ["text"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True},
    }
    assert tools["whoami"]["inputSchema"] == {"type": "object", "additionalProperties": False}


def test_call_tool_returns_text(mcp):
    """A tool's text becomes the content; defaults of the serializer apply."""
    assert mcp.call_tool("echo", {"text": "hi"}) == {
        "content": [{"type": "text", "text": "hi"}],
        "isError": False,
        "resultType": "complete",
        "_meta": SERVER_INFO,
    }
    assert mcp.call_tool("echo", {"text": "hi", "times": 2})["content"][0]["text"] == "hi hi"


def test_call_tool_with_structured_content(mcp, consent):
    """Dicts and ToolResults are sent as structured content too."""
    whoami = mcp.call_tool("whoami")
    summary = mcp.call_tool("summary")

    assert whoami["structuredContent"] == {"user": consent.user.sub, "client": "test-client"}
    assert summary["structuredContent"] == {"count": 2}
    assert summary["content"][0]["text"] == "2 folders"


def test_call_tool_with_invalid_arguments_returns_an_error_result(mcp):
    """Invalid arguments are a tool error the model can read and fix."""
    result = mcp.call_tool("echo", {"text": "hi", "times": 9})

    assert result["isError"] is True
    assert "times" in result["content"][0]["text"]


def test_call_tool_without_arguments_refuses_extra_ones(mcp):
    """A tool that takes nothing refuses arguments."""
    assert mcp.call_tool("whoami", {"x": 1})["isError"] is True


def test_tool_error_is_shown_to_the_model(mcp):
    """ToolError messages reach the model as is."""
    result = mcp.call_tool("refuse")

    assert result["isError"] is True
    assert result["content"][0]["text"] == "This folder is not shared with you."


def test_unexpected_exception_does_not_leak(mcp):
    """Internal errors are hidden behind a generic message."""
    result = mcp.call_tool("crash")

    assert result["isError"] is True
    assert "secret detail" not in result["content"][0]["text"]


@pytest.mark.parametrize("name", ["unknown", "hidden"])
def test_unknown_or_unavailable_tool(mcp, name):
    """Calling a tool that does not exist for this grant is a protocol error."""
    response = mcp.request("tools/call", {"name": name, "arguments": {}}, headers={"Mcp-Name": name})

    assert response.json()["error"]["code"] == -32602


def test_legacy_initialize_handshake(mcp):
    """Clients of 2025-11-25 start with initialize and get a legacy version back."""
    response = mcp.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "_meta": {}})

    assert response.json()["result"] == {
        "protocolVersion": "2025-11-25",
        "capabilities": {"tools": {}},
        "serverInfo": {"name": "test-project", "version": "1.0.0"},
        "instructions": "Start with list_folders.",
    }


def test_legacy_initialize_with_unknown_version_offers_the_latest_legacy_one(mcp):
    """The server answers with a version it supports; the client decides whether to go on."""
    response = mcp.request("initialize", {"protocolVersion": "2024-11-05", "_meta": {}})

    assert response.json()["result"]["protocolVersion"] == "2025-11-25"


def test_legacy_requests_work_without_meta(mcp):
    """Legacy clients send the version header only; results stay without the new fields."""
    response = mcp.request(
        "tools/call",
        {"name": "echo", "arguments": {"text": "hi"}, "_meta": {}},
        headers={"MCP-Protocol-Version": "2025-11-25", "Mcp-Name": "echo"},
    )
    ping = mcp.request("ping", {"_meta": {}}, headers={"MCP-Protocol-Version": "2025-11-25"})
    unknown = mcp.request("resources/list", {"_meta": {}}, headers={"MCP-Protocol-Version": "2025-11-25"})

    assert response.json()["result"] == {"content": [{"type": "text", "text": "hi"}], "isError": False}
    assert ping.json()["result"] == {}
    assert unknown.status_code == 200
    assert unknown.json()["error"]["code"] == -32601
