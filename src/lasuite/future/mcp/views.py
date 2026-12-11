"""
The MCP endpoint and its protected resource metadata.

One POST carries one JSON-RPC message and gets one JSON response. The server keeps
no session: protocol version and client capabilities come with every request
(revision 2026-07-28). Clients of earlier revisions start with initialize, which
is answered for compatibility.
"""

import json
import logging

from oauth2_provider.settings import oauth2_settings
from oauth2_provider.views import OAuthProtectedResourceMetadataView
from rest_framework import exceptions, status
from rest_framework.parsers import JSONParser
from rest_framework.permissions import IsAuthenticated
from rest_framework.renderers import JSONRenderer
from rest_framework.response import Response
from rest_framework.throttling import SimpleRateThrottle
from rest_framework.views import APIView

from .authentication import MCPBearerAuthentication
from .conf import (
    LATEST_PROTOCOL_VERSION,
    LEGACY_PROTOCOL_VERSIONS,
    SUPPORTED_PROTOCOL_VERSIONS,
    get_resource_url,
    get_server_info,
    get_setting,
)
from .registry import ToolError, ToolResult, get_tool, get_tools

logger = logging.getLogger(__name__)

META_PROTOCOL_VERSION = "io.modelcontextprotocol/protocolVersion"
META_SERVER_INFO = "io.modelcontextprotocol/serverInfo"

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
HEADER_MISMATCH = -32020
UNSUPPORTED_PROTOCOL_VERSION = -32022


class JsonRpcError(Exception):
    """A JSON-RPC error, with the HTTP status the transport answers it with."""

    def __init__(self, code, message, http_status=status.HTTP_200_OK, data=None):
        """Keep the JSON-RPC code, message and data, and the HTTP status."""
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status
        self.data = data


class LenientJSONParser(JSONParser):
    """
    Parse JSON for DOT's authentication, which reads the request data, without failing.

    The view parses the raw body itself, to answer malformed messages with
    JSON-RPC errors rather than DRF's.
    """

    def parse(self, stream, media_type=None, parser_context=None):
        """Return the parsed body, or nothing when it is not valid JSON."""
        try:
            return super().parse(stream, media_type, parser_context)
        except exceptions.ParseError:
            return {}


class MCPConsentRateThrottle(SimpleRateThrottle):
    """Limit the calls of each consent, so that a looping agent cannot flood the product."""

    scope = "mcp"

    def get_rate(self):
        """Read the rate from MCP_SERVER_THROTTLE_RATE."""
        return get_setting("MCP_SERVER_THROTTLE_RATE")

    def get_cache_key(self, request, view):
        """One bucket per consent."""
        consent = getattr(request, "mcp_consent", None)
        return self.cache_format % {"scope": self.scope, "ident": consent.pk} if consent else None


class ProtectedResourceMetadataView(OAuthProtectedResourceMetadataView):
    """Protected resource metadata (RFC 9728) of the MCP endpoint, from DOT."""

    def get_resource(self, request):
        """Name the MCP endpoint, the audience of its tokens."""
        return get_resource_url(request)

    def get_authorization_servers(self, request):
        """Name the product itself, which issues the tokens."""
        return [oauth2_settings.oauth2_authorization_server_issuer(request)]

    def get_resource_name(self):
        """Use MCP_SERVER_RESOURCE_NAME."""
        return get_setting("MCP_SERVER_RESOURCE_NAME") or super().get_resource_name()


def _result_meta():
    return {META_SERVER_INFO: get_server_info()}


class MCPView(APIView):
    """The Streamable HTTP endpoint of the MCP server."""

    authentication_classes = [MCPBearerAuthentication]
    permission_classes = [IsAuthenticated]
    throttle_classes = [MCPConsentRateThrottle]
    renderer_classes = [JSONRenderer]
    parser_classes = [LenientJSONParser]

    def initial(self, request, *args, **kwargs):
        """Check the method and the Origin header before authenticating."""
        if request.method != "POST":
            raise exceptions.MethodNotAllowed(request.method)
        origin = request.headers.get("Origin")
        if origin and origin not in get_setting("MCP_SERVER_ALLOWED_ORIGINS"):
            raise exceptions.PermissionDenied("Origin not allowed.")
        # Cache the raw body before authentication reads the data stream: the view
        # parses it itself, to answer malformed messages with JSON-RPC errors.
        request._request.body  # noqa: B018, SLF001
        super().initial(request, *args, **kwargs)

    def post(self, request):
        """Answer one JSON-RPC message."""
        message_id = None
        try:
            message = self._parse(request)
            message_id = message.get("id")
            method = message["method"]
            params = message.get("params") or {}
            if not isinstance(params, dict):
                raise JsonRpcError(INVALID_PARAMS, "params must be an object.", status.HTTP_400_BAD_REQUEST)

            if "id" not in message:
                # A notification, such as notifications/initialized: nothing to answer.
                return Response(status=status.HTTP_202_ACCEPTED)

            version = self._protocol_version(request, method, params)
            result = self._dispatch(request, method, params, version)
        except JsonRpcError as error:
            body = {"jsonrpc": "2.0", "id": message_id, "error": {"code": error.code, "message": error.message}}
            if error.data is not None:
                body["error"]["data"] = error.data
            return Response(body, status=error.http_status)
        return Response({"jsonrpc": "2.0", "id": message_id, "result": result})

    def _parse(self, request):
        try:
            message = json.loads(request.body)
        except ValueError as error:
            raise JsonRpcError(PARSE_ERROR, "Invalid JSON.", status.HTTP_400_BAD_REQUEST) from error
        if not isinstance(message, dict):
            raise JsonRpcError(INVALID_REQUEST, "Send one JSON-RPC message; batches are not supported.", 400)
        if message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
            raise JsonRpcError(INVALID_REQUEST, "Not a JSON-RPC 2.0 request.", status.HTTP_400_BAD_REQUEST)
        return message

    def _protocol_version(self, request, method, params):
        """Return the protocol version of the request, checking headers against the body."""
        header_method = request.headers.get("Mcp-Method")
        if header_method and header_method != method:
            raise JsonRpcError(HEADER_MISMATCH, "Mcp-Method does not match the method.", 400)
        header_name = request.headers.get("Mcp-Name")
        if header_name and method == "tools/call" and header_name != params.get("name"):
            raise JsonRpcError(HEADER_MISMATCH, "Mcp-Name does not match the tool name.", 400)

        if method == "initialize":
            return None
        header_version = request.headers.get("MCP-Protocol-Version")
        meta_version = (params.get("_meta") or {}).get(META_PROTOCOL_VERSION)
        if header_version and meta_version and header_version != meta_version:
            raise JsonRpcError(HEADER_MISMATCH, "MCP-Protocol-Version does not match _meta.", 400)
        # Before 2025-06-18, clients sent no version header after initialize.
        version = meta_version or header_version or "2025-03-26"
        if version not in SUPPORTED_PROTOCOL_VERSIONS:
            raise JsonRpcError(
                UNSUPPORTED_PROTOCOL_VERSION,
                f"Unsupported protocol version {version}.",
                status.HTTP_400_BAD_REQUEST,
                data={"supported": SUPPORTED_PROTOCOL_VERSIONS, "requested": version},
            )
        return version

    def _dispatch(self, request, method, params, version):
        if method == "initialize":
            return self._initialize(params)
        if method == "ping":
            return {}
        if method == "server/discover":
            return self._discover()
        if method == "tools/list":
            return self._list_tools(request, version)
        if method == "tools/call":
            return self._call_tool(request, params, version)
        http_status = status.HTTP_404_NOT_FOUND if version == LATEST_PROTOCOL_VERSION else status.HTTP_200_OK
        raise JsonRpcError(METHOD_NOT_FOUND, f"Method not found: {method}", http_status)

    def _initialize(self, params):
        """Handshake of the revisions before 2026-07-28."""
        requested = params.get("protocolVersion")
        result = {
            "protocolVersion": requested if requested in LEGACY_PROTOCOL_VERSIONS else LEGACY_PROTOCOL_VERSIONS[0],
            "capabilities": {"tools": {}},
            "serverInfo": get_server_info(),
        }
        if get_setting("MCP_SERVER_INSTRUCTIONS"):
            result["instructions"] = get_setting("MCP_SERVER_INSTRUCTIONS")
        return result

    def _discover(self):
        result = {
            "resultType": "complete",
            "supportedVersions": SUPPORTED_PROTOCOL_VERSIONS,
            "capabilities": {"tools": {}},
            "ttlMs": get_setting("MCP_SERVER_DISCOVER_TTL_MS"),
            "cacheScope": "public",
            "_meta": _result_meta(),
        }
        if get_setting("MCP_SERVER_INSTRUCTIONS"):
            result["instructions"] = get_setting("MCP_SERVER_INSTRUCTIONS")
        return result

    def _list_tools(self, request, version):
        result = {"tools": [tool.definition() for tool in get_tools() if tool.available_for(request)]}
        if version == LATEST_PROTOCOL_VERSION:
            # The list depends on the consent: a cache must not serve it to another user.
            result.update(
                resultType="complete",
                ttlMs=get_setting("MCP_SERVER_TOOLS_LIST_TTL_MS"),
                cacheScope="private",
                _meta=_result_meta(),
            )
        return result

    def _call_tool(self, request, params, version):
        name = params.get("name")
        tool = get_tool(name) if isinstance(name, str) else None
        if tool is None or not tool.available_for(request):
            raise JsonRpcError(INVALID_PARAMS, f"Unknown tool: {name}")

        arguments = params.get("arguments") or {}
        result = self._run_tool(request, tool, arguments)
        if version == LATEST_PROTOCOL_VERSION:
            result.update(resultType="complete", _meta=_result_meta())
        return result

    def _run_tool(self, request, tool, arguments):  # noqa: PLR0911
        """Run a tool; its errors become results the model can read (isError)."""
        consent = request.mcp_consent
        log_context = {
            "user": str(request.user.pk),
            "client": consent.application.client_id,
            "consent": str(consent.pk),
        }

        if tool.input_serializer is not None:
            serializer = tool.input_serializer(data=arguments)
            if not serializer.is_valid():
                return _error_result(f"Invalid arguments: {json.dumps(serializer.errors, default=str)}")
            arguments = serializer.validated_data
        elif arguments:
            return _error_result("This tool takes no argument.")

        try:
            output = tool.func(request, **arguments)
        except ToolError as error:
            logger.info("MCP tool %s refused", tool.name, extra={**log_context, "tool": tool.name})
            return _error_result(str(error))
        except Exception:
            logger.exception("MCP tool %s failed", tool.name, extra={**log_context, "tool": tool.name})
            return _error_result("The tool failed because of an internal error.")

        logger.info("MCP tool %s called", tool.name, extra={**log_context, "tool": tool.name})
        if isinstance(output, ToolResult):
            result = {"content": [{"type": "text", "text": output.text}], "isError": False}
            if output.structured is not None:
                result["structuredContent"] = output.structured
            return result
        if isinstance(output, dict):
            return {
                "content": [{"type": "text", "text": json.dumps(output, ensure_ascii=False, default=str)}],
                "structuredContent": output,
                "isError": False,
            }
        return {"content": [{"type": "text", "text": str(output)}], "isError": False}


def _error_result(message):
    return {"content": [{"type": "text", "text": message}], "isError": True}
