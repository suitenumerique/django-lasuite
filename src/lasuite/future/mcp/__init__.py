"""
Model Context Protocol server for La Suite products, over Streamable HTTP.

The protocol layer is stateless (revision 2026-07-28) and answers in JSON only,
which suits synchronous WSGI workers. Tools are declared with the mcp_tool
decorator in an ``mcp_tools`` module of any installed app.
"""
