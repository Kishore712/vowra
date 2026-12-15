"""MCP binding: the agent operations as MCP tools."""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from typing import Any

import anyio
import mcp_types as types
from mcp.server.lowlevel import Server

from vowra import __version__
from vowra.node.api.agent_ops import INSTRUCTIONS, OPERATIONS
from vowra.node.core import Node, NodeError

log = logging.getLogger("vowra.mcp")
SCOPE_TOKEN = "vowra.bearer"  # noqa: S105 - a dict key, not a secret

READ_ONLY = types.ToolAnnotations(read_only_hint=True, open_world_hint=False)
EFFECTFUL = types.ToolAnnotations(read_only_hint=False, destructive_hint=False, idempotent_hint=False, open_world_hint=True)


def build_mcp_server(node: Node, authenticate: Callable[[str], tuple[str, dict[str, Any]]]) -> Server[Any]:
    tools = [
        types.Tool(name=name, title=title, description=desc, input_schema=schema, annotations=READ_ONLY if ro else EFFECTFUL)
        for name, title, desc, schema, ro, _ in OPERATIONS
    ]
    handlers = {name: fn for name, _, _, _, _, fn in OPERATIONS}

    async def on_list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
        return types.ListToolsResult(tools=tools)

    async def on_call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        try:
            request = getattr(ctx, "request", None)
            token = request.scope.get(SCOPE_TOKEN) if request is not None else None
            if not isinstance(token, str):
                raise NodeError("auth", "missing bearer token", 401)
            account_id, agent = authenticate(token)  # re-authenticated on every call
            fn = handlers.get(params.name)
            if fn is None:
                raise NodeError("invalid_request", f"unknown tool {params.name}")
            args = params.arguments or {}
            if not isinstance(args, dict):
                raise NodeError("invalid_request", "arguments must be an object")
            result = await anyio.to_thread.run_sync(lambda: fn(node, account_id, agent, args))
            return types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(result, indent=1, default=str))])
        except NodeError as e:
            return types.CallToolResult(
                is_error=True, content=[types.TextContent(type="text", text=json.dumps({"error": {"code": e.code, "message": e.message}}))]
            )
        except Exception:
            log.exception("tool %s failed", params.name)
            return types.CallToolResult(
                is_error=True, content=[types.TextContent(type="text", text='{"error":{"code":"internal","message":"internal error"}}')]
            )

    return Server("vowra", version=__version__, title="Vowra", instructions=INSTRUCTIONS, on_list_tools=on_list_tools, on_call_tool=on_call_tool)
