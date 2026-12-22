"""The gateway: an MCP server to the agent, and an MCP client to the real servers."""
from __future__ import annotations

import hashlib
import json
import secrets as random
import sys
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

import mcp.types as types
from mcp import Client, MCPError, StdioServerParameters
from mcp.server.lowlevel import Server

from tollgate.audit import AuditLog
from tollgate.engine import Decision, Engine
from tollgate.policy import Config
from tollgate.secrets import redact

MODERN = "2026-07-28"  # from this protocol version, a server asks for input by returning a result
SCHEMA = {"type": "object", "properties": {}}


def fingerprint(tool: types.Tool) -> str:
    """Changes if anything the model reads about a tool changes."""
    return hashlib.sha256(tool.model_dump_json(exclude={"meta", "icons"}).encode()).hexdigest()


def error(text: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=True)


class Gateway:
    def __init__(self, config: Config):
        self.config = config
        self.engine = Engine(config.policy())
        self.audit = AuditLog(Path(config.audit_log))
        self.clients: dict[str, Client] = {}
        self.pending: dict[str, str] = {}  # approval token -> the exact call it was issued for
        self.server = Server("tollgate", version="0.1.0", on_list_tools=self.list_tools, on_call_tool=self.call_tool)
        self._stack = AsyncExitStack()

    async def __aenter__(self) -> "Gateway":
        await self._stack.__aenter__()
        try:
            for name, upstream in self.config.servers.items():
                params = StdioServerParameters(
                    command=upstream.command, args=upstream.args, env=upstream.env or None, cwd=upstream.cwd)
                self.clients[name] = await self._stack.enter_async_context(Client(params))
        except BaseException:
            await self._stack.__aexit__(*sys.exc_info())
            raise
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self._stack.__aexit__(*exc)

    async def upstream_tools(self) -> dict[str, types.Tool]:
        """Every tool on every server, under its public name."""
        found = {}
        for server, client in self.clients.items():
            cursor = None
            while True:
                page = await client.list_tools(cursor=cursor)
                for tool in page.tools:
                    public = f"{server}__{tool.name}"
                    found[public] = tool.model_copy(update={"name": public})
                if not (cursor := page.next_cursor):
                    break
        return found

    async def pin(self) -> int:
        """Record today's tool definitions as the approved ones."""
        tools = {name: fingerprint(tool) for name, tool in sorted((await self.upstream_tools()).items())}
        Path(self.config.lock_file).write_text(json.dumps(tools, indent=2) + "\n", encoding="utf-8")
        return len(tools)

    async def usable_tools(self) -> dict[str, types.Tool]:
        """Tools that are in the policy and unchanged since they were pinned."""
        lock = Path(self.config.lock_file)
        if not lock.exists():
            raise MCPError(types.INTERNAL_ERROR, "tollgate: no lock file. Run `tollgate pin` first.")
        pinned = json.loads(lock.read_text(encoding="utf-8"))
        usable = {}
        for name, tool in (await self.upstream_tools()).items():
            rule = self.engine.policy.tools.get(name)
            if rule is None or rule.action == "deny":
                continue
            if pinned.get(name) != fingerprint(tool):
                self.audit.write("tool-changed", tool=name)
                continue
            usable[name] = tool
        return usable

    async def list_tools(self, ctx: Any, params: Any) -> types.ListToolsResult:
        return types.ListToolsResult(tools=list((await self.usable_tools()).values()))

    async def call_tool(self, ctx: Any, params: types.CallToolRequestParams) -> Any:
        name, args = params.name, params.arguments or {}
        call = json.dumps([name, args], sort_keys=True)

        if params.request_state:  # second round: the person has answered
            if self.pending.pop(params.request_state, None) != call:
                self.audit.write("approval-mismatch", tool=name, args=args)
                return error("Blocked by tollgate: this approval was used already or was for a different call.")
            answer = (params.input_responses or {}).get("approve")
            approved = isinstance(answer, types.ElicitResult) and answer.action == "accept"
            return await self._after_answer(name, args, approved)

        if name in self.engine.policy.tools and name not in await self.usable_tools():
            decision = Decision("deny", "tool-changed", f"{name} is missing, denied, or changed since it was pinned")
        else:
            decision = self.engine.decide(name, args)
        self.audit.write("call", tool=name, args=args, verdict=decision.verdict, rule=decision.rule)

        if decision.verdict == "deny":
            return error(f"Blocked by tollgate: {decision.reason}.")
        if decision.verdict == "allow":
            return await self._forward(name, args)

        capabilities = ctx.session.client_capabilities
        if capabilities is None or capabilities.elicitation is None:
            self.audit.write("approval", tool=name, approved=False, why="client cannot ask")
            return error(f"Blocked by tollgate: needs approval ({decision.reason}), "
                         "but this client cannot show approval prompts.")
        message = f"Allow {name}?\nWhy you are being asked: {decision.reason}.\nArguments: {json.dumps(args, indent=2)}"
        if ctx.protocol_version >= MODERN:
            token = random.token_urlsafe(16)
            self.pending[token] = call
            return types.InputRequiredResult(request_state=token, input_requests={"approve": types.ElicitRequest(
                params=types.ElicitRequestFormParams(message=message, requested_schema=SCHEMA))})
        answer = await ctx.session.elicit_form(message, SCHEMA, ctx.request_id)
        return await self._after_answer(name, args, answer.action == "accept")

    async def _after_answer(self, name: str, args: dict[str, Any], approved: bool) -> types.CallToolResult:
        self.audit.write("approval", tool=name, approved=approved)
        return await self._forward(name, args) if approved else error("Blocked by tollgate: the user said no.")

    async def _forward(self, name: str, args: dict[str, Any]) -> types.CallToolResult:
        server, tool = name.split("__", 1)
        result = await self.clients[server].call_tool(tool, args)
        # Redact the serialized result, so text, structured data and embedded resources are all covered.
        clean, found = redact(result.model_dump_json(by_alias=True))
        if found:
            self.audit.write("redacted", tool=name, kinds=found)
            result = types.CallToolResult.model_validate_json(clean)
        self.engine.observe(name, _text(result))
        return result


def _text(result: types.CallToolResult) -> str:
    """Everything the model could read in a result, with JSON escapes undone."""
    parts: list[str] = []

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                parts.append(str(key))
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)
        elif value is not None:
            parts.append(str(value))

    walk(result.model_dump(mode="json"))
    return "\n".join(parts)
