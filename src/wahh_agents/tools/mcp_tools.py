"""Bridge Burp Suite MCP + Playwright MCP into scope-guarded LangChain tools.

The Playwright MCP is launched as a local subprocess (``npx @playwright/mcp``)
via stdio transport so we do not depend on a long-lived external service. The
Burp MCP is assumed to already be listening on SSE at ``BURP_MCP_URL`` inside a
running Burp Suite Pro instance.

Every tool returned from the MCP servers is wrapped with a
:class:`_ScopedTool` that enforces the scope guard and risk-budget HITL gate
*before* forwarding the call. Tool names are prefixed (``burp.`` / ``pw.``) so
system prompts can distinguish their providers.
"""

from __future__ import annotations

import asyncio
import logging
import shlex
from typing import Any

from langchain_core.tools import BaseTool
from langchain_mcp_adapters.client import MultiServerMCPClient

from ..config import settings
from ..hitl import require_approval
from ..scope import OutOfScopeError, enforce_scope

log = logging.getLogger(__name__)

# Tool names classified by risk. Anything not listed defaults to "low".
_HIGH_RISK_BURP = {
    "send_to_intruder",
    "start_active_scan",
    "start_scan",
    "active_scan",
    "scan",
    "intruder",
}
_MEDIUM_RISK_BURP = {
    "send_to_repeater",
    "send_request",
    "send_http_request",
}
_HIGH_RISK_PW = {"evaluate", "browser_evaluate"}

_CLIENT: MultiServerMCPClient | None = None
_TOOLS_CACHE: dict[str, list[BaseTool]] | None = None


def _build_connections() -> dict[str, dict[str, Any]]:
    s = settings()
    conns: dict[str, dict[str, Any]] = {}

    if not s.skip_burp_mcp:
        conns["burp"] = {
            "transport": "sse",
            "url": s.burp_mcp_url,
            "timeout": 30.0,
            "sse_read_timeout": 900.0,
        }

    if not s.skip_playwright_mcp:
        cmd_parts = shlex.split(s.playwright_mcp_cmd)
        if cmd_parts:
            conns["playwright"] = {
                "transport": "stdio",
                "command": cmd_parts[0],
                "args": cmd_parts[1:],
            }
    return conns


class _ScopedTool(BaseTool):
    """Wraps an MCP tool so every invocation is scope-guarded + risk-gated.

    We deliberately do NOT declare ``inner_tool`` as a Pydantic field; storing
    it via ``object.__setattr__`` keeps LangChain's ``get_all_basemodel_
    annotations`` walker from recursing into ``Any`` when it serialises the
    tool to an OpenAI function spec during ``bind_tools``. The wrapper also
    bypasses LangChain's input parser (which assumes ``args_schema`` is a
    Pydantic class) since MCP tools ship raw JSON-schema dicts.
    """

    provider: str = ""
    risk: str = "low"

    # Allow ``object.__setattr__`` to stash non-field attributes.
    model_config = {"arbitrary_types_allowed": True, "extra": "allow"}

    @classmethod
    def wrap(
        cls,
        inner_tool: BaseTool,
        *,
        name: str,
        description: str,
        provider: str,
        risk: str = "low",
    ) -> "_ScopedTool":
        obj = cls(
            name=name,
            description=description,
            args_schema=inner_tool.args_schema,
            provider=provider,
            risk=risk,
        )
        # Attach the underlying tool via __dict__ so Pydantic does not try to
        # introspect it as a field (which triggers a recursion bug inside
        # ``langchain_core.tools.base.get_all_basemodel_annotations``).
        object.__setattr__(obj, "_inner_tool", inner_tool)
        return obj

    @property
    def inner_tool(self) -> BaseTool:
        return self._inner_tool  # type: ignore[attr-defined]

    def _coerce_input(self, args: tuple, kwargs: dict) -> dict:
        if kwargs:
            return dict(kwargs)
        if args:
            first = args[0]
            if isinstance(first, dict):
                return first
        return {}

    def _guard(self, payload: dict[str, Any]) -> None:
        try:
            enforce_scope((), payload)
        except OutOfScopeError as exc:
            raise OutOfScopeError(
                f"[{self.name}] {exc}. Use a URL inside `scope` or call "
                "request_scope_extension() for human approval."
            )
        if self.risk in {"high", "critical"}:
            require_approval(
                tool=self.name,
                risk=self.risk,  # type: ignore[arg-type]
                summary=f"{self.name}() via {self.provider} MCP",
                arguments=payload,
            )

    def invoke(self, input, config=None, **kwargs):  # noqa: A002 (LangChain API)
        payload = input if isinstance(input, dict) else self._coerce_input((input,), kwargs)
        self._guard(payload)
        return self.inner_tool.invoke(payload, config=config)

    async def ainvoke(self, input, config=None, **kwargs):  # noqa: A002
        payload = input if isinstance(input, dict) else self._coerce_input((input,), kwargs)
        self._guard(payload)
        return await self.inner_tool.ainvoke(payload, config=config)

    def _run(self, *args, **kwargs):
        payload = self._coerce_input(args, kwargs)
        self._guard(payload)
        return self.inner_tool.invoke(payload)

    async def _arun(self, *args, **kwargs):
        payload = self._coerce_input(args, kwargs)
        self._guard(payload)
        return await self.inner_tool.ainvoke(payload)


def _classify(provider: str, bare_name: str) -> str:
    n = bare_name.lower()
    if provider == "burp":
        if any(k in n for k in _HIGH_RISK_BURP):
            return "high"
        if any(k in n for k in _MEDIUM_RISK_BURP):
            return "medium"
        return "low"
    if provider == "playwright":
        if any(k == n or k in n for k in _HIGH_RISK_PW):
            return "medium"
        return "low"
    return "low"


def _wrap(provider: str, tool: BaseTool) -> _ScopedTool:
    bare = tool.name
    risk = _classify(provider, bare)
    new_name = f"{provider[:4] if provider == 'playwright' else provider}.{bare}"
    # Normalise to the "pw." / "burp." aliases the system prompts use.
    if provider == "playwright":
        new_name = f"pw.{bare}"
    elif provider == "burp":
        new_name = f"burp.{bare}"

    wrapped = _ScopedTool.wrap(
        tool,
        name=new_name,
        description=(tool.description or "") + f"\n\n[MCP via {provider}, risk={risk}]",
        provider=provider,
        risk=risk,
    )
    return wrapped


async def _load_all() -> dict[str, list[BaseTool]]:
    global _CLIENT
    connections = _build_connections()
    result: dict[str, list[BaseTool]] = {"burp": [], "playwright": []}
    if not connections:
        log.warning("No MCP connections configured; returning empty tool set.")
        return result

    _CLIENT = MultiServerMCPClient(connections)
    for server_name in connections.keys():
        try:
            tools = await _CLIENT.get_tools(server_name=server_name)
        except Exception as exc:  # noqa: BLE001
            log.warning("Failed to load MCP tools from %s: %s", server_name, exc)
            continue
        result[server_name] = [_wrap(server_name, t) for t in tools]
        log.info("Loaded %d tools from %s MCP", len(result[server_name]), server_name)
    return result


def _ensure_loaded() -> dict[str, list[BaseTool]]:
    global _TOOLS_CACHE
    if _TOOLS_CACHE is not None:
        return _TOOLS_CACHE

    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop is not None and loop.is_running():
        # Called from inside an async context (e.g. graph build while a dev
        # server is running). Defer: consumers should call async path.
        raise RuntimeError(
            "mcp_tools._ensure_loaded called from inside a running event loop; "
            "use `await aget_all_mcp_tools()` instead."
        )
    _TOOLS_CACHE = asyncio.run(_load_all())
    return _TOOLS_CACHE


async def aget_all_mcp_tools() -> dict[str, list[BaseTool]]:
    global _TOOLS_CACHE
    if _TOOLS_CACHE is None:
        _TOOLS_CACHE = await _load_all()
    return _TOOLS_CACHE


def get_burp_tools() -> list[BaseTool]:
    return list(_ensure_loaded().get("burp", []))


def get_playwright_tools() -> list[BaseTool]:
    return list(_ensure_loaded().get("playwright", []))


def get_all_mcp_tools() -> list[BaseTool]:
    cache = _ensure_loaded()
    return [*cache.get("burp", []), *cache.get("playwright", [])]


def get_tools_by_prefix(*prefixes: str) -> list[BaseTool]:
    """Filter the loaded MCP tools by ``burp.``/``pw.`` (and native) prefixes."""
    cache = _ensure_loaded()
    flat: list[BaseTool] = [*cache.get("burp", []), *cache.get("playwright", [])]
    if not prefixes:
        return flat
    return [t for t in flat if any(t.name.startswith(p) for p in prefixes)]
