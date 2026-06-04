"""Compiles the WAHH supervisor graph for LangGraph Studio.

The graph flow is deterministic: an ``init`` node seeds ``PentestState``,
then phases 1..13 run in order, then the reporter finalises. Each phase
catches its own errors / HITL denials so the pipeline keeps advancing.

The graph is exported at module scope as ``app`` — that's what ``langgraph.json``
points to. Any user of ``langgraph dev`` will re-import this module on every
edit, so we keep all tool-loading lazy/idempotent.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from langchain_core.tools import BaseTool
from langgraph.graph import END, START, StateGraph

from .agents import STEPS
from .agents.reporter import reporter_node
from .config import settings
from .state import PHASE_NAMES, PHASE_ORDER, PentestState
from .tools.mcp_tools import aget_all_mcp_tools

log = logging.getLogger(__name__)


def _init_node(state: PentestState) -> dict[str, Any]:
    s = settings()
    out: dict[str, Any] = {}
    if not state.get("target"):
        out["target"] = s.target_url
    if not state.get("scope"):
        out["scope"] = list(s.scope_hosts)
    if "risk_budget" not in state:
        out["risk_budget"] = s.risk_budget
    if "risk_used" not in state:
        out["risk_used"] = 0
    if "findings" not in state:
        out["findings"] = {}
    if "phase_status" not in state:
        out["phase_status"] = {p: "pending" for p in PHASE_ORDER}
    if "notes" not in state:
        out["notes"] = {}
    return out


def _load_mcp_tools_blocking() -> list[BaseTool]:
    """Load MCP tools synchronously at graph-build time.

    We use ``asyncio.run`` because ``langgraph dev`` builds the graph in a
    normal (sync) context before the server event loop starts serving
    requests. Failures are logged but do not abort graph construction — the
    step agents simply won't see the MCP tools.
    """
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None
    if loop is not None and loop.is_running():
        # Already inside an event loop (e.g. module imported from an async
        # smoke test). Fall back to an empty toolset so we don't block.
        log.warning("MCP loader called inside running loop; returning []")
        return []
    try:
        tools_by_server = asyncio.run(aget_all_mcp_tools())
    except Exception as exc:  # noqa: BLE001
        log.warning("MCP load failed: %s — continuing with native tools only", exc)
        return []

    flat: list[BaseTool] = []
    for tlist in tools_by_server.values():
        flat.extend(tlist)
    log.info("Loaded %d MCP tool(s) total", len(flat))
    return flat


def build_graph() -> Any:
    mcp_tools = _load_mcp_tools_blocking()

    graph = StateGraph(PentestState)
    graph.add_node("init", _init_node)

    step_node_names: list[str] = []
    for mod in STEPS:
        node = mod.build(mcp_tools)
        node_name = f"step{mod.PHASE:02d}_{PHASE_NAMES[mod.PHASE].replace('-', '_')}"
        graph.add_node(node_name, node)
        step_node_names.append(node_name)

    graph.add_node("reporter", reporter_node)

    graph.add_edge(START, "init")
    prev = "init"
    for name in step_node_names:
        graph.add_edge(prev, name)
        prev = name
    graph.add_edge(prev, "reporter")
    graph.add_edge("reporter", END)

    # NOTE: ``langgraph dev`` injects its own persistent checkpointer at
    # graph-server level, so we compile WITHOUT an explicit checkpointer here
    # — passing one in this context raises ``CompiledGraph ... cannot be
    # combined with an api-level checkpointer``. For programmatic use outside
    # Studio, see ``build_graph_with_sqlite_saver`` below.
    return graph.compile()


def build_graph_with_sqlite_saver(db_path: str = "./pentest.db") -> Any:
    """Variant for scripts that drive the graph programmatically (not Studio)."""
    from langgraph.checkpoint.sqlite import SqliteSaver
    import sqlite3

    mcp_tools = _load_mcp_tools_blocking()
    graph = StateGraph(PentestState)
    graph.add_node("init", _init_node)
    prev = "init"
    for mod in STEPS:
        node = mod.build(mcp_tools)
        name = f"step{mod.PHASE:02d}_{PHASE_NAMES[mod.PHASE].replace('-', '_')}"
        graph.add_node(name, node)
        graph.add_edge(prev, name)
        prev = name
    graph.add_node("reporter", reporter_node)
    graph.add_edge(START, "init")
    graph.add_edge(prev, "reporter")
    graph.add_edge("reporter", END)

    conn = sqlite3.connect(db_path, check_same_thread=False)
    checkpointer = SqliteSaver(conn)
    return graph.compile(checkpointer=checkpointer)


app = build_graph()
