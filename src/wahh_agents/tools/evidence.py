"""Evidence recorder: append structured findings to markdown reports.

Every step-agent calls ``append_finding`` at least once; the resulting
``findings/NN-*.md`` files feed the Reporter node. We also expose
``dump_burp_history`` so agents can snapshot the relevant slice of Burp's HTTP
proxy history as raw evidence.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from langchain_core.tools import tool

from ..config import settings
from ..state import PHASE_NAMES

Severity = Literal["Critical", "High", "Medium", "Low", "Info"]


def _phase_file(phase: int) -> Path:
    s = settings()
    name = PHASE_NAMES.get(phase, f"phase{phase:02d}")
    return s.evidence_dir / f"{phase:02d}-{name}.md"


def _ensure_header(path: Path, phase: int) -> None:
    if path.exists():
        return
    name = PHASE_NAMES.get(phase, f"phase{phase:02d}")
    header = f"""# Phase {phase:02d} — {name}

Findings recorded by the LangGraph agent for WAHH §{phase} methodology.

"""
    path.write_text(header, encoding="utf-8")


@tool("append_finding")
def append_finding(
    phase: int,
    title: str,
    severity: Severity,
    endpoint: str = "",
    evidence: str = "",
    request: str = "",
    response: str = "",
    remediation: str = "",
    tags: list[str] | None = None,
) -> dict[str, Any]:
    """Record a single finding.

    Writes a structured block to ``findings/NN-<phase>.md`` AND returns a
    ``Finding`` dict that the agent should include in its final state update.
    """
    s = settings()
    s.evidence_dir.mkdir(parents=True, exist_ok=True)
    finding_id = f"F{phase:02d}-{uuid.uuid4().hex[:6]}"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    tags = tags or []

    path = _phase_file(phase)
    _ensure_header(path, phase)

    def _fenced(label: str, body: str) -> str:
        if not body:
            return ""
        body_trunc = body if len(body) < 4000 else body[:4000] + "\n... [truncated]"
        return f"\n**{label}:**\n\n```\n{body_trunc}\n```\n"

    block = f"""
---

### {finding_id} — {title}

- **Severity:** {severity}
- **Endpoint:** `{endpoint or "n/a"}`
- **Recorded:** {now}
- **Tags:** {", ".join(tags) if tags else "-"}

{evidence.strip()}
{_fenced("Request", request)}
{_fenced("Response", response)}
{"**Remediation:** " + remediation.strip() if remediation else ""}
"""
    with path.open("a", encoding="utf-8") as fh:
        fh.write(block)

    return {
        "id": finding_id,
        "phase": phase,
        "title": title,
        "severity": severity,
        "endpoint": endpoint,
        "evidence": evidence,
        "request": request[:4000],
        "response": response[:4000],
        "remediation": remediation,
        "tags": tags,
        "path": str(path),
    }


@tool("dump_burp_history")
async def dump_burp_history(phase: int, count: int = 500, offset: int = 0) -> dict[str, Any]:
    """Save ``count`` Burp proxy history entries (starting at ``offset``)
    to ``findings/burp-history-phaseNN.json``.

    Requires the Burp MCP to be loaded; falls back with an error dict if not.
    """
    from .mcp_tools import aget_all_mcp_tools

    s = settings()
    out_path = s.evidence_dir / f"burp-history-phase{phase:02d}.json"

    try:
        tools_by_server = await aget_all_mcp_tools()
        burp_tools = {t.name: t for t in tools_by_server.get("burp", [])}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"Burp MCP not loaded: {e}"}
    if not burp_tools:
        return {"ok": False, "error": "Burp MCP not configured (WAHH_SKIP_BURP_MCP=1)"}

    # Candidate tool names vary between Burp MCP versions.
    candidate_names = [
        "burp.get_proxy_http_history",
        "burp.proxy_http_history",
        "burp.get_proxy_history",
    ]
    tool_obj = next((burp_tools[n] for n in candidate_names if n in burp_tools), None)
    if tool_obj is None:
        return {
            "ok": False,
            "error": "No matching Burp MCP tool found for proxy history",
            "available": list(burp_tools.keys()),
        }
    try:
        res = await tool_obj.ainvoke({"count": count, "offset": offset})
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"Burp MCP call failed: {e}"}

    out_path.write_text(json.dumps(res, indent=2, default=str), encoding="utf-8")
    return {"ok": True, "path": str(out_path), "entries_hint": str(res)[:200]}


EVIDENCE_TOOLS = [append_finding, dump_burp_history]
