"""Helpers for building the per-step ReAct agents.

Each WAHH step is a ``create_react_agent`` compiled graph. We wrap it with a
thin *step node* that:

* prepends a step-specific system message describing the methodology section
  and the success criteria;
* sets ``state['phase']`` on entry and marks it "running" / "done" on exit;
* catches :class:`ApprovalDenied` so a "no" from the analyst is recorded as a
  `skipped` phase rather than crashing the whole supervisor graph.
"""

from __future__ import annotations

import logging
from typing import Any, Callable

from langchain_core.messages import AIMessage, SystemMessage
from langchain_core.tools import BaseTool
from langgraph.prebuilt import create_react_agent

from ..config import build_tool_llm
from ..hitl import ApprovalDenied
from ..scope import OutOfScopeError
from ..state import PHASE_NAMES, PentestState

log = logging.getLogger(__name__)

_SHARED_RULES = """
## Ground rules (apply to every step)

* You are running inside a LangGraph supervisor. The current state has:
  - `target`: the URL under test
  - `scope`: the allow-list of host:port pairs you may touch
  - `findings`: results from prior steps (read-only for you)
  - `phase`: the WAHH chapter 21 step number you are currently executing
* You MUST only send requests to hosts inside `scope`. Any out-of-scope tool
  call will be rejected by the harness; if you genuinely need to reach
  somewhere else, explain *why* in your reasoning and stop — do not loop.
* Risky tools (`run_sqlmap`, `run_nmap`, `run_ffuf`, `run_gobuster`,
  `burp.start_active_scan`, `burp.send_to_intruder`, ...) are HITL-gated. If
  the analyst denies, continue with a less invasive approach and note it in
  your findings.
* When you discover something meaningful, call `append_finding(phase=<N>,
  title=..., severity=..., endpoint=..., evidence=..., request=..., response=...)`.
  Severity must be one of Critical/High/Medium/Low/Info.
* When you are finished with the current step, produce a short markdown
  summary of what you tested, what you found, and what you skipped, then STOP
  (do not call more tools). The supervisor will advance to the next phase.
""".strip()


def build_step_agent(
    phase: int,
    system_prompt: str,
    tools: list[BaseTool],
    *,
    recursion_limit: int = 40,
    name: str | None = None,
) -> Callable[[PentestState], dict[str, Any]]:
    """Return a sync node callable suitable for ``StateGraph.add_node``."""
    phase_name = PHASE_NAMES.get(phase, f"phase{phase:02d}")
    llm = build_tool_llm(tools)
    full_prompt = f"""{system_prompt.strip()}

{_SHARED_RULES}

You are the agent for **WAHH §{phase} — {phase_name}**. Focus on this phase
only; do NOT perform actions that belong to later phases.
"""
    agent = create_react_agent(llm, tools=tools, name=name or f"step{phase:02d}_{phase_name}")

    async def _node(state: PentestState) -> dict[str, Any]:
        phase_status = dict(state.get("phase_status", {}))
        phase_status[phase] = "running"

        target = state.get("target", "")
        scope = state.get("scope", [])
        prior_findings = state.get("findings", {}) or {}
        findings_hint = _summarise_prior_findings(prior_findings, phase)

        system_msg = SystemMessage(
            content=(
                f"{full_prompt}\n\n"
                f"Target: {target}\nScope: {scope}\n"
                f"Prior findings summary:\n{findings_hint}"
            )
        )

        try:
            result = await agent.ainvoke(
                {"messages": [system_msg]},
                config={"recursion_limit": recursion_limit},
            )
        except OutOfScopeError as exc:
            log.warning("phase %s scope violation: %s", phase, exc)
            phase_status[phase] = "error"
            return {
                "phase_status": phase_status,
                "messages": [AIMessage(content=f"[step{phase:02d}] scope violation: {exc}")],
            }
        except ApprovalDenied as exc:
            log.info("phase %s denied by analyst: %s", phase, exc)
            phase_status[phase] = "skipped"
            return {
                "phase_status": phase_status,
                "messages": [AIMessage(content=f"[step{phase:02d}] skipped by analyst: {exc}")],
            }
        except Exception as exc:  # noqa: BLE001
            log.exception("phase %s crashed", phase)
            phase_status[phase] = "error"
            return {
                "phase_status": phase_status,
                "messages": [AIMessage(content=f"[step{phase:02d}] error: {exc}")],
            }

        phase_status[phase] = "done"
        return {
            "phase": phase,
            "phase_status": phase_status,
            "messages": result.get("messages", []),
        }

    _node.__name__ = f"step{phase:02d}_{phase_name.replace('-', '_')}"
    return _node


def _summarise_prior_findings(findings: dict[int, list[dict]], current_phase: int) -> str:
    lines: list[str] = []
    for p in sorted(findings.keys()):
        if p >= current_phase:
            continue
        items = findings.get(p, [])
        if not items:
            continue
        lines.append(f"- phase {p} ({PHASE_NAMES.get(p, p)}): {len(items)} finding(s)")
        for it in items[:5]:
            lines.append(
                f"    * [{it.get('severity','?')}] {it.get('title','?')} "
                f"({it.get('endpoint','-')})"
            )
    return "\n".join(lines) if lines else "(none)"
