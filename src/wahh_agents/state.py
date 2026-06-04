"""Shared LangGraph state for the WAHH pentest pipeline.

``PentestState`` flows through every subgraph. We rely on LangGraph's
``add_messages`` reducer for the chat log; everything else uses simple
replacement reducers — the agent writes the latest value and we trust it.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal, TypedDict

from langgraph.graph.message import add_messages

Severity = Literal["Critical", "High", "Medium", "Low", "Info"]


class Finding(TypedDict, total=False):
    id: str
    phase: int
    title: str
    severity: Severity
    endpoint: str
    evidence: str
    request: str
    response: str
    remediation: str
    tags: list[str]


PHASE_NAMES: dict[int, str] = {
    1: "recon",
    2: "analyze",
    3: "client-controls",
    4: "authentication",
    5: "session",
    6: "access-control",
    7: "input-vulns",
    8: "function-vulns",
    9: "logic-flaws",
    10: "shared-hosting",
    11: "app-server",
    12: "misc",
    13: "info-leakage",
}

PHASE_ORDER: list[int] = list(range(1, 14))


def _merge_findings(
    left: dict[int, list[Finding]] | None,
    right: dict[int, list[Finding]] | None,
) -> dict[int, list[Finding]]:
    """Merge per-phase finding buckets, appending rather than replacing."""
    out: dict[int, list[Finding]] = dict(left or {})
    for phase, items in (right or {}).items():
        out.setdefault(phase, [])
        out[phase] = [*out[phase], *items]
    return out


def _merge_approvals(
    left: list[dict[str, Any]] | None,
    right: list[dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    return [*(left or []), *(right or [])]


class PentestState(TypedDict, total=False):
    messages: Annotated[list, add_messages]

    target: str
    scope: list[str]
    phase: int
    phase_status: dict[int, Literal["pending", "running", "done", "skipped", "error"]]

    findings: Annotated[dict[int, list[Finding]], _merge_findings]
    evidence_paths: list[str]
    approvals: Annotated[list[dict[str, Any]], _merge_approvals]

    risk_budget: int
    risk_used: int

    notes: dict[str, Any]
