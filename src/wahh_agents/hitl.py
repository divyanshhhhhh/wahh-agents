"""Human-in-the-loop primitives.

Risky tools call :func:`require_approval` before actually executing. Under the
hood this uses LangGraph's :func:`langgraph.types.interrupt`, which pauses the
graph and surfaces a modal in LangGraph Studio; the analyst then returns a
resume payload (``{"approved": true/false, "reason": "..."}``).

Outside of a running LangGraph thread (e.g. during unit tests or a plain Python
import) the interrupt mechanism is not available, so we fall back to env-var
``WAHH_AUTO_APPROVE=1`` permitting the call, or otherwise raising.
"""

from __future__ import annotations

import os
from dataclasses import asdict, dataclass
from typing import Any, Literal

from langgraph.types import interrupt

RiskLevel = Literal["low", "medium", "high", "critical"]


class ApprovalDenied(RuntimeError):
    """Raised when the analyst denies a human-in-the-loop approval request."""


@dataclass
class ApprovalRequest:
    type: str
    tool: str
    risk: RiskLevel
    summary: str
    arguments: dict[str, Any]
    cost_hint: str = ""


def require_approval(
    tool: str,
    risk: RiskLevel,
    summary: str,
    arguments: dict[str, Any] | None = None,
    cost_hint: str = "",
) -> dict[str, Any]:
    """Pause the graph and ask the analyst to approve a risky action.

    Returns the resume payload (dict). Raises :class:`ApprovalDenied` if the
    analyst rejects the action.
    """
    req = ApprovalRequest(
        type="approval_request",
        tool=tool,
        risk=risk,
        summary=summary,
        arguments=dict(arguments or {}),
        cost_hint=cost_hint,
    )
    payload: Any
    try:
        payload = interrupt(asdict(req))
    except Exception:
        if os.environ.get("WAHH_AUTO_APPROVE", "").lower() in {"1", "true", "yes"}:
            return {"approved": True, "reason": "auto-approved via WAHH_AUTO_APPROVE"}
        raise ApprovalDenied(
            f"HITL unavailable and WAHH_AUTO_APPROVE is not set; refusing '{tool}'"
        )

    approved: bool
    reason: str
    if isinstance(payload, dict):
        approved = bool(payload.get("approved", False))
        reason = str(payload.get("reason", ""))
    elif isinstance(payload, bool):
        approved, reason = payload, ""
    elif isinstance(payload, str):
        approved = payload.strip().lower() in {"y", "yes", "approve", "approved", "ok"}
        reason = payload
    else:
        approved, reason = False, f"unrecognised resume payload: {payload!r}"

    if not approved:
        raise ApprovalDenied(f"{tool} denied by analyst: {reason}")
    return {"approved": True, "reason": reason, "raw": payload}


def request_scope_extension(host: str, rationale: str) -> dict[str, Any]:
    """Ask the analyst to temporarily permit an out-of-scope host."""
    return require_approval(
        tool="scope_extension",
        risk="high",
        summary=f"Extend scope to include {host}",
        arguments={"host": host, "rationale": rationale},
    )
