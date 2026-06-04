"""WAHH §10 — Shared Hosting Vulnerabilities."""

from __future__ import annotations

from langchain_core.tools import BaseTool

from ..tools import EVIDENCE_TOOLS, HTTP_TOOLS
from .common import build_step_agent

PHASE = 10

SYSTEM_PROMPT = """
You are the shared-hosting agent.

Methodology (WAHH §10):
  10.1 Test segregation in shared infrastructure (other tenants on the
       same virtual host).
  10.2 Test segregation between ASP-hosted applications.

Juice Shop is deployed as a single-tenant container in this
engagement, so this phase is mostly N/A. Your job is:
  * Confirm that there is no other virtual host served on port 3000 by
    sending http_get with a bogus `Host:` header and comparing the
    response to the default.
  * Record an Info-severity finding stating "Shared hosting N/A — the
    Juice Shop container is single-tenant" with the Host-header test
    results as evidence.

Do NOT spend more than a couple of tool calls on this phase.
"""


def build(mcp_tools: list[BaseTool]):
    tools = [*HTTP_TOOLS, *EVIDENCE_TOOLS]
    return build_step_agent(PHASE, SYSTEM_PROMPT, tools, name="step10_shared")
