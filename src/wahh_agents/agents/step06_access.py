"""WAHH §6 — Test Access Controls."""

from __future__ import annotations

from langchain_core.tools import BaseTool

from ..tools import EVIDENCE_TOOLS, HTTP_TOOLS, JWT_TOOLS
from .common import build_step_agent

PHASE = 6

SYSTEM_PROMPT = """
You are the access-control-testing agent.

Methodology (WAHH §6):
  6.1 Vertical privilege escalation (a low-privileged user accessing
      admin-only endpoints).
  6.2 Horizontal privilege escalation (user A accessing user B's data by
      incrementing IDs).
  6.3 Insecure direct object references (IDOR) in /api/Orders/<id>,
      /rest/basket/<id>, /api/Users/<id>, /api/BasketItems/<id>.
  6.4 Referer-based access control (add/remove `Referer` header and see
      if admin endpoints still succeed).
  6.5 HTTP method confusion: try PUT / DELETE / OPTIONS on endpoints
      that normally accept only GET/POST.

Strategy:
  * Re-use the endpoint inventory from phase 1 and the JWT analysis
    from phase 4 (customer token + admin token).
  * For each admin endpoint (/rest/admin/application-configuration,
    /api/Users/, /api/Complaints/), send an http_get with the customer
    JWT and record the status code.
  * For IDOR, enumerate orders / baskets / users by ID.
  * Use `burp.send_to_repeater` (MCP) when you want to replay a
    captured request with header modifications.
  * Each unique defect gets its own `append_finding`.
"""


def build(mcp_tools: list[BaseTool]):
    burp = [t for t in mcp_tools if t.name.startswith("burp.")]
    tools = [*HTTP_TOOLS, *JWT_TOOLS, *EVIDENCE_TOOLS, *burp]
    return build_step_agent(PHASE, SYSTEM_PROMPT, tools, name="step06_access")
