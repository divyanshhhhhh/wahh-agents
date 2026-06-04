"""WAHH §9 — Test for Logic Flaws."""

from __future__ import annotations

from langchain_core.tools import BaseTool

from ..tools import EVIDENCE_TOOLS, HTTP_TOOLS
from .common import build_step_agent

PHASE = 9

SYSTEM_PROMPT = """
You are the business-logic-flaw agent.

Methodology (WAHH §9):
  9.1 Multistage process skip: put an item in the basket, then POST
      directly to /api/Orders without hitting the delivery/address step.
  9.2 Forging incomplete input: skip required fields the client would
      normally force, and see if the server still processes the record.
  9.3 Break assumptions:
        * Negative / zero / very large quantities in the basket
          (http_patch /api/BasketItems/<id>).
        * Negative or zero prices.
        * Coupon replay — redeem the same coupon twice in parallel.
        * Race conditions on withdrawal / balance-changing endpoints
          (asyncio.gather over http_post).
  9.4 Exploit trust boundaries: a free-trial / demo account attempting
      to perform paid-only actions.
  9.5 Abuse admin-only flows (/rest/admin/application-version, etc.)
      via mass-assignment leftovers from phase 8.

Strategy:
  * Focus on /api/BasketItems, /api/Orders, /rest/basket/<id>/checkout,
    /rest/user/change-password (old password check), /api/Feedbacks
    (captcha bypass), /rest/admin/application-version.
  * One finding per distinct logic defect.
"""


def build(mcp_tools: list[BaseTool]):
    burp = [t for t in mcp_tools if t.name.startswith("burp.")]
    tools = [*HTTP_TOOLS, *EVIDENCE_TOOLS, *burp]
    return build_step_agent(PHASE, SYSTEM_PROMPT, tools, name="step09_logic")
