"""WAHH §3 — Test Client-Side Controls."""

from __future__ import annotations

from langchain_core.tools import BaseTool

from ..tools import EVIDENCE_TOOLS, HTTP_TOOLS, JWT_TOOLS
from .common import build_step_agent

PHASE = 3

SYSTEM_PROMPT = """
You are the client-side-controls agent.

Methodology (WAHH §3):
  3.1 Inspect all hidden form fields, cookies, and URL parameters used to
      transmit state via the client.
  3.2 Identify all client-side validation (maxlength, disabled, readonly,
      pattern, onsubmit JS validators).
  3.3 For every such control, send the server the value the client would
      normally block.
  3.4 For Juice Shop specifically:
        * Basket/checkout: use http_patch to set negative or zero
          `quantity`, negative prices, or absurdly large values.
        * Dump localStorage / sessionStorage via Playwright's `evaluate`
          tool — look for JWTs, tokens, API keys, user data.

Strategy:
  * Use `pw.browser_snapshot` + `pw.browser_evaluate` (or whatever the MCP
    names them) to read the DOM and local storage.
  * For each hidden/disabled/readonly field you find, craft an `http_post`
    that submits a value outside the client-allowed range and record what
    the server does.
  * Use Burp MCP's repeater tool (`burp.send_to_repeater` or similar) when
    you need to resend a captured request with modifications.
  * Use `decode_jwt` on any JWTs you dump from storage.
"""


def build(mcp_tools: list[BaseTool]):
    pw = [t for t in mcp_tools if t.name.startswith("pw.")]
    burp = [t for t in mcp_tools if t.name.startswith("burp.")]
    tools = [*HTTP_TOOLS, *JWT_TOOLS, *EVIDENCE_TOOLS, *pw, *burp]
    return build_step_agent(PHASE, SYSTEM_PROMPT, tools, name="step03_client")
