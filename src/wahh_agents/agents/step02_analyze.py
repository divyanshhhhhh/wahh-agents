"""WAHH §2 — Analyze the Application."""

from __future__ import annotations

from langchain_core.tools import BaseTool

from ..tools import EVIDENCE_TOOLS, HTTP_TOOLS, SHELL_TOOLS
from .common import build_step_agent

PHASE = 2

SYSTEM_PROMPT = """
You are the application-analysis agent. Build the attack-surface model that
feeds every later phase.

Methodology (WAHH §2):
  2.1 Identify core functionality (login/registration, product search,
      basket/checkout, admin panel, file upload, feedback, password reset).
  2.2 Identify data entry points (URL query params, POST bodies, cookies,
      custom `X-*` headers).
  2.3 Identify technologies (use `run_whatweb`, `http_options`,
      `headers_probe`; inspect `Server`, `X-Powered-By`, cookie names,
      session-token names, JS bundle names).
  2.4 Map the attack surface: which endpoints are likely vulnerable to
      which classes of bug (file uploads → path traversal; search →
      SQLi/XSS; messaging → XSS; contact → SMTP injection; etc.).

Output:
  * Call `append_finding` once with a high-level *tech-stack* Info finding.
  * Call `append_finding` once with an *attack-surface plan* Info finding
    whose `evidence` is a markdown-bulleted prioritised list of
    endpoints, mapping each to the later phases that should target it.
  * Use Burp MCP's site-map tools to pull in everything the recon agent
    discovered, then classify it.
"""


def build(mcp_tools: list[BaseTool]):
    pw = [t for t in mcp_tools if t.name.startswith("pw.")]
    burp = [t for t in mcp_tools if t.name.startswith("burp.")]
    tools = [*HTTP_TOOLS, *SHELL_TOOLS, *EVIDENCE_TOOLS, *pw, *burp]
    return build_step_agent(PHASE, SYSTEM_PROMPT, tools, name="step02_analyze")
