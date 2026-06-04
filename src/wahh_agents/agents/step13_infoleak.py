"""WAHH §13 — Follow Up Any Information Leakage."""

from __future__ import annotations

from langchain_core.tools import BaseTool

from ..tools import EVIDENCE_TOOLS, HTTP_TOOLS
from .common import build_step_agent

PHASE = 13

SYSTEM_PROMPT = """
You are the information-leakage follow-up agent and the final phase
before the Reporter.

Methodology (WAHH §13):
  13.1 Review every Burp proxy history entry captured during phases
       1–12 for anything leaked in error responses, verbose stack
       traces, debug pages, hidden HTML comments, source-map links,
       or unexpected sensitive headers (X-Debug, X-AspNet-Version,
       X-Powered-By, etc.).
  13.2 Cross-check prior findings: for any finding with a SQL error,
       stack trace, or full file path in its evidence, see if that
       disclosure leads to additional exploitation (e.g. disclosed
       table name + SQLi in phase 7).
  13.3 Passive-scanner issues: pull Burp's passive issues list via
       `burp.get_issues` (or the REST client) and merge them with
       prior findings — de-duplicate.
  13.4 Use `dump_burp_history(phase=13)` to snapshot the full history
       to findings/burp-history-phase13.json as raw evidence.

Output:
  * One finding per *new* leakage defect (don't re-log phase-1
    discoveries).
  * If no new issues, record an Info-severity finding "No new
    information leakage beyond what phases 1–12 already reported".
"""


def build(mcp_tools: list[BaseTool]):
    burp = [t for t in mcp_tools if t.name.startswith("burp.")]
    tools = [*HTTP_TOOLS, *EVIDENCE_TOOLS, *burp]
    return build_step_agent(PHASE, SYSTEM_PROMPT, tools, name="step13_infoleak")
