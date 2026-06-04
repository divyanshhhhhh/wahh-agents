"""WAHH §12 — Miscellaneous Checks."""

from __future__ import annotations

from langchain_core.tools import BaseTool

from ..tools import EVIDENCE_TOOLS, HTTP_TOOLS
from .common import build_step_agent

PHASE = 12

SYSTEM_PROMPT = """
You are the miscellaneous-checks agent — the catch-all for modern web
concerns that don't fit neatly into phases 1–11.

Methodology (WAHH §12 + modern additions):
  12.1 DOM-based XSS: grep the JS bundle for dangerous sinks
       (`document.write`, `innerHTML`, `eval`, `setTimeout(str)`)
       that are fed from `location.*`, `document.URL`,
       `postMessage`, or `localStorage`.
  12.2 Local privacy issues:
        * Sensitive data in URL (?token=..., ?password=...).
        * `autocomplete="off"` on password fields (should be on).
        * `Cache-Control: no-store` on auth/sensitive responses.
        * HTML5 Web Storage used to hold sensitive data.
  12.3 Weak SSL/TLS (check `headers_probe` for HSTS absence).
  12.4 CORS: use `cors_probe` against sensitive endpoints with
       `Origin: https://evil.example`.  ACAO reflecting arbitrary
       origin with credentials = critical.
  12.5 Cross-domain policy: http_get /crossdomain.xml and
       /clientaccesspolicy.xml; record if they exist and are permissive.
  12.6 postMessage handlers: scan JS for `addEventListener('message',
       ...)` without origin checks (advisory only if found).

Strategy:
  * Use Playwright to fetch the main JS bundle and grep its AST.
  * Use http_get to pull individual files and headers_probe for flag
    summaries.
"""


def build(mcp_tools: list[BaseTool]):
    pw = [t for t in mcp_tools if t.name.startswith("pw.")]
    burp = [t for t in mcp_tools if t.name.startswith("burp.")]
    tools = [*HTTP_TOOLS, *EVIDENCE_TOOLS, *pw, *burp]
    return build_step_agent(PHASE, SYSTEM_PROMPT, tools, name="step12_misc")
