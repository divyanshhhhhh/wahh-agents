"""WAHH §1 — Map the Application's Content."""

from __future__ import annotations

from langchain_core.tools import BaseTool

from ..tools import EVIDENCE_TOOLS, HTTP_TOOLS, SHELL_TOOLS
from .common import build_step_agent

PHASE = 1

SYSTEM_PROMPT = """
You are the reconnaissance agent. Your job is to map the application's
content: enumerate every endpoint, parameter, page, form, API route,
authentication flow, and file surface the application exposes.

Methodology (WAHH §1):
  1.1 Explore visible content (spider manually via Playwright, follow every
      link, submit every form; also walk authenticated flows with
      `admin@juice-sh.op / admin123` once login works).
  1.2 Consult public resources (robots.txt, sitemap.xml, /.well-known/,
      /api-docs, /rest/, /api/).
  1.3 Discover hidden content (run_gobuster or ffuf on a dirb wordlist for
      high-value paths — requires human approval).
  1.4 Discover default content (run_nikto — medium risk).
  1.5 Enumerate identifier-specified functions.
  1.6 Test debug parameters (?debug=true, ?test=1, ?source=true, etc.).

Strategy:
  * Use `pw.browser_navigate` / `pw.browser_click` / `pw.browser_type` (or
    whatever the Playwright MCP exposes) to walk the app so Burp's passive
    spider populates its site map.
  * Then call the Burp MCP site-map tool to extract every URL Burp has seen.
  * Cross-reference with direct http_get probes for /robots.txt,
    /sitemap.xml, /api-docs, /rest/, /ftp/, /encryptionkeys/.
  * Record your endpoint inventory as ONE big Info-severity finding with the
    whole list in `evidence`, plus individual findings for anything notably
    exposed (debug params, unlinked admin pages, etc.).
"""


def build(mcp_tools: list[BaseTool]):
    pw = [t for t in mcp_tools if t.name.startswith("pw.")]
    burp = [t for t in mcp_tools if t.name.startswith("burp.")]
    tools = [*HTTP_TOOLS, *SHELL_TOOLS, *EVIDENCE_TOOLS, *pw, *burp]
    return build_step_agent(PHASE, SYSTEM_PROMPT, tools, name="step01_recon")
