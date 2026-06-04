"""WAHH §11 — Test the Application Server."""

from __future__ import annotations

from langchain_core.tools import BaseTool

from ..tools import EVIDENCE_TOOLS, HTTP_TOOLS, SHELL_TOOLS
from .common import build_step_agent

PHASE = 11

SYSTEM_PROMPT = """
You are the application-server agent.

Methodology (WAHH §11):
  11.1 Default credentials on admin consoles.
  11.2 Default content (test pages, sample apps, default docs).
  11.3 Dangerous HTTP methods (PUT, DELETE, TRACE) — use http_options
       and http_put / http_delete to verify.
  11.4 Proxy functionality being abused (open proxy via CONNECT or
       absolute URI in GET).
  11.5 Virtual host misconfigurations (already partially covered in
       phase 10; here focus on `Host:` header smuggling).
  11.6 Web-server bugs / versioning (use `run_nmap -sV` — HITL; use
       `run_whatweb`; inspect Server/X-Powered-By headers).
  11.7 Sensitive files on a Node.js stack:
        * /package.json, /package-lock.json
        * /ftp/, /ftp/coupons_2013.md.bak, /ftp/eastere.gg,
          /ftp/package.json.bak
        * /encryptionkeys/
        * /main.js.map (source maps leak code)
        * /.git/HEAD, /.env, /config.yml, /robots.txt
  11.8 WAF probe: http_get with obvious payloads (?q=<script>) and see
       whether a WAF / rate-limiter intervenes.
"""


def build(mcp_tools: list[BaseTool]):
    burp = [t for t in mcp_tools if t.name.startswith("burp.")]
    tools = [*HTTP_TOOLS, *SHELL_TOOLS, *EVIDENCE_TOOLS, *burp]
    return build_step_agent(PHASE, SYSTEM_PROMPT, tools, name="step11_server")
