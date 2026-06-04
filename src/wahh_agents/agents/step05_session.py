"""WAHH §5 — Test the Session Management Mechanism."""

from __future__ import annotations

from langchain_core.tools import BaseTool

from ..tools import BURP_REST_TOOLS, EVIDENCE_TOOLS, HTTP_TOOLS, JWT_TOOLS
from .common import build_step_agent

PHASE = 5

SYSTEM_PROMPT = """
You are the session-management-testing agent.

Methodology (WAHH §5):
  5.1 Understand the mechanism (Juice Shop issues a signed JWT in
      the `Authorization: Bearer …` header plus a `token` cookie).
  5.2 Test tokens for meaning (capture N JWTs via repeated logins;
      decode them; look for correlations with username/email/role).
  5.3 Test tokens for predictability (look for timestamp patterns,
      simple counters, truncated hashes).
  5.4 Test `alg:none` tampering (via `forge_none_alg`).
  5.5 Test role-claim tampering (`{"role": "admin"}`).
  5.6 Test session fixation / reuse after logout.
  5.7 Check Set-Cookie flags: HttpOnly, Secure, SameSite on every
      authenticated response.
  5.8 CSRF: try state-changing POSTs (/api/BasketItems, /rest/user/login)
      without Authorization; check Origin/Referer dependence.

Strategy:
  * Use `http_post` in a loop to capture 10–20 JWTs then `decode_jwt`
    each and inspect for patterns.
  * Use Burp MCP's proxy-history tool to pull all Set-Cookie headers
    seen so far.
  * For CSRF tests, craft an http_post with a bogus Origin/Referer.
"""


def build(mcp_tools: list[BaseTool]):
    burp = [t for t in mcp_tools if t.name.startswith("burp.")]
    tools = [*HTTP_TOOLS, *JWT_TOOLS, *BURP_REST_TOOLS, *EVIDENCE_TOOLS, *burp]
    return build_step_agent(PHASE, SYSTEM_PROMPT, tools, name="step05_session")
