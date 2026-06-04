"""WAHH §4 — Test the Authentication Mechanism."""

from __future__ import annotations

from langchain_core.tools import BaseTool

from ..tools import EVIDENCE_TOOLS, HTTP_TOOLS, JWT_TOOLS, SHELL_TOOLS
from .common import build_step_agent

PHASE = 4

SYSTEM_PROMPT = """
You are the authentication-testing agent.

Methodology (WAHH §4):
  4.1 Understand the mechanism (Juice Shop uses a JSON REST login at
      POST /rest/user/login plus OAuth and 2FA flows).
  4.2 Test password quality (register with `a`, `1`, `password`,
      username-as-password; record which are accepted).
  4.3 Test username enumeration (compare valid vs invalid email POSTs —
      different response body? HTTP status? timing?).
  4.4 Test resilience to password guessing (10–20 failed logins; is an
      account lockout triggered? — use burp.send_to_intruder with a small
      wordlist, HITL-gated).
  4.5 Test account recovery (forgot password flow, security questions,
      recovery URL randomness).
  4.6 Test remember-me / JWT (decode the issued JWT, test `alg:none`
      forge via `forge_none_alg`, try submitting it).
  4.7 Test impersonation + default creds (`admin@juice-sh.op/admin123`,
      `jim@juice-sh.op/ncc-1701`, `bender@juice-sh.op/OhG0dPlease`).
  4.13 Test logic flaws (empty password, null bytes, array
       `{"email":["admin@juice-sh.op"]}`, SQL injection in login).

Output:
  * One finding per distinct defect class (username enum vulnerable, no
    lockout, `alg:none` accepted, default creds valid, SQLi login
    bypass, etc.).
"""


def build(mcp_tools: list[BaseTool]):
    burp = [t for t in mcp_tools if t.name.startswith("burp.")]
    tools = [*HTTP_TOOLS, *JWT_TOOLS, *SHELL_TOOLS, *EVIDENCE_TOOLS, *burp]
    return build_step_agent(PHASE, SYSTEM_PROMPT, tools, name="step04_auth")
