"""Per-phase ReAct agents implementing WAHH Chapter 21.

Each module exposes:

* ``PHASE``         — phase number (1–13)
* ``SYSTEM_PROMPT`` — prompt fragment describing the methodology slice
* ``build(mcp_tools)`` — factory returning the LangGraph node callable
"""

from . import (
    step01_recon,
    step02_analyze,
    step03_client,
    step04_auth,
    step05_session,
    step06_access,
    step07_input,
    step08_function,
    step09_logic,
    step10_shared,
    step11_server,
    step12_misc,
    step13_infoleak,
)

STEPS = [
    step01_recon,
    step02_analyze,
    step03_client,
    step04_auth,
    step05_session,
    step06_access,
    step07_input,
    step08_function,
    step09_logic,
    step10_shared,
    step11_server,
    step12_misc,
    step13_infoleak,
]
