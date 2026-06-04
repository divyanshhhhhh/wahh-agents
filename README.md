# WAHH Pentest Agents — Automated Web Application Security Testing

An automated web application penetration testing pipeline that implements the full Chapter 21 methodology from *The Web Application Hacker's Handbook* as a multi-agent LangGraph system. Each of the 13 testing phases runs as an independent ReAct agent, coordinated by a supervisor graph with scope-guarded tools, human-in-the-loop approval for risky actions, and a zero-code dashboard via LangGraph Studio.

## Objective

Automate the manual, repetitive aspects of web application security testing by encoding expert methodology into a structured agent pipeline. The system walks through every phase of a professional pentest — from reconnaissance through information leakage testing — using real security tools (Burp Suite, Nmap, Nikto, SQLMap, Playwright) controlled by LLM agents that understand the methodology and can adapt their approach based on findings.

## Architecture

```
Analyst
  │
  ▼
LangGraph Studio (http://127.0.0.1:2024)
  │
  ▼
Supervisor Graph
  ├── step01_recon        (Map Content)
  ├── step02_analyze      (Analyze Application)
  ├── step03_client       (Client-Side Controls)
  ├── step04_auth         (Authentication)
  ├── step05_session      (Session Management)
  ├── step06_access       (Access Control)
  ├── step07_input        (Input-Based Vulnerabilities)
  ├── step08_function     (Function-Specific Vulnerabilities)
  ├── step09_logic        (Logic Flaws)
  ├── step10_shared       (Shared Hosting)
  ├── step11_server       (Application Server)
  ├── step12_misc         (Miscellaneous Checks)
  ├── step13_infoleak     (Information Leakage)
  └── reporter            (Consolidated Report)
```

Every step is a `create_react_agent` subgraph with its own system prompt and tool allowlist. The supervisor routes between phases and the reporter consolidates all findings.

## How It Works

### Tool Sources

1. **Burp Suite MCP** (SSE on `127.0.0.1:9876`) — `burp.*` scanner and proxy tools
2. **Burp REST API** (`127.0.0.1:1337/v0.1/`) — `burprest.*` thin client for scan management
3. **Playwright MCP** (local `npx @playwright/mcp@latest`) — `pw.*` browser automation
4. **Native Python** — `http_*` primitives, `run_nmap`, `run_nikto`, `run_sqlmap`, JWT helpers

### Scope Enforcement

`SCOPE_HOSTS` in `.env` locks agents to specific `host:port` pairs. Every tool — including Burp and Playwright MCP tools — is wrapped in a `ScopedMcpTool` that rejects out-of-scope URLs. Violations raise an `interrupt()` for analyst review.

### Human-in-the-Loop Approval

Risky tools (`run_sqlmap`, `run_nmap -p-`, `burp.start_active_scan`, `burp.send_to_intruder`, etc.) call `require_approval()` before execution. A `risk_budget` counter (default 20) caps total high-risk actions per run, preventing runaway scans.

### LLM Fallback Chains

The system uses a multi-provider fallback chain so any single model being unavailable is non-fatal. Models are configured via environment variables and routed through OpenRouter.

## Getting Started

### Prerequisites

- Python 3.11+
- Docker (for OWASP Juice Shop target)
- Burp Suite Professional with MCP extension and REST API enabled
- Node.js (for Playwright MCP)

### Setup

```bash
./scripts/bootstrap.sh          # Create venv, install deps, warm up Playwright MCP
cp .env.example .env            # Fill in API keys and scope configuration

./scripts/start_juiceshop.sh    # Start the target application
```

Configure Burp Suite:
- Proxy listener on `127.0.0.1:8080`
- MCP extension loaded (SSE on `127.0.0.1:9876`)
- REST API enabled (port 1337)

### Run

```bash
source .venv/bin/activate
langgraph dev                   # Studio UI at http://127.0.0.1:2024
```

Open the Studio UI and invoke the `wahh_pentest` graph with:

```json
{ "target": "http://localhost:3000" }
```

## Output

The system generates structured findings as the agents work through each phase:

```
findings/
  01-recon.md
  02-analyze.md
  ...
  13-infoleak.md
  REPORT.md               # Consolidated final report
  burp-history-phaseNN.json
pentest.db                 # LangGraph checkpointer (resumable threads)
```

Each finding file contains discovered vulnerabilities, evidence, severity ratings, and recommended remediation steps. The final `REPORT.md` consolidates everything into a professional penetration testing report.

## Project Structure

```
wahh-agents/
├── langgraph.json               # Graph registration for LangGraph Studio
├── pyproject.toml               # Package metadata
├── requirements.txt             # Dependencies
├── scripts/
│   ├── bootstrap.sh             # Environment setup
│   ├── start_juiceshop.sh       # Target application launcher
│   └── reset_state.sh           # Clean run artifacts
└── src/wahh_agents/
    ├── graph.py                 # Supervisor graph definition
    ├── config.py                # LLM provider config + fallback chains
    ├── scope.py                 # URL scope enforcement
    ├── hitl.py                  # Human-in-the-loop approval logic
    ├── state.py                 # Shared graph state
    ├── agents/
    │   ├── common.py            # Shared agent builder
    │   ├── reporter.py          # Report consolidation agent
    │   └── step01-13_*.py       # One agent per WAHH methodology phase
    └── tools/
        ├── http_tools.py        # HTTP request primitives
        ├── shell_tools.py       # Nmap, Nikto, SQLMap, ffuf wrappers
        ├── jwt_tools.py         # JWT decode, forge, brute-force
        ├── burp_rest.py         # Burp Suite REST API client
        ├── mcp_tools.py         # MCP tool discovery and scope wrapping
        └── evidence.py          # Finding persistence
```

## Tech Stack

- **Orchestration:** LangGraph (state machine with conditional routing)
- **LLM Providers:** OpenRouter (multi-model fallback chains)
- **Security Tools:** Burp Suite Pro, Nmap, Nikto, SQLMap, ffuf
- **Browser Automation:** Playwright MCP
- **Target:** OWASP Juice Shop (containerized)

## References

- Stuttard & Pinto, *The Web Application Hacker's Handbook*, 2nd ed., Chapter 21
- [LangGraph Documentation](https://langchain-ai.github.io/langgraph/)
- [Burp Suite REST API](https://portswigger.net/burp/documentation/scanner/api)
- [Playwright MCP](https://github.com/microsoft/playwright-mcp)
