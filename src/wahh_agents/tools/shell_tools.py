"""Subprocess wrappers for well-known Kali pentest utilities.

Every tool:

* Validates the target URL/host against the scope before launching.
* Classifies the action as low/medium/high risk and calls :func:`require_approval`
  for anything high-risk.
* Routes network traffic through Burp where the tool supports it (e.g.
  ``sqlmap --proxy=$BURP_PROXY``) so Burp history stays authoritative.
* Bounds runtime with a ``timeout`` parameter + kills the child if exceeded.
* Truncates stdout/stderr to avoid OOMing the LLM context window.
"""

from __future__ import annotations

import asyncio
import shlex
from typing import Any

from langchain_core.tools import tool

from ..config import settings
from ..hitl import require_approval
from ..scope import assert_in_scope

MAX_OUTPUT_CHARS = 20_000


async def _run(
    cmd: list[str], timeout: int = 300
) -> dict[str, Any]:
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        stdout, stderr = await proc.communicate()
        return {
            "cmd": " ".join(shlex.quote(c) for c in cmd),
            "returncode": -1,
            "timed_out": True,
            "stdout": stdout.decode(errors="replace")[:MAX_OUTPUT_CHARS],
            "stderr": stderr.decode(errors="replace")[:MAX_OUTPUT_CHARS],
        }
    return {
        "cmd": " ".join(shlex.quote(c) for c in cmd),
        "returncode": proc.returncode,
        "timed_out": False,
        "stdout": stdout.decode(errors="replace")[:MAX_OUTPUT_CHARS],
        "stderr": stderr.decode(errors="replace")[:MAX_OUTPUT_CHARS],
    }


@tool("run_nikto")
async def run_nikto(target: str, timeout: int = 600) -> dict[str, Any]:
    """Run ``nikto -host <target>`` against an in-scope URL. Medium-risk."""
    assert_in_scope(target)
    require_approval(
        tool="run_nikto",
        risk="medium",
        summary=f"nikto -host {target}",
        arguments={"target": target, "timeout": timeout},
        cost_hint="a few minutes of traffic",
    )
    return await _run(["nikto", "-host", target, "-ask", "no", "-maxtime", str(timeout)], timeout + 30)


@tool("run_whatweb")
async def run_whatweb(target: str) -> dict[str, Any]:
    """Run ``whatweb -a 3 <target>`` to fingerprint the stack. Low-risk."""
    assert_in_scope(target)
    return await _run(["whatweb", "-a", "3", "--no-errors", target], 120)


@tool("run_nmap")
async def run_nmap(
    target: str,
    ports: str = "3000",
    service_detect: bool = True,
    timeout: int = 300,
) -> dict[str, Any]:
    """Run nmap against an in-scope host. HITL + scope guarded.

    Use small port lists (`ports="3000"`) unless you really need a broad scan.
    """
    assert_in_scope(target)
    # Strip scheme and path; nmap wants host only.
    host = target.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
    require_approval(
        tool="run_nmap",
        risk="high" if ports == "-" or "-" in ports else "medium",
        summary=f"nmap {'-sV' if service_detect else ''} -p {ports} {host}",
        arguments={"host": host, "ports": ports},
        cost_hint=f"port range={ports}",
    )
    cmd = ["nmap", "-Pn"]
    if service_detect:
        cmd.append("-sV")
    cmd += ["-p", ports, host]
    return await _run(cmd, timeout)


@tool("run_gobuster")
async def run_gobuster(
    target: str,
    wordlist: str = "/usr/share/wordlists/dirb/common.txt",
    extensions: str = "",
    threads: int = 20,
    timeout: int = 600,
) -> dict[str, Any]:
    """Run gobuster for directory enumeration. HITL + scope guarded."""
    assert_in_scope(target)
    require_approval(
        tool="run_gobuster",
        risk="high",
        summary=f"gobuster dir -u {target} -w {wordlist}",
        arguments={"target": target, "wordlist": wordlist, "threads": threads},
        cost_hint=f"~$(wc -l {wordlist}) HTTP requests",
    )
    cmd = [
        "gobuster",
        "dir",
        "-u",
        target,
        "-w",
        wordlist,
        "-t",
        str(threads),
        "--no-error",
        "-q",
    ]
    if extensions:
        cmd += ["-x", extensions]
    return await _run(cmd, timeout)


@tool("run_ffuf")
async def run_ffuf(
    target: str,
    wordlist: str = "/usr/share/wordlists/dirb/common.txt",
    match_codes: str = "200,204,301,302,307,401,403",
    threads: int = 40,
    timeout: int = 600,
) -> dict[str, Any]:
    """Fuzz ``FUZZ`` keyword in URL using ffuf. HITL + scope guarded.

    Example target: ``http://localhost:3000/FUZZ``
    """
    assert_in_scope(target)
    require_approval(
        tool="run_ffuf",
        risk="high",
        summary=f"ffuf -u {target} -w {wordlist}",
        arguments={"target": target, "wordlist": wordlist, "threads": threads},
    )
    cmd = [
        "ffuf",
        "-u",
        target,
        "-w",
        wordlist,
        "-mc",
        match_codes,
        "-t",
        str(threads),
        "-s",
    ]
    return await _run(cmd, timeout)


@tool("run_sqlmap")
async def run_sqlmap(
    target_url: str,
    data: str = "",
    cookie: str = "",
    level: int = 2,
    risk: int = 1,
    technique: str = "BEUSTQ",
    extra_args: list[str] | None = None,
    timeout: int = 900,
) -> dict[str, Any]:
    """Run sqlmap through Burp proxy against an in-scope endpoint.

    HIGH-RISK: always HITL-gated. sqlmap fires thousands of requests.
    """
    assert_in_scope(target_url)
    s = settings()
    require_approval(
        tool="run_sqlmap",
        risk="high",
        summary=f"sqlmap -u {target_url} --level={level} --risk={risk}",
        arguments={"target_url": target_url, "level": level, "risk": risk, "data": bool(data)},
        cost_hint="potentially thousands of requests; can crash fragile apps",
    )
    cmd = [
        "sqlmap",
        "-u",
        target_url,
        "--batch",
        f"--level={level}",
        f"--risk={risk}",
        f"--technique={technique}",
        "--disable-coloring",
    ]
    if data:
        cmd += ["--data", data]
    if cookie:
        cmd += ["--cookie", cookie]
    if not s.skip_burp_proxy:
        cmd += ["--proxy", s.burp_proxy]
    if extra_args:
        cmd += list(extra_args)
    return await _run(cmd, timeout)


SHELL_TOOLS = [
    run_nikto,
    run_whatweb,
    run_nmap,
    run_gobuster,
    run_ffuf,
    run_sqlmap,
]
