"""Thin async client around Burp Suite Pro's REST API.

The Burp MCP covers most day-to-day operations (site map, repeater, intruder,
history). A handful of high-value actions — launching a fully-configured active
scan, polling it, and retrieving structured issue definitions — are cleaner to
drive through the native REST API. This module exposes them as LangChain
``@tool`` functions, each gated with HITL + scope guards.
"""

from __future__ import annotations

from typing import Any

import httpx
from langchain_core.tools import tool

from ..config import settings
from ..hitl import require_approval
from ..scope import assert_in_scope


def _client() -> httpx.AsyncClient:
    s = settings()
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if s.burp_rest_api_key:
        headers["X-Api-Key"] = s.burp_rest_api_key
    return httpx.AsyncClient(base_url=s.burp_rest_url, headers=headers, timeout=30.0)


@tool("burprest_set_scope")
async def set_scope(include_urls: list[str]) -> dict[str, Any]:
    """Lock Burp Suite's own Target Scope to the given URLs.

    Sends ``PUT /configuration`` with a target.scope JSON doc. Should be
    called once at graph init so *Burp itself* refuses out-of-scope traffic.
    """
    for url in include_urls:
        assert_in_scope(url)
    cfg = {
        "target": {
            "scope": {
                "advanced_mode": False,
                "include": [{"enabled": True, "prefix": u} for u in include_urls],
                "exclude": [],
            }
        }
    }
    async with _client() as c:
        r = await c.put("/configuration", json={"configuration_request": cfg})
        try:
            body = r.json()
        except Exception:
            body = {"raw": r.text}
        return {"status": r.status_code, "body": body}


@tool("burprest_start_active_scan")
async def start_active_scan(
    urls: list[str],
    application_logins: list[dict[str, str]] | None = None,
    scan_configuration_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Launch an active Burp Scanner task against one or more URLs.

    HITL-gated: requires analyst approval before firing (active scans send
    many payloads and may crash fragile back-ends).
    """
    for url in urls:
        assert_in_scope(url)
    require_approval(
        tool="burprest.start_active_scan",
        risk="high",
        summary=f"Launch Burp active scan on {len(urls)} URL(s)",
        arguments={"urls": urls, "logins": bool(application_logins)},
        cost_hint="minutes to hours, many requests",
    )
    payload: dict[str, Any] = {"urls": urls}
    if application_logins:
        payload["application_logins"] = application_logins
    if scan_configuration_ids:
        payload["scan_configurations"] = [
            {"type": "NamedConfiguration", "name": cid}
            for cid in scan_configuration_ids
        ]
    async with _client() as c:
        r = await c.post("/scan", json=payload)
        location = r.headers.get("location", "")
        task_id = location.rsplit("/", 1)[-1] if location else ""
        try:
            body = r.json()
        except Exception:
            body = {"raw": r.text}
        return {"status": r.status_code, "task_id": task_id, "body": body}


@tool("burprest_scan_status")
async def scan_status(task_id: str) -> dict[str, Any]:
    """Poll a running Burp scan task. Read-only."""
    async with _client() as c:
        r = await c.get(f"/scan/{task_id}")
        try:
            return {"status": r.status_code, "body": r.json()}
        except Exception:
            return {"status": r.status_code, "body": {"raw": r.text}}


@tool("burprest_issue_definitions")
async def issue_definitions() -> dict[str, Any]:
    """Download Burp Scanner's issue definitions (structured vuln catalogue)."""
    async with _client() as c:
        r = await c.get("/knowledge_base/issue_definitions")
        try:
            return {"status": r.status_code, "body": r.json()}
        except Exception:
            return {"status": r.status_code, "body": {"raw": r.text}}


BURP_REST_TOOLS = [set_scope, start_active_scan, scan_status, issue_definitions]
