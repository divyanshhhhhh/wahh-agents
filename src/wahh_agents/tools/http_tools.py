"""Scope-guarded HTTP primitives (async, through Burp as upstream proxy).

Every request flows through Burp (``BURP_PROXY``) using ``burpcert.pem`` as the
trusted CA bundle so Burp's passive scanner + site map stay in sync with what
our agents send directly. When ``WAHH_SKIP_BURP_PROXY=1`` the client bypasses
Burp (useful for unit tests or when Burp is offline).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import httpx
from langchain_core.tools import tool

from ..config import settings
from ..scope import assert_in_scope


def _client_kwargs() -> dict[str, Any]:
    s = settings()
    kw: dict[str, Any] = {
        "timeout": 20.0,
        "follow_redirects": False,
        "headers": {"User-Agent": "wahh-agents/0.1 (+langgraph)"},
    }
    if not s.skip_burp_proxy:
        kw["proxy"] = s.burp_proxy
        ca = Path(s.burp_ca_bundle)
        if ca.is_absolute() is False:
            ca = (s.project_root / ca).resolve()
        if ca.exists():
            kw["verify"] = str(ca)
        else:
            # If the analyst hasn't exported the Burp CA yet, skip verification
            # rather than hard-failing (dev ergonomics).
            kw["verify"] = False
    return kw


async def _request(
    method: str, url: str, **extra: Any
) -> dict[str, Any]:
    assert_in_scope(url)
    async with httpx.AsyncClient(**_client_kwargs()) as client:
        r = await client.request(method, url, **extra)
    return {
        "status": r.status_code,
        "url": str(r.url),
        "headers": dict(r.headers),
        "cookies": dict(r.cookies),
        "body": r.text[:20_000],
        "bytes": len(r.content),
        "elapsed_ms": int(r.elapsed.total_seconds() * 1000),
    }


@tool("http_get")
async def http_get(url: str, headers: dict[str, str] | None = None) -> dict[str, Any]:
    """HTTP GET through Burp. Returns status, headers, cookies, and (truncated) body."""
    return await _request("GET", url, headers=headers or {})


@tool("http_post")
async def http_post(
    url: str,
    json_body: dict | list | None = None,
    form: dict[str, str] | None = None,
    raw_body: str | None = None,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """HTTP POST. Provide exactly one of json_body / form / raw_body."""
    extra: dict[str, Any] = {"headers": headers or {}}
    if json_body is not None:
        extra["json"] = json_body
    elif form is not None:
        extra["data"] = form
    elif raw_body is not None:
        extra["content"] = raw_body
    return await _request("POST", url, **extra)


@tool("http_patch")
async def http_patch(
    url: str,
    json_body: dict | list | None = None,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """HTTP PATCH with JSON body."""
    return await _request("PATCH", url, json=json_body, headers=headers or {})


@tool("http_put")
async def http_put(
    url: str,
    json_body: dict | list | None = None,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """HTTP PUT with JSON body."""
    return await _request("PUT", url, json=json_body, headers=headers or {})


@tool("http_delete")
async def http_delete(
    url: str, headers: dict[str, str] | None = None
) -> dict[str, Any]:
    """HTTP DELETE."""
    return await _request("DELETE", url, headers=headers or {})


@tool("http_options")
async def http_options(
    url: str, headers: dict[str, str] | None = None
) -> dict[str, Any]:
    """HTTP OPTIONS. Useful to enumerate allowed methods + CORS preflight."""
    return await _request("OPTIONS", url, headers=headers or {})


@tool("fetch_robots")
async def fetch_robots(base_url: str) -> dict[str, Any]:
    """GET <base_url>/robots.txt."""
    base = base_url.rstrip("/")
    return await _request("GET", f"{base}/robots.txt")


@tool("fetch_sitemap")
async def fetch_sitemap(base_url: str) -> dict[str, Any]:
    """GET <base_url>/sitemap.xml."""
    base = base_url.rstrip("/")
    return await _request("GET", f"{base}/sitemap.xml")


@tool("cors_probe")
async def cors_probe(url: str, origin: str = "https://evil.example") -> dict[str, Any]:
    """Send an Origin header with a crafted value and inspect CORS response headers."""
    headers = {"Origin": origin}
    res = await _request("GET", url, headers=headers)
    cors_hdrs = {
        k: v
        for k, v in res["headers"].items()
        if k.lower().startswith("access-control-")
    }
    return {**res, "cors_headers": cors_hdrs, "sent_origin": origin}


@tool("headers_probe")
async def headers_probe(url: str) -> dict[str, Any]:
    """Fetch a URL and summarise security-relevant headers + cookie flags."""
    res = await _request("GET", url)
    hdr = {k.lower(): v for k, v in res["headers"].items()}
    summary = {
        "status": res["status"],
        "server": hdr.get("server"),
        "x-powered-by": hdr.get("x-powered-by"),
        "content-type": hdr.get("content-type"),
        "cache-control": hdr.get("cache-control"),
        "strict-transport-security": hdr.get("strict-transport-security"),
        "content-security-policy": hdr.get("content-security-policy"),
        "x-frame-options": hdr.get("x-frame-options"),
        "x-content-type-options": hdr.get("x-content-type-options"),
        "referrer-policy": hdr.get("referrer-policy"),
        "set-cookie": res["headers"].get("set-cookie", ""),
    }
    return summary


HTTP_TOOLS = [
    http_get,
    http_post,
    http_patch,
    http_put,
    http_delete,
    http_options,
    fetch_robots,
    fetch_sitemap,
    cors_probe,
    headers_probe,
]
