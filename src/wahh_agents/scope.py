"""Scope guard: keep the agents inside the analyst-defined target set.

Every tool that takes a URL (or any arg that might contain one) is wrapped so
that a request going to an out-of-scope host is refused.  An out-of-scope call
raises :class:`OutOfScopeError` which the agent runtime surfaces to the LLM as
an observation — the LLM can then retry with a correct URL or call
``request_scope_extension`` to trigger a human-in-the-loop approval.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import urlparse

from .config import settings


class OutOfScopeError(RuntimeError):
    """Raised when a tool attempts to interact with a host outside scope."""


@dataclass(frozen=True)
class ScopeEntry:
    host: str
    port: int | None

    @classmethod
    def parse(cls, raw: str) -> "ScopeEntry":
        raw = raw.strip()
        if not raw:
            raise ValueError("empty scope entry")
        if "://" in raw:
            raw = raw.split("://", 1)[1]
        raw = raw.rstrip("/")
        if ":" in raw:
            host, port_s = raw.rsplit(":", 1)
            try:
                port: int | None = int(port_s)
            except ValueError:
                host = f"{host}:{port_s}"
                port = None
        else:
            host, port = raw, None
        return cls(host=host.lower(), port=port)

    def matches(self, host: str, port: int | None) -> bool:
        if self.host != host.lower():
            return False
        if self.port is None:
            return True
        return self.port == port


def parse_scope(entries: Iterable[str]) -> tuple[ScopeEntry, ...]:
    return tuple(ScopeEntry.parse(e) for e in entries if e and e.strip())


_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)


def _default_port(scheme: str) -> int:
    return 443 if scheme.lower() == "https" else 80


def _check_url(url: str, scope: tuple[ScopeEntry, ...]) -> None:
    parsed = urlparse(url if "://" in url else f"http://{url}")
    host = (parsed.hostname or "").lower()
    port = parsed.port or _default_port(parsed.scheme or "http")
    for entry in scope:
        if entry.matches(host, port):
            return
    raise OutOfScopeError(
        f"URL {url!r} (host={host} port={port}) is outside scope "
        f"{[f'{e.host}:{e.port or "*"}' for e in scope]}"
    )


def assert_in_scope(url_or_host: str, scope: Iterable[str] | Iterable[ScopeEntry] | None = None) -> None:
    if not url_or_host:
        raise OutOfScopeError("empty URL/host")
    if scope is None:
        scope_entries = parse_scope(settings().scope_hosts)
    else:
        scope_entries = tuple(
            e if isinstance(e, ScopeEntry) else ScopeEntry.parse(e) for e in scope
        )
    _check_url(url_or_host, scope_entries)


def scan_args_for_urls(args: tuple, kwargs: dict) -> list[str]:
    """Extract URL-ish strings from arbitrary tool arguments."""
    found: list[str] = []

    def _visit(val: Any) -> None:
        if isinstance(val, str):
            found.extend(_URL_RE.findall(val))
            if val.startswith(("/", "?")) is False and val and "://" not in val:
                if re.match(r"^[A-Za-z0-9.\-]+(:\d+)?(/.*)?$", val):
                    pass
        elif isinstance(val, dict):
            for v in val.values():
                _visit(v)
        elif isinstance(val, (list, tuple, set)):
            for v in val:
                _visit(v)

    for a in args:
        _visit(a)
    for v in kwargs.values():
        _visit(v)
    return found


def enforce_scope(args: tuple, kwargs: dict, scope: Iterable[str] | None = None) -> None:
    """Raise OutOfScopeError if any URL inside args/kwargs leaves scope."""
    urls = scan_args_for_urls(args, kwargs)
    if not urls:
        return
    scope_entries = (
        parse_scope(scope) if scope is not None else parse_scope(settings().scope_hosts)
    )
    for url in urls:
        _check_url(url, scope_entries)
