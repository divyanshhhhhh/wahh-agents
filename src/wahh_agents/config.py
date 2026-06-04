"""Runtime configuration: LLM factory + env loader.

The LLM factory builds a *fallback chain* of ``ChatOpenAI`` instances across
two OpenAI-compatible providers (NVIDIA NIM first, OpenRouter second). The
default priority is:

1. NVIDIA NIM   — ``minimaxai/minimax-m2.7``
2. NVIDIA NIM   — ``deepseek-ai/deepseek-v3.2``
3. NVIDIA NIM   — ``z-ai/glm-4.7``
4. OpenRouter   — ``minimax/minimax-m2.7``
5. OpenRouter   — ``deepseek/deepseek-v3.2``
6. OpenRouter   — ``z-ai/glm-4.6``

If a model returns a transient error (429, 5xx, timeouts, stale quotas)
LangChain's ``RunnableWithFallbacks`` silently falls through to the next
model, so any single provider outage never takes the pipeline down. Override
the chain with ``WAHH_LLM_CHAIN`` env var (comma-separated
``<provider>:<model>`` entries).
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from langchain_core.runnables import Runnable
from langchain_openai import ChatOpenAI

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(_PROJECT_ROOT / ".env", override=False)

_LOG = logging.getLogger("wahh_agents.config")


def _env(key: str, default: str | None = None) -> str:
    val = os.environ.get(key, default)
    if val is None:
        raise RuntimeError(f"Missing required env var: {key}")
    return val


def _env_opt(key: str, default: str = "") -> str:
    return os.environ.get(key, default)


def _env_bool(key: str, default: bool = False) -> bool:
    raw = os.environ.get(key, "").strip().lower()
    if not raw:
        return default
    return raw in {"1", "true", "yes", "on"}


DEFAULT_LLM_CHAIN: tuple[tuple[str, str], ...] = (
    ("nvidia", "minimaxai/minimax-m2.7"),
    ("nvidia", "deepseek-ai/deepseek-v3.2"),
    ("nvidia", "z-ai/glm4.7"),
    ("openrouter", "minimax/minimax-m2.7"),
    ("openrouter", "deepseek/deepseek-v3.2"),
    ("openrouter", "z-ai/glm-4.6"),
)


def _parse_chain(raw: str) -> tuple[tuple[str, str], ...]:
    """Parse ``WAHH_LLM_CHAIN=provider:model,provider:model,...`` spec."""
    out: list[tuple[str, str]] = []
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        if ":" not in entry:
            _LOG.warning("skipping malformed WAHH_LLM_CHAIN entry: %r", entry)
            continue
        provider, model = entry.split(":", 1)
        provider = provider.strip().lower()
        model = model.strip()
        if provider not in {"nvidia", "openrouter"}:
            _LOG.warning("unknown provider %r in WAHH_LLM_CHAIN; skipping", provider)
            continue
        out.append((provider, model))
    return tuple(out)


@dataclass(frozen=True)
class Settings:
    llm_provider: str = _env_opt("LLM_PROVIDER", "openrouter")

    openrouter_api_key: str = _env_opt("OPENROUTER_API_KEY")
    openrouter_base_url: str = _env_opt(
        "OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1"
    )
    openrouter_model: str = _env_opt("OPENROUTER_MODEL", "minimax/minimax-m2.7")

    nvidia_api_key: str = _env_opt("NVIDIA_API_KEY")
    nvidia_base_url: str = _env_opt(
        "NVIDIA_BASE_URL", "https://integrate.api.nvidia.com/v1"
    )
    nvidia_model: str = _env_opt(
        "NVIDIA_MODEL", "minimaxai/minimax-m2.7"
    )

    llm_chain: tuple[tuple[str, str], ...] = field(
        default_factory=lambda: (
            _parse_chain(_env_opt("WAHH_LLM_CHAIN", "")) or DEFAULT_LLM_CHAIN
        )
    )

    target_url: str = _env_opt("TARGET_URL", "http://localhost:3000")
    scope_hosts: tuple[str, ...] = field(
        default_factory=lambda: tuple(
            h.strip()
            for h in _env_opt("SCOPE_HOSTS", "localhost:3000,127.0.0.1:3000").split(
                ","
            )
            if h.strip()
        )
    )

    evidence_dir: Path = field(
        default_factory=lambda: Path(_env_opt("EVIDENCE_DIR", "./findings")).resolve()
    )
    risk_budget: int = int(_env_opt("RISK_BUDGET", "20"))

    burp_proxy: str = _env_opt("BURP_PROXY", "http://127.0.0.1:8080")
    burp_ca_bundle: str = _env_opt("BURP_CA_BUNDLE", "./burpcert.pem")
    burp_mcp_url: str = _env_opt("BURP_MCP_URL", "http://127.0.0.1:9876/sse")
    burp_rest_url: str = _env_opt("BURP_REST_URL", "http://127.0.0.1:1337/v0.1")
    burp_rest_api_key: str = _env_opt("BURP_REST_API_KEY", "")

    playwright_mcp_cmd: str = _env_opt(
        "PLAYWRIGHT_MCP_CMD",
        "npx -y @playwright/mcp@latest --port 6655 "
        "--proxy-server http://127.0.0.1:8080 --ignore-https-errors "
        "--isolated --headless",
    )
    playwright_mcp_url: str = _env_opt(
        "PLAYWRIGHT_MCP_URL", "http://127.0.0.1:6655/sse"
    )

    skip_burp_mcp: bool = _env_bool("WAHH_SKIP_BURP_MCP")
    skip_playwright_mcp: bool = _env_bool("WAHH_SKIP_PLAYWRIGHT_MCP")
    skip_burp_proxy: bool = _env_bool("WAHH_SKIP_BURP_PROXY")

    project_root: Path = _PROJECT_ROOT


_SETTINGS: Settings | None = None


def settings() -> Settings:
    global _SETTINGS
    if _SETTINGS is None:
        _SETTINGS = Settings()
        _SETTINGS.evidence_dir.mkdir(parents=True, exist_ok=True)
    return _SETTINGS


def _make_chat_openai(
    provider: str,
    model: str,
    temperature: float,
    **kwargs: Any,
) -> ChatOpenAI:
    s = settings()
    provider = provider.lower()
    if provider == "openrouter":
        api_key = s.openrouter_api_key or "sk-or-not-set"
        base_url = s.openrouter_base_url
        default_headers = {
            "HTTP-Referer": "https://github.com/wahh-agents/local",
            "X-Title": "WAHH LangGraph Agents",
        }
    elif provider == "nvidia":
        api_key = s.nvidia_api_key or "nvapi-not-set"
        base_url = s.nvidia_base_url
        default_headers = {}
    else:
        raise RuntimeError(
            f"Unknown LLM provider {provider!r}; expected 'openrouter' or 'nvidia'"
        )
    # ChatOpenAI accepts OpenAI-compatible APIs; give each provider its own
    # max_retries so quota errors flip to the next model quickly.
    # NVIDIA NIM cold-starts can take 40-60s on these large MoE models, so
    # the default timeout is generous.  Streaming is disabled: the NIM stream
    # aggregator on some models (MiniMax M2.7) emits duplicated tool-call
    # name deltas, which LangChain concatenates verbatim and breaks tool
    # resolution.  Non-streaming avoids this and is fast enough for agent
    # use (ReAct turns are bounded by tool latency, not token latency).
    return ChatOpenAI(
        model=model,
        api_key=api_key,
        base_url=base_url,
        temperature=temperature,
        default_headers=default_headers,
        max_retries=kwargs.pop("max_retries", 1),
        timeout=kwargs.pop("timeout", 180.0),
        streaming=kwargs.pop("streaming", False),
        **kwargs,
    )


def _usable_chain() -> list[tuple[str, str]]:
    s = settings()
    chain = list(s.llm_chain) or list(DEFAULT_LLM_CHAIN)

    def _has_key(provider: str) -> bool:
        if provider == "nvidia":
            key = s.nvidia_api_key
            return bool(key) and not key.startswith("nvapi-CHANGEME")
        if provider == "openrouter":
            key = s.openrouter_api_key
            return (
                bool(key)
                and not key.startswith("sk-or-CHANGEME")
                and "dummy" not in key.lower()
            )
        return False

    usable = [(p, m) for (p, m) in chain if _has_key(p)]
    if not usable:
        raise RuntimeError(
            "No usable LLM in chain: set NVIDIA_API_KEY and/or "
            "OPENROUTER_API_KEY in .env."
        )
    return usable


def build_llm(temperature: float = 0.2, **kwargs: Any) -> Runnable:
    """Return a runnable that tries each ``(provider, model)`` in the
    configured chain until one succeeds. No tools are bound; use
    :func:`build_tool_llm` when you need tool calling with fallbacks."""
    usable = _usable_chain()
    primary_p, primary_m = usable[0]
    primary = _make_chat_openai(primary_p, primary_m, temperature, **kwargs)
    _LOG.info("LLM primary: %s:%s", primary_p, primary_m)

    fallbacks = [
        _make_chat_openai(p, m, temperature, **kwargs) for (p, m) in usable[1:]
    ]
    for p, m in usable[1:]:
        _LOG.info("LLM fallback: %s:%s", p, m)
    return primary.with_fallbacks(fallbacks) if fallbacks else primary


def build_tool_llm(
    tools: list[Any],
    temperature: float = 0.2,
    **kwargs: Any,
) -> Runnable:
    """Bind ``tools`` to every model in the fallback chain and return a
    single runnable. Doing the bind *before* composing the chain ensures
    each fallback still advertises the tool set to its provider — otherwise
    only the primary would know how to call tools.
    """
    usable = _usable_chain()
    bound: list[Runnable] = []
    for p, m in usable:
        model = _make_chat_openai(p, m, temperature, **kwargs)
        try:
            bound.append(model.bind_tools(tools) if tools else model)
        except Exception as exc:  # noqa: BLE001
            _LOG.warning("skipping %s:%s, bind_tools failed: %s", p, m, exc)
    if not bound:
        raise RuntimeError("No LLM in chain supports tool binding")
    primary = bound[0]
    _LOG.info("tool-LLM primary: %s:%s", usable[0][0], usable[0][1])
    if len(bound) == 1:
        return primary
    for p, m in usable[1:]:
        _LOG.info("tool-LLM fallback: %s:%s", p, m)
    return primary.with_fallbacks(bound[1:])
