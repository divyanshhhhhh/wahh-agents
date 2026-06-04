"""Final node: consolidate per-phase findings into a single report.

The reporter is *not* a ReAct agent — it's a deterministic Python node. It
concatenates every ``findings/NN-*.md`` file, counts severities, and produces
``findings/REPORT.md`` with:

* an executive summary (target, date, total findings, severity breakdown,
  risk-budget usage);
* the raw per-phase markdown files inlined in order.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from langchain_core.messages import AIMessage

from ..config import settings
from ..state import PHASE_NAMES, PHASE_ORDER, PentestState

_SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]


def _count_severities(findings: dict[int, list[dict]]) -> Counter:
    c: Counter = Counter()
    for items in findings.values():
        for it in items:
            sev = it.get("severity", "Info")
            c[sev] += 1
    return c


def _severity_table(counter: Counter) -> str:
    rows = ["| Severity | Count |", "|----------|-------|"]
    for sev in _SEVERITY_ORDER:
        rows.append(f"| {sev} | {counter.get(sev, 0)} |")
    return "\n".join(rows)


def reporter_node(state: PentestState) -> dict[str, Any]:
    s = settings()
    findings = state.get("findings", {}) or {}
    phase_status = state.get("phase_status", {}) or {}
    target = state.get("target", s.target_url)
    scope = state.get("scope", list(s.scope_hosts))
    risk_used = state.get("risk_used", 0)
    risk_budget = state.get("risk_budget", s.risk_budget)

    counter = _count_severities(findings)
    total = sum(counter.values())

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    report_path = s.evidence_dir / "REPORT.md"

    header = f"""# WAHH Chapter 21 — Penetration Test Report

- **Target:** `{target}`
- **Scope:** `{", ".join(scope)}`
- **Generated:** {now}
- **Risk budget used:** {risk_used} / {risk_budget}
- **Total findings:** {total}

## Severity summary

{_severity_table(counter)}

## Phase status

| # | Phase | Status | Findings |
|---|-------|--------|----------|
"""
    rows: list[str] = []
    for p in PHASE_ORDER:
        name = PHASE_NAMES.get(p, f"phase{p:02d}")
        status = phase_status.get(p, "pending")
        count = len(findings.get(p, []))
        rows.append(f"| {p:02d} | {name} | {status} | {count} |")
    header += "\n".join(rows) + "\n\n"

    sections: list[str] = []

    # Top findings by severity
    all_findings: list[dict] = []
    for p in PHASE_ORDER:
        for it in findings.get(p, []):
            all_findings.append({**it, "phase": p})
    ranked = sorted(
        all_findings,
        key=lambda x: (_SEVERITY_ORDER.index(x.get("severity", "Info"))
                       if x.get("severity") in _SEVERITY_ORDER else 99),
    )
    if ranked:
        sections.append("## Top findings\n")
        for it in ranked[:15]:
            sections.append(
                f"- **[{it.get('severity','?')}] phase {it['phase']:02d} — "
                f"{it.get('title','')}** — `{it.get('endpoint','-')}`"
            )
        sections.append("")

    # Inline per-phase evidence files
    sections.append("## Per-phase evidence\n")
    for p in PHASE_ORDER:
        name = PHASE_NAMES.get(p, f"phase{p:02d}")
        phase_path = s.evidence_dir / f"{p:02d}-{name}.md"
        if phase_path.exists():
            sections.append(f"### Phase {p:02d} — {name}\n")
            sections.append(phase_path.read_text(encoding="utf-8"))
            sections.append("")
        else:
            sections.append(f"### Phase {p:02d} — {name}\n\n_No evidence file produced._\n")

    full = header + "\n".join(sections)
    report_path.write_text(full, encoding="utf-8")

    phase_status_out = dict(phase_status)
    phase_status_out[0] = "done"  # 0 == reporter

    evidence_paths = list(state.get("evidence_paths", []) or [])
    if str(report_path) not in evidence_paths:
        evidence_paths.append(str(report_path))

    return {
        "phase_status": phase_status_out,
        "evidence_paths": evidence_paths,
        "messages": [
            AIMessage(
                content=(
                    f"[reporter] Wrote {report_path} ({total} findings, "
                    f"{counter.get('Critical',0)} critical, "
                    f"{counter.get('High',0)} high)."
                )
            )
        ],
    }
