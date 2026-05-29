"""Rendering: jsonl, markdown, terminal table."""

from __future__ import annotations

import json
import sys
from typing import Iterable, List

from .extractor import Finding


def render_jsonl(findings: Iterable[Finding]) -> str:
    return "\n".join(json.dumps(f.to_dict(), ensure_ascii=True) for f in findings)


def render_markdown(findings: List[Finding], target: str) -> str:
    if not findings:
        return f"# jsleak report\n\nTarget: `{target}`\n\nNo findings.\n"

    by_sev: dict[str, list[Finding]] = {}
    for f in findings:
        by_sev.setdefault(f.severity, []).append(f)

    lines = []
    lines.append(f"# jsleak report")
    lines.append("")
    lines.append(f"Target: `{target}`")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    for sev in ("HIGH", "MEDIUM", "LOW", "INFO"):
        if sev in by_sev:
            lines.append(f"- {sev}: {len(by_sev[sev])}")
    lines.append("")
    for sev in ("HIGH", "MEDIUM", "LOW", "INFO"):
        if sev not in by_sev:
            continue
        lines.append(f"## {sev}")
        lines.append("")
        for f in by_sev[sev]:
            redacted = _redact(f.value) if sev in ("HIGH", "MEDIUM") else f.value
            lines.append(f"### {f.name}")
            lines.append("")
            lines.append(f"- Value: `{redacted}`")
            lines.append(f"- Source: {f.source_url} (line {f.line})")
            lines.append(f"- Note: {f.description}")
            if f.context:
                lines.append(f"- Context: `{f.context[:160]}`")
            lines.append("")
    return "\n".join(lines)


def _redact(value: str) -> str:
    """Show first 6 and last 4 chars; mask middle. Reports get committed sometimes."""
    if len(value) <= 12:
        return value[:2] + "..." + value[-2:]
    return value[:6] + "..." + value[-4:]


# Plain ASCII table - no box-drawing chars (cp1252 friendly).
def render_table(findings: List[Finding], color: bool = True) -> str:
    if not findings:
        return "No findings.\n"

    rows = []
    rows.append(("SEVERITY", "NAME", "VALUE", "SOURCE"))
    for f in findings:
        val = f.value
        if len(val) > 50:
            val = val[:47] + "..."
        src = f.source_url
        if len(src) > 60:
            src = "..." + src[-57:]
        rows.append((f.severity, f.name, val, src))

    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    sep = "+".join("-" * (w + 2) for w in widths)
    sep = "+" + sep + "+"

    def fmt_row(row, sev=None):
        cells = [" " + str(c).ljust(w) + " " for c, w in zip(row, widths)]
        line = "|" + "|".join(cells) + "|"
        if color and sev and sys.stdout.isatty():
            line = _colorize(line, sev)
        return line

    out = [sep, fmt_row(rows[0]), sep]
    for r in rows[1:]:
        out.append(fmt_row(r, sev=r[0]))
    out.append(sep)
    return "\n".join(out) + "\n"


_ANSI = {
    "HIGH": "\033[1;31m",   # bold red
    "MEDIUM": "\033[1;33m", # bold yellow
    "LOW": "\033[1;36m",    # bold cyan
    "INFO": "\033[0;37m",   # light grey
}
_RESET = "\033[0m"


def _colorize(line: str, sev: str) -> str:
    code = _ANSI.get(sev)
    if not code:
        return line
    return f"{code}{line}{_RESET}"
