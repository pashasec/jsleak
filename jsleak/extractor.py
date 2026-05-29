"""
Pure-function extractor: given a blob of text + its source URL, return findings.

Kept network-free so it is trivial to unit test.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict
from typing import Iterable, List

from .entropy import looks_random
from .patterns import (
    ALL_PATTERNS,
    ENDPOINT_PATTERNS,
    HIGH_PATTERNS,
    MEDIUM_PATTERNS,
    is_noise,
)


@dataclass
class Finding:
    """A single secret or endpoint hit."""

    name: str
    severity: str
    value: str
    description: str
    source_url: str
    line: int = 0
    context: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


SEVERITY_RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def _line_of(text: str, offset: int) -> int:
    """Return the 1-based line number for a byte offset."""
    return text.count("\n", 0, offset) + 1


def _context_snippet(text: str, start: int, end: int, radius: int = 40) -> str:
    lo = max(0, start - radius)
    hi = min(len(text), end + radius)
    snippet = text[lo:hi].replace("\n", " ").replace("\r", " ")
    return snippet.strip()


def extract(text: str, source_url: str) -> List[Finding]:
    """
    Run all secret + endpoint patterns against text.

    Filters:
      * NOISE_SUBSTRINGS / test-key prefixes (see patterns.is_noise)
      * Shannon entropy for patterns marked needs_entropy
      * Deduplication on (name, value)
    """
    seen: set[tuple[str, str]] = set()
    findings: List[Finding] = []

    for spec in ALL_PATTERNS:
        regex: re.Pattern = spec["regex"]
        group = spec.get("group", 0)
        needs_entropy = spec.get("needs_entropy", False)

        for match in regex.finditer(text):
            try:
                value = match.group(group)
            except IndexError:
                continue
            if not value:
                continue
            value = value.strip()

            if is_noise(value):
                continue
            if needs_entropy and not looks_random(value):
                continue

            key = (spec["name"], value)
            if key in seen:
                continue
            seen.add(key)

            findings.append(
                Finding(
                    name=spec["name"],
                    severity=spec["severity"],
                    value=value,
                    description=spec["description"],
                    source_url=source_url,
                    line=_line_of(text, match.start()),
                    context=_context_snippet(text, match.start(), match.end()),
                )
            )

    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.name))
    return findings


def merge_findings(batches: Iterable[List[Finding]]) -> List[Finding]:
    """Merge findings across multiple sources, dedup on (name, value)."""
    seen: set[tuple[str, str]] = set()
    out: List[Finding] = []
    for batch in batches:
        for f in batch:
            key = (f.name, f.value)
            if key in seen:
                continue
            seen.add(key)
            out.append(f)
    out.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.name))
    return out
