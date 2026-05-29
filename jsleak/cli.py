"""
jsleak command-line entry point.

Usage examples:
    jsleak https://target.example.com
    jsleak -i hosts.txt -o findings.jsonl --format jsonl
    cat hosts.txt | jsleak -i - --format markdown -o report.md
    jsleak https://target.example.com --scope "target\\.example\\.com" --concurrency 16
"""

from __future__ import annotations

import argparse
import asyncio
import re
import sys
from typing import List

from . import __version__
from .crawler import CrawlConfig, crawl_targets
from .report import render_jsonl, render_markdown, render_table

BANNER = r"""
   _      _            _
  (_)___ | | ___  __ _| | __
  | / __|| |/ _ \/ _` | |/ /
  | \__ \| |  __/ (_| |   <
 _/ |___/|_|\___|\__,_|_|\_\
|__/                          v{ver}
JS secret + endpoint extractor for bug bounty recon.
""".lstrip("\n").format(ver=__version__)


def parse_args(argv: List[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="jsleak",
        description="Extract hardcoded secrets and hidden endpoints from a target's JavaScript.",
    )
    p.add_argument("targets", nargs="*", help="Seed URL(s). https:// is added if missing.")
    p.add_argument("-i", "--input", help="File of URLs, one per line. Use '-' for stdin.")
    p.add_argument("-o", "--output", help="Write report here. Default: stdout.")
    p.add_argument(
        "--format",
        choices=("table", "jsonl", "markdown"),
        default="table",
        help="Report format (default: table).",
    )
    p.add_argument("-c", "--concurrency", type=int, default=8, help="Concurrent requests (default: 8).")
    p.add_argument("-t", "--timeout", type=float, default=15.0, help="Per-request timeout seconds.")
    p.add_argument("--max-assets", type=int, default=200, help="Hard cap on assets fetched per seed.")
    p.add_argument("--scope", help="Regex applied to every URL; only matches are crawled.")
    p.add_argument("--no-sourcemaps", action="store_true", help="Do not follow .js.map files.")
    p.add_argument("--no-chunks", action="store_true", help="Do not follow webpack-style chunks.")
    p.add_argument("--ua", default=None, help="Override User-Agent header.")
    p.add_argument("-v", "--verbose", action="store_true", help="Log every fetch.")
    p.add_argument("--no-banner", action="store_true", help="Suppress banner.")
    p.add_argument(
        "--fail-on",
        choices=("none", "info", "low", "medium", "high"),
        default="none",
        help="Exit non-zero if any finding at-or-above this severity is produced (CI gate).",
    )
    p.add_argument("--version", action="version", version=f"jsleak {__version__}")
    return p.parse_args(argv)


def collect_targets(args: argparse.Namespace) -> List[str]:
    targets: List[str] = list(args.targets)
    if args.input:
        if args.input == "-":
            data = sys.stdin.read()
        else:
            with open(args.input, "r", encoding="utf-8") as fh:
                data = fh.read()
        for line in data.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                targets.append(line)
    # dedup, preserve order
    seen = set()
    out = []
    for t in targets:
        if t not in seen:
            seen.add(t)
            out.append(t)
    return out


def _fail_threshold(level: str) -> int:
    return {"none": 99, "info": 0, "low": 1, "medium": 2, "high": 3}[level]


def _sev_rank(sev: str) -> int:
    return {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}.get(sev, 0)


def main(argv: List[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])

    if not args.no_banner and args.format == "table":
        print(BANNER, file=sys.stderr)

    targets = collect_targets(args)
    if not targets:
        print("error: no targets supplied. pass a URL or use -i FILE / -i -", file=sys.stderr)
        return 2

    cfg = CrawlConfig(
        concurrency=args.concurrency,
        timeout=args.timeout,
        max_assets=args.max_assets,
        scope_regex=re.compile(args.scope) if args.scope else None,
        follow_sourcemaps=not args.no_sourcemaps,
        follow_webpack_chunks=not args.no_chunks,
        verbose=args.verbose,
    )
    if args.ua:
        cfg.user_agent = args.ua

    findings, stats = asyncio.run(crawl_targets(targets, cfg))

    # Build report.
    if args.format == "jsonl":
        rendered = render_jsonl(findings)
    elif args.format == "markdown":
        rendered = render_markdown(findings, ", ".join(targets))
    else:
        rendered = render_table(findings)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(rendered)
            if not rendered.endswith("\n"):
                fh.write("\n")
        print(
            f"[+] {len(findings)} findings written to {args.output} "
            f"(fetched {stats.fetched}, failed {stats.failed}, "
            f"{stats.bytes_read} bytes)",
            file=sys.stderr,
        )
    else:
        sys.stdout.write(rendered)
        if not rendered.endswith("\n"):
            sys.stdout.write("\n")
        print(
            f"[+] {len(findings)} findings "
            f"(fetched {stats.fetched}, failed {stats.failed})",
            file=sys.stderr,
        )

    # CI gate.
    threshold = _fail_threshold(args.fail_on)
    worst = max((_sev_rank(f.severity) for f in findings), default=-1)
    if worst >= threshold:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
