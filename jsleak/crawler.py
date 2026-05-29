"""
Async crawler that walks one or more target URLs, fetches HTML and every
linked JavaScript asset (plus sourcemaps and webpack chunks), and feeds
the text to extractor.extract().

Scope rules:
  * default: same registrable domain (eTLD+1) as the seed
  * --scope REGEX: user-supplied allowlist regex applied to the full URL

This module DOES network I/O. The extractor module does not.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Set
from urllib.parse import urljoin, urlparse

import httpx

from .extractor import Finding, extract
from .patterns import INLINE_SCRIPT, SCRIPT_SRC, SOURCE_MAP_DIRECTIVE, WEBPACK_CHUNK

DEFAULT_UA = "jsleak/0.1 (+https://github.com/) bug-bounty recon"
MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MB cap per asset


def registrable_domain(host: str) -> str:
    """
    Cheap eTLD+1 approximation without pulling in publicsuffix2.

    Works correctly for *.com, *.org, *.io, etc. For two-label TLDs
    (.co.uk, .com.br) it over-restricts (treats co.uk as the registrable
    domain) - safer default for bug bounty scope than over-permissive.
    """
    host = host.lower().strip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    return ".".join(parts[-2:])


@dataclass
class CrawlConfig:
    concurrency: int = 8
    timeout: float = 15.0
    max_assets: int = 200
    user_agent: str = DEFAULT_UA
    scope_regex: Optional[re.Pattern] = None
    follow_sourcemaps: bool = True
    follow_webpack_chunks: bool = True
    verbose: bool = False


@dataclass
class CrawlStats:
    fetched: int = 0
    failed: int = 0
    bytes_read: int = 0
    assets_seen: Set[str] = field(default_factory=set)


class Crawler:
    def __init__(self, config: CrawlConfig):
        self.cfg = config
        self.stats = CrawlStats()
        self._sem = asyncio.Semaphore(config.concurrency)

    # -- scope ----------------------------------------------------------------

    def _in_scope(self, url: str, seed_registrable: str) -> bool:
        if self.cfg.scope_regex is not None:
            return bool(self.cfg.scope_regex.search(url))
        try:
            host = urlparse(url).hostname or ""
        except Exception:
            return False
        if not host:
            return False
        return registrable_domain(host) == seed_registrable

    # -- fetch ----------------------------------------------------------------

    async def _fetch(self, client: httpx.AsyncClient, url: str) -> Optional[tuple[str, str]]:
        """Return (text, content_type) or None on failure / oversize."""
        async with self._sem:
            try:
                async with client.stream("GET", url) as r:
                    if r.status_code >= 400:
                        self.stats.failed += 1
                        if self.cfg.verbose:
                            print(f"[--] {r.status_code} {url}")
                        return None
                    ctype = r.headers.get("content-type", "").lower()
                    chunks: list[bytes] = []
                    total = 0
                    async for chunk in r.aiter_bytes():
                        total += len(chunk)
                        if total > MAX_RESPONSE_BYTES:
                            if self.cfg.verbose:
                                print(f"[--] oversize {url}")
                            self.stats.failed += 1
                            return None
                        chunks.append(chunk)
                    body = b"".join(chunks)
                    self.stats.fetched += 1
                    self.stats.bytes_read += total
                    try:
                        text = body.decode("utf-8", errors="replace")
                    except Exception:
                        return None
                    if self.cfg.verbose:
                        print(f"[ok] {url} ({total} bytes)")
                    return text, ctype
            except (httpx.HTTPError, asyncio.TimeoutError) as e:
                self.stats.failed += 1
                if self.cfg.verbose:
                    print(f"[--] error {url}: {e}")
                return None

    # -- discovery ------------------------------------------------------------

    def _extract_script_urls(self, html: str, base_url: str) -> List[str]:
        urls = []
        for m in SCRIPT_SRC.finditer(html):
            src = m.group(1).strip()
            if src.startswith("data:"):
                continue
            urls.append(urljoin(base_url, src))
        return urls

    def _extract_inline_scripts(self, html: str) -> List[str]:
        return [m.group(1) for m in INLINE_SCRIPT.finditer(html)]

    def _extract_webpack_chunks(self, js_text: str, base_url: str) -> List[str]:
        out = []
        for m in WEBPACK_CHUNK.finditer(js_text):
            candidate = m.group(1)
            if not candidate.endswith(".js"):
                continue
            out.append(urljoin(base_url, candidate))
        return out

    def _extract_sourcemap_url(self, js_text: str, base_url: str) -> Optional[str]:
        m = SOURCE_MAP_DIRECTIVE.search(js_text)
        if not m:
            return None
        return urljoin(base_url, m.group(1).strip())

    # -- main loop ------------------------------------------------------------

    async def crawl_one(self, seed_url: str) -> List[Finding]:
        parsed = urlparse(seed_url)
        if not parsed.scheme:
            seed_url = "https://" + seed_url
            parsed = urlparse(seed_url)
        seed_registrable = registrable_domain(parsed.hostname or "")

        queue: asyncio.Queue[tuple[str, str]] = asyncio.Queue()  # (url, kind)
        await queue.put((seed_url, "html"))

        findings: List[Finding] = []
        visited: Set[str] = set()

        headers = {"User-Agent": self.cfg.user_agent, "Accept": "*/*"}
        async with httpx.AsyncClient(
            headers=headers,
            timeout=self.cfg.timeout,
            follow_redirects=True,
            verify=True,
        ) as client:
            while not queue.empty():
                if len(visited) >= self.cfg.max_assets:
                    if self.cfg.verbose:
                        print(f"[!!] max_assets ({self.cfg.max_assets}) reached")
                    break
                url, kind = await queue.get()
                if url in visited:
                    continue
                if not self._in_scope(url, seed_registrable):
                    if self.cfg.verbose:
                        print(f"[..] out-of-scope skip: {url}")
                    continue
                visited.add(url)
                self.stats.assets_seen.add(url)

                result = await self._fetch(client, url)
                if result is None:
                    continue
                text, ctype = result

                # Always run extractor against the body.
                findings.extend(extract(text, url))

                if kind == "html" or "html" in ctype:
                    # Pull <script src> and inline <script>.
                    for s in self._extract_script_urls(text, url):
                        if s not in visited:
                            await queue.put((s, "js"))
                    for inline in self._extract_inline_scripts(text):
                        findings.extend(extract(inline, url + "#inline"))
                else:
                    # Treat as JS. Look for chunks + sourcemap.
                    if self.cfg.follow_webpack_chunks:
                        for c in self._extract_webpack_chunks(text, url):
                            if c not in visited:
                                await queue.put((c, "js"))
                    if self.cfg.follow_sourcemaps:
                        sm = self._extract_sourcemap_url(text, url)
                        if sm and sm not in visited:
                            await queue.put((sm, "map"))

        return findings


async def crawl_targets(seeds: Iterable[str], config: CrawlConfig) -> tuple[List[Finding], CrawlStats]:
    crawler = Crawler(config)
    all_findings: List[Finding] = []
    for seed in seeds:
        all_findings.extend(await crawler.crawl_one(seed))
    # Final dedup pass across seeds.
    seen: Set[tuple[str, str]] = set()
    dedup: List[Finding] = []
    for f in all_findings:
        k = (f.name, f.value)
        if k in seen:
            continue
        seen.add(k)
        dedup.append(f)
    return dedup, crawler.stats
