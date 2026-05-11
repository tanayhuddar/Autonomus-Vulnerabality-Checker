import asyncio
from collections import deque
from html.parser import HTMLParser
import re
from urllib.parse import urljoin, urlsplit, urlunsplit

import aiohttp

from scanner import config


def _normalize_same_origin(url, origin_scheme, origin_netloc):
    parts = urlsplit(url)
    if parts.scheme and parts.scheme not in {"http", "https"}:
        return None
    scheme = parts.scheme or origin_scheme
    netloc = parts.netloc or origin_netloc
    if netloc != origin_netloc:
        return None
    path = parts.path or "/"
    if len(path) > 1024:
        return None
    query = parts.query or ""
    return urlunsplit((scheme, netloc, path, query, ""))


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and "href" in a:
            self.links.append(a.get("href"))
        elif tag == "form" and "action" in a:
            self.links.append(a.get("action"))
        elif tag == "link" and "href" in a:
            self.links.append(a.get("href"))
        elif tag == "script" and "src" in a:
            self.links.append(a.get("src"))


async def _fetch_html(session, url, budget=None):
    if budget is not None and not budget.allow_request():
        return ""
    try:
        async with session.get(url, allow_redirects=False) as resp:
            ct = (resp.headers.get("Content-Type") or "").lower()
            if "text/html" not in ct and "application/xhtml" not in ct:
                return ""
            data = await resp.content.read(config.MAX_RESPONSE_BYTES)
            charset = resp.charset or "utf-8"
            try:
                return data.decode(charset, errors="ignore")
            except Exception:
                return data.decode("utf-8", errors="ignore")
    except Exception:
        return ""


async def _fetch_text(session, url, budget=None):
    if budget is not None and not budget.allow_request():
        return ""
    try:
        async with session.get(url, allow_redirects=False) as resp:
            data = await resp.content.read(config.MAX_RESPONSE_BYTES)
            charset = resp.charset or "utf-8"
            try:
                return data.decode(charset, errors="ignore")
            except Exception:
                return data.decode("utf-8", errors="ignore")
    except Exception:
        return ""


async def crawl(start_url, session=None, budget=None):
    start_parts = urlsplit(start_url)
    origin_scheme = start_parts.scheme
    origin_netloc = start_parts.netloc
    base = urlunsplit((origin_scheme, origin_netloc, "", "", ""))

    close_session = False
    if session is None:
        timeout = aiohttp.ClientTimeout(total=config.TIMEOUT)
        session = aiohttp.ClientSession(timeout=timeout, headers={"User-Agent": config.USER_AGENT})
        close_session = True

    seen_pages = set()
    endpoints = []

    start_norm = urlunsplit((origin_scheme, origin_netloc, start_parts.path or "/", start_parts.query or "", ""))
    q = deque([start_norm])

    seed_urls = []
    base_robots = urlunsplit((origin_scheme, origin_netloc, "/robots.txt", "", ""))
    base_sitemap = urlunsplit((origin_scheme, origin_netloc, "/sitemap.xml", "", ""))
    seed_urls.append(base_robots)
    seed_urls.append(base_sitemap)

    robots = await _fetch_text(session, base_robots, budget=budget)
    if robots:
        sitemap_urls = []
        path_urls = []
        for raw in robots.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            low = line.lower()
            if low.startswith("sitemap:"):
                v = line.split(":", 1)[1].strip()
                if v:
                    sitemap_urls.append(v)
            if low.startswith("allow:") or low.startswith("disallow:"):
                v = line.split(":", 1)[1].strip()
                if v and v.startswith("/") and len(v) <= 1024:
                    path_urls.append(urlunsplit((origin_scheme, origin_netloc, v, "", "")))

        for su in sitemap_urls:
            norm = _normalize_same_origin(su, origin_scheme, origin_netloc)
            if norm:
                seed_urls.append(norm)
        seed_urls.extend(path_urls)

    sitemap_text = await _fetch_text(session, base_sitemap, budget=budget)
    if sitemap_text:
        for m in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", sitemap_text, flags=re.IGNORECASE):
            norm = _normalize_same_origin(m.strip(), origin_scheme, origin_netloc)
            if norm:
                seed_urls.append(norm)

    for u in seed_urls:
        if u and u not in q:
            q.append(u)

    sem = asyncio.Semaphore(6)

    async def process_page(page_url):
        async with sem:
            html = await _fetch_html(session, page_url, budget=budget)
        if not html:
            return []
        parser = _LinkParser()
        try:
            parser.feed(html)
        except Exception:
            return []
        out = []
        for raw in parser.links:
            if not raw:
                continue
            joined = urljoin(page_url, raw)
            norm = _normalize_same_origin(joined, origin_scheme, origin_netloc)
            if norm:
                out.append(norm)
        return out

    try:
        while q and len(seen_pages) < int(config.MAX_PAGES):
            current = q.popleft()
            if current in seen_pages:
                continue
            seen_pages.add(current)

            parts = urlsplit(current)
            ep = parts.path or "/"
            if parts.query:
                ep = ep + "?" + parts.query
            if ep not in endpoints:
                endpoints.append(ep)

            links = await process_page(current)
            for link in links:
                if link not in seen_pages and len(seen_pages) + len(q) < int(config.MAX_PAGES) * 3:
                    q.append(link)

    finally:
        if close_session:
            await session.close()

    return {"base": base, "host": start_parts.hostname or "", "netloc": origin_netloc, "endpoints": endpoints}
