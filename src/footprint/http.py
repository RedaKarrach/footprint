"""One HTTP client for the whole run: a browser-like User-Agent, a concurrency cap,
timeouts, and an error list instead of exceptions. A site that is down or blocks
us is reported at the end; it never stops the run.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/130.0.0.0 Safari/537.36"
)
BLOCKED = {401, 403, 405, 406, 418, 429, 503, 999}


class Http:
    def __init__(
        self,
        timeout: float = 12.0,
        concurrency: int = 24,
        proxy: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.client = httpx.AsyncClient(
            headers={"User-Agent": USER_AGENT, "Accept-Language": "en-US,en;q=0.8", "Accept": "*/*"},
            timeout=httpx.Timeout(timeout, connect=min(timeout, 8.0)),
            follow_redirects=True,
            proxy=proxy,
            max_redirects=6,
            transport=transport,
        )
        self.sem = asyncio.Semaphore(concurrency)
        self.errors: list[dict] = []
        self.checks = 0
        self.blocked: dict[str, int] = {}

    async def request(self, method: str, url: str, *, source: str, **kw: Any) -> httpx.Response | None:
        """Perform a request. Returns None (and records why) on a network error."""
        async with self.sem:
            self.checks += 1
            try:
                r = await self.client.request(method, url, **kw)
            except httpx.HTTPError as e:
                self.errors.append({"source": source, "url": url, "error": f"{type(e).__name__}: {e}"[:200]})
                return None
            except Exception as e:  # noqa: BLE001 - a bad site must never kill the run
                self.errors.append({"source": source, "url": url, "error": f"{type(e).__name__}: {e}"[:200]})
                return None
        if r.status_code in BLOCKED:
            self.blocked[source] = self.blocked.get(source, 0) + 1
        return r

    async def get(self, url: str, *, source: str, **kw: Any) -> httpx.Response | None:
        return await self.request("GET", url, source=source, **kw)

    async def post(self, url: str, *, source: str, **kw: Any) -> httpx.Response | None:
        return await self.request("POST", url, source=source, **kw)

    async def get_json(self, url: str, *, source: str, **kw: Any) -> tuple[httpx.Response | None, Any]:
        r = await self.get(url, source=source, **kw)
        if r is None:
            return None, None
        try:
            return r, r.json()
        except (json.JSONDecodeError, ValueError):
            return r, None

    async def close(self) -> None:
        await self.client.aclose()


def dig(obj: Any, path: str, default: Any = None) -> Any:
    """Walk a dotted path through dicts and lists: dig(d, 'data.users.0.name')."""
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return default
        if cur is None:
            return default
    return cur


def text_of(r: httpx.Response | None, limit: int = 400_000) -> str:
    if r is None:
        return ""
    try:
        return r.text[:limit]
    except Exception:  # noqa: BLE001
        return ""


def strip_tags(html: str) -> str:
    """Rough text of an HTML page: tags, scripts and styles removed, entities left alone."""
    import re

    html = re.sub(r"(?is)<(script|style|noscript)[^>]*>.*?</\1>", " ", html)
    html = re.sub(r"(?s)<[^>]+>", " ", html)
    return re.sub(r"\s+", " ", html).strip()
