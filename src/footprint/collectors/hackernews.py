"""Hacker News, through the Algolia search API: posts and comments by a handle, and
threads that name the person. Developers leave a lot of themselves here, over years.
"""

from __future__ import annotations

import html
import re
from urllib.parse import quote

from footprint.collectors import Context
from footprint.findings import Confidence, Finding
from footprint.target import Target, mentions

NAME = "hackernews"
DESCRIPTION = "Hacker News posts by a given handle, and threads that name the person (Algolia)"
OFFLINE = False
PIVOT = True

API = "https://hn.algolia.com/api/v1"


def clean(text: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", "", text or "")).strip()


async def by_author(handle: str, target: Target, ctx: Context) -> list[Finding]:
    r, data = await ctx.http.get_json(f"{API}/search?tags=author_{quote(handle)}&hitsPerPage=1", source="Hacker News")
    if r is None or r.status_code != 200 or not isinstance(data, dict):
        return []
    n = data.get("nbHits") or 0
    if not n:
        return []
    given = target.is_given("username", handle)
    conf = Confidence.CONFIRMED if given else Confidence.LEAD
    sample = (data.get("hits") or [{}])[0]
    title = clean(sample.get("story_title") or sample.get("title") or sample.get("comment_text") or "")[:120]
    return [
        Finding(
            "profile",
            "Hacker News",
            f"https://news.ycombinator.com/user?id={handle}",
            "Hacker News",
            conf,
            ("handle you gave; " if given else "") + f"{n} posts/comments" + (f" / latest: {title}" if title else ""),
            {"username": handle, "posts": n, "category": "dev"},
            [],
            target.pivot_round,
        )
    ]


async def by_name(target: Target, ctx: Context) -> list[Finding]:
    assert target.name
    r, data = await ctx.http.get_json(f"{API}/search?query={quote(target.name.full)}&restrictSearchableAttributes=title,story_text,comment_text&hitsPerPage=20", source="Hacker News")
    if r is None or r.status_code != 200 or not isinstance(data, dict):
        return []
    out: list[Finding] = []
    seen: set[str] = set()
    for hit in data.get("hits", []):
        text = clean(hit.get("comment_text") or hit.get("story_text") or "")
        title = clean(hit.get("title") or hit.get("story_title") or "")
        if not mentions(target.name, text) and not mentions(target.name, title):
            continue
        oid = hit.get("objectID")
        if not oid or oid in seen:
            continue
        seen.add(oid)
        snippet = (text or title)[:200]
        out.append(
            Finding(
                "mention",
                title or "Hacker News thread",
                f"https://news.ycombinator.com/item?id={oid}",
                "Hacker News",
                Confidence.LEAD,
                "the full name appears in the thread",
                {"snippet": snippet, "author": hit.get("author", ""), "date": (hit.get("created_at") or "")[:10]},
                [],
                target.pivot_round,
            )
        )
        if len(out) >= 6:
            break
    return out


def applies(target: Target) -> bool:
    return bool(target.all_usernames) or bool(target.name and target.name.last)


async def run(target: Target, ctx: Context) -> list[Finding]:
    handles = [h for h in target.all_usernames if re.fullmatch(r"[A-Za-z0-9_-]{2,15}", h)]
    total = len(handles) + (1 if target.name and target.name.last and target.pivot_round == 0 else 0)
    done = 0
    ctx.tick(NAME, 0, total or 1)
    out: list[Finding] = []
    for h in handles:
        out += await by_author(h, target, ctx)
        done += 1
        ctx.tick(NAME, done, total or 1)
    if target.name and target.name.last and target.pivot_round == 0:
        out += await by_name(target, ctx)
        ctx.tick(NAME, total, total or 1)
    return out
