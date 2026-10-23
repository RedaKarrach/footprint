"""Does a handle exist on each of the sites in data/sites.json, and does the page
it leads to show the target's name?

Each site entry says how to probe it and how to tell "exists" from "missing".
A handle that exists is a lead. A handle whose page mentions the full name is
strong. A handle the user typed themselves is confirmed.
"""

from __future__ import annotations

import asyncio
import json
import re
from functools import cache
from importlib import resources
from urllib.parse import urlparse

from footprint.collectors import Context
from footprint.findings import Confidence, Finding, Pivot
from footprint.http import BLOCKED, dig, strip_tags, text_of
from footprint.target import Target, mentions

NAME = "usernames"
DESCRIPTION = "Check every likely handle on the sites in sites.json and look for the name on the page"
OFFLINE = False
PIVOT = True

DEFAULT_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,38}$"
_OG_TITLE = re.compile(r'<meta[^>]+property=["\']og:title["\'][^>]+content=["\']([^"\']*)["\']', re.I)
_OG_TITLE_REV = re.compile(r'<meta[^>]+content=["\']([^"\']*)["\'][^>]+property=["\']og:title["\']', re.I)
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


@cache
def sites() -> list[dict]:
    raw = resources.files("footprint.data").joinpath("sites.json").read_text(encoding="utf-8")
    data = json.loads(raw)
    for s in data:
        s.setdefault("kind", "status")
        s.setdefault("category", "other")
        s.setdefault("pattern", DEFAULT_PATTERN)
        s.setdefault("probe", s["url"])
    return data


def page_title(html: str) -> str:
    for rx in (_OG_TITLE, _OG_TITLE_REV, _TITLE):
        m = rx.search(html)
        if m:
            t = m.group(1).replace("<![CDATA[", "").replace("]]>", "")
            return re.sub(r"\s+", " ", t).strip()[:120]
    return ""


def fill(template: str, username: str) -> str:
    return template.replace("{u}", username).replace("{u_lower}", username.lower())


async def check(site: dict, username: str, target: Target, ctx: Context) -> Finding | None:
    if not re.match(site.get("pattern", DEFAULT_PATTERN), username):
        return None
    probe = fill(site.get("probe", site["url"]), username)
    headers = dict(site.get("headers") or {})
    if "api.github.com" in probe:
        from footprint.collectors.github import token

        tok = token(ctx.env)
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
    r = await ctx.http.get(probe, source=site["name"], headers=headers or None)
    if r is None or r.status_code in BLOCKED:
        return None

    kind = site["kind"]
    body = text_of(r, 2_000_000)
    missing_text = fill(site.get("missing_text", ""), username)
    present_text = fill(site.get("present_text", ""), username)
    data = None
    exists = False
    if kind == "json":
        if r.status_code == 200:
            try:
                data = r.json()
            except ValueError:
                data = None
            if data is None:
                exists = False
            elif missing_text and missing_text in body:
                exists = False
            elif site.get("list_path"):
                items = dig(data, site["list_path"])
                exists = bool(items)
                if exists and isinstance(items, list):
                    data = items[0]
            elif site.get("exists_path"):
                exists = bool(dig(data, site["exists_path"]))
            else:
                exists = True
    elif kind == "text":
        exists = r.status_code < 400 and missing_text not in body
    elif kind == "present":
        exists = r.status_code < 400 and present_text in body
    else:  # status
        exists = r.status_code == 200 and not (missing_text and missing_text in body)
    final = urlparse(str(r.url))
    if exists and site.get("missing_url") and site["missing_url"] in final.path:
        exists = False
    if exists and kind != "json" and not site.get("allow_redirect"):
        # A missing profile that redirects to the home or sign-up page still answers
        # 200. The handle has to survive in the final host or path for it to count.
        if username.lower() not in (final.netloc + final.path).lower():
            exists = False
    if not exists:
        return None

    url = fill(site["url"], username)
    display = ""
    extracted: dict[str, str] = {}
    if kind == "json" and data is not None:
        for path in site.get("name_paths", []):
            v = dig(data, path)
            if isinstance(v, str) and v.strip():
                display = v.strip()[:120]
                break
        for label, path in site.get("extract", {}).items():
            v = dig(data, path)
            if isinstance(v, int | float) and not isinstance(v, bool):
                v = str(v)
            if isinstance(v, str) and v.strip():
                extracted[label] = v.strip()[:300]
        haystack = json.dumps(data, ensure_ascii=False)
    else:
        display = page_title(body)
        haystack = strip_tags(body)

    # The handle itself must not count as the name: "linus_torvalds" on a page is
    # not evidence that the page is about Linus Torvalds.
    # Only a handle with separators can fake a match ("norafielding" never matches
    # the word "nora"), so only that kind is scrubbed; a handle that is just a
    # first name stays, or it would erase the name from the page too.
    display_scrubbed = display
    if not username.isalnum():
        scrub = re.compile(re.escape(username), re.I)
        display_scrubbed = scrub.sub(" ", display)
        haystack = scrub.sub(" ", haystack)
    if target.is_given("username", username):
        conf = Confidence.CONFIRMED
        evidence = "handle you gave"
    elif mentions(target.name, display_scrubbed) or mentions(target.name, haystack):
        conf = Confidence.STRONG
        evidence = "page shows the full name"
    else:
        conf = Confidence.LEAD
        evidence = "handle exists; name not seen on the page"
    if display:
        evidence += f" / {display}"

    details = {"username": username, "display_name": display, "category": site["category"], **extracted}
    pivots: list[Pivot] = []
    if conf.rank >= Confidence.STRONG.rank:
        for label, kind_ in site.get("pivots", {}).items():
            v = extracted.get(label)
            if v:
                if kind_ == "username":
                    pivots.append(Pivot("username", v.lstrip("@").split("/")[-1], Confidence.STRONG))
                elif kind_ == "url" and v.startswith(("http://", "https://")):
                    pivots.append(Pivot("url", v, Confidence.STRONG))
                elif kind_ == "email" and "@" in v:
                    pivots.append(Pivot("email", v.lower(), Confidence.STRONG))
    return Finding("profile", site["name"], url, site["name"], conf, evidence, details, pivots, target.pivot_round)


def applies(target: Target) -> bool:
    return bool(target.all_usernames)


async def run(target: Target, ctx: Context) -> list[Finding]:
    handles = target.all_usernames
    jobs = [(s, u) for u in handles for s in sites()]
    done = 0
    total = len(jobs)
    out: list[Finding] = []

    async def one(site: dict, username: str) -> None:
        nonlocal done
        try:
            f = await check(site, username, target, ctx)
            if f:
                out.append(f)
        except Exception as e:  # noqa: BLE001 - one odd site must not sink the module
            ctx.http.errors.append({"source": site["name"], "url": fill(site["probe"], username), "error": f"{type(e).__name__}: {e}"[:200]})
        finally:
            done += 1
            ctx.tick(NAME, done, total)

    ctx.tick(NAME, 0, total)
    await asyncio.gather(*(one(s, u) for s, u in jobs))
    return out
