"""Web search for the name, the number, and the two together. Bing and Mojeek
answer scripts; DuckDuckGo now asks for a CAPTCHA and is off by default. Only
results that actually contain the name or the number are kept; a result with
both is strong, one with either is a lead.
"""

from __future__ import annotations

import asyncio
import html
import re
from urllib.parse import parse_qs, quote_plus, unquote, urlparse

from footprint.collectors import Context
from footprint.collectors.phone import parse as parse_phone
from footprint.collectors.phone import search_variants
from footprint.findings import Confidence, Finding
from footprint.target import Target, fold, mentions

NAME = "search"
DESCRIPTION = "Bing and Mojeek results that contain the name, the number, or both"
OFFLINE = False
PIVOT = False

PAUSE = 1.2  # seconds between queries on one engine; faster gets you blocked

_DDG_RESULT = re.compile(r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>', re.S)
_DDG_SNIPPET = re.compile(r'<a[^>]+class="result__snippet"[^>]*>(.*?)</a>', re.S)
_LITE_RESULT = re.compile(r'<a[^>]+rel="nofollow"[^>]+href="([^"]+)"[^>]+class="result-link"[^>]*>(.*?)</a>', re.S)
_LITE_SNIPPET = re.compile(r'<td class="result-snippet">(.*?)</td>', re.S)
_BING_ITEM = re.compile(r'<li class="b_algo"[^>]*>(.*?)</li>', re.S)
_BING_LINK = re.compile(r'<h2[^>]*><a[^>]+href="([^"]+)"[^>]*>(.*?)</a></h2>', re.S)
_BING_SNIP = re.compile(r"<p[^>]*>(.*?)</p>", re.S)


def clean(s: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", "", s)).strip()


def unwrap_ddg(href: str) -> str:
    if href.startswith("//"):
        href = "https:" + href
    u = urlparse(href)
    if u.netloc.endswith("duckduckgo.com") and u.path.startswith("/l/"):
        return unquote(parse_qs(u.query).get("uddg", [href])[0])
    return href


def queries(target: Target) -> list[tuple[str, str]]:
    """(label, query) pairs, most useful first."""
    out: list[tuple[str, str]] = []
    name = target.name.full if target.name and target.name.last else None
    variants: list[str] = []
    if target.phone:
        num = parse_phone(target.phone, target.country)
        if num:
            variants = search_variants(num)
    if name:
        out.append(("name", f'"{name}"'))
        if variants:
            out.append(("name+phone", f'"{name}" "{variants[0]}"'))
        if target.location:
            out.append(("name+place", f'"{name}" "{target.location}"'))
        out.append(("name linkedin", f'"{name}" site:linkedin.com'))
        out.append(("name social", f'"{name}" (site:facebook.com OR site:instagram.com OR site:x.com OR site:tiktok.com)'))
        if target.company:
            out.append(("name+company", f'"{name}" "{target.company}"'))
    if target.company and not name:
        out.append(("company", f'"{target.company}"'))
        out.append(("company linkedin", f'"{target.company}" site:linkedin.com/company'))
        out.append(("company news", f'"{target.company}" (news OR announces OR raises OR acquires)'))
    for d in target.domains[:2]:
        out.append(("domain", f'"{d}" -site:{d}'))
        out.append(("domain emails", f'"@{d}"'))
    for ip in target.ips[:2]:
        out.append(("ip", f'"{ip}"'))
    for v in variants[:3]:
        out.append(("phone", f'"{v}"'))
    for e in target.emails[:2]:
        out.append(("email", f'"{e}"'))
    for u in target.usernames[:2]:
        out.append(("handle", f'"{u.lstrip("@")}"'))
    return out[:10]


async def ddg(q: str, ctx: Context) -> list[tuple[str, str, str]] | None:
    r = await ctx.http.post("https://html.duckduckgo.com/html/", source="DuckDuckGo", data={"q": q, "kl": "wt-wt"})
    if r is None:
        return None
    body = r.text
    if r.status_code != 200 or "anomaly" in body[:3000].lower() or "challenge" in body[:3000].lower():
        r = await ctx.http.get(f"https://lite.duckduckgo.com/lite/?q={quote_plus(q)}", source="DuckDuckGo")
        if r is None or r.status_code != 200:
            return None
        body = r.text
        links = _LITE_RESULT.findall(body)
        snippets = _LITE_SNIPPET.findall(body)
    else:
        links = _DDG_RESULT.findall(body)
        snippets = _DDG_SNIPPET.findall(body)
    out = []
    for i, (href, title) in enumerate(links):
        snippet = clean(snippets[i]) if i < len(snippets) else ""
        out.append((unwrap_ddg(html.unescape(href)), clean(title), snippet))
    return out


_RSS_ITEM = re.compile(r"<item>(.*?)</item>", re.S)
_RSS_FIELD = {k: re.compile(rf"<{k}>(.*?)</{k}>", re.S) for k in ("title", "link", "description")}


async def bing(q: str, ctx: Context) -> list[tuple[str, str, str]] | None:
    """Bing's RSS output: the same results as the page, without the tracking links."""
    r = await ctx.http.get(f"https://www.bing.com/search?q={quote_plus(q)}&format=rss&count=20", source="Bing")
    if r is None or r.status_code != 200 or "<rss" not in r.text[:500]:
        return None
    out = []
    for item in _RSS_ITEM.findall(r.text):
        f = {k: (rx.search(item).group(1) if rx.search(item) else "") for k, rx in _RSS_FIELD.items()}
        if f["link"]:
            out.append((html.unescape(f["link"]).strip(), clean(f["title"]), clean(f["description"])))
    return out


_MOJEEK_ITEM = re.compile(r'<li[^>]*class="r[^"]*"[^>]*>(.*?)</li>', re.S)
_MOJEEK_LINK = re.compile(r'<a[^>]+href="(https?://[^"]+)"[^>]*class="ob"[^>]*>(.*?)</a>', re.S)
_MOJEEK_SNIP = re.compile(r'<p class="s">(.*?)</p>', re.S)


async def mojeek(q: str, ctx: Context) -> list[tuple[str, str, str]] | None:
    r = await ctx.http.get(f"https://www.mojeek.com/search?q={quote_plus(q)}", source="Mojeek", headers={"Accept": "text/html"})
    if r is None or r.status_code != 200:
        return None
    out = []
    for item in _MOJEEK_ITEM.findall(r.text):
        m = _MOJEEK_LINK.search(item)
        if not m:
            continue
        s = _MOJEEK_SNIP.search(item)
        out.append((html.unescape(m.group(1)), clean(m.group(2)), clean(s.group(1)) if s else ""))
    return out


ENGINES = {"bing": ("Bing", bing), "mojeek": ("Mojeek", mojeek), "ddg": ("DuckDuckGo", ddg)}


def phone_digits(target: Target) -> str:
    if not target.phone:
        return ""
    num = parse_phone(target.phone, target.country)
    if not num:
        return ""
    return str(num.national_number)


def score(target: Target, title: str, snippet: str, url: str, digits: str) -> tuple[Confidence | None, str]:
    text = f"{title} {snippet}"
    has_name = mentions(target.name, text)
    has_phone = bool(digits) and digits[-7:] in re.sub(r"\D", "", text)
    has_email = any(e.lower() in fold(text) for e in target.emails)
    has_handle = any(h.lstrip("@").lower() in fold(text + " " + url) for h in target.usernames)
    has_company = bool(target.company) and fold(target.company) in fold(text)
    has_domain = any(d.lower() in fold(text + " " + url) for d in target.domains)
    has_ip = any(ip in text for ip in target.ips)
    if has_name and (has_phone or has_email):
        return Confidence.STRONG, "name and " + ("number" if has_phone else "address") + " on the same page"
    if has_phone:
        return Confidence.LEAD, "the number appears on the page"
    if has_email:
        return Confidence.LEAD, "the address appears on the page"
    if has_name:
        return Confidence.LEAD, "the full name appears on the page"
    if has_handle:
        return Confidence.LEAD, "the handle appears on the page"
    if has_ip:
        return Confidence.LEAD, "the address appears on the page"
    if has_domain and not urlparse(url).netloc.endswith(tuple(target.domains)):
        return Confidence.LEAD, "the domain is mentioned on another site"
    if has_company:
        return Confidence.LEAD, "the company is named on the page"
    return None, ""


def applies(target: Target) -> bool:
    return bool(queries(target))


async def run(target: Target, ctx: Context) -> list[Finding]:
    qs = queries(target)
    engines = [ENGINES[e] for e in ctx.engines if e in ENGINES]
    total = len(qs) * len(engines)
    done = 0
    digits = phone_digits(target)
    best: dict[str, Finding] = {}
    ctx.tick(NAME, 0, total)

    async def one_engine(label: str, fn) -> None:  # noqa: ANN001
        nonlocal done
        dead = False
        for qlabel, q in qs:
            if dead:
                done += 1
                ctx.tick(NAME, done, total)
                continue
            results = await fn(q, ctx)
            done += 1
            ctx.tick(NAME, done, total)
            if results is None:
                dead = True
                ctx.http.errors.append({"source": label, "url": q, "error": "engine refused the query (blocked or rate-limited); remaining queries skipped"})
                continue
            for url, title, snippet in results[:15]:
                if not url.startswith("http"):
                    continue
                conf, why = score(target, title, snippet, url, digits)
                if conf is None:
                    continue
                f = Finding(
                    "mention",
                    title[:120] or url,
                    url,
                    label,
                    conf,
                    why,
                    {"query": q, "kind": qlabel, "snippet": snippet[:300], "engine": label},
                    [],
                    target.pivot_round,
                )
                cur = best.get(url.lower().rstrip("/"))
                if cur is None or f.confidence.rank > cur.confidence.rank:
                    best[url.lower().rstrip("/")] = f
            await asyncio.sleep(PAUSE)

    await asyncio.gather(*(one_engine(label, fn) for label, fn in engines))
    return list(best.values())
