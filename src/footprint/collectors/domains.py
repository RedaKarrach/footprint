"""Personal domains: does firstlast.com (and friends) exist, and does it carry the
name? Also looks at any site another collector pointed to, and at the company
mail domain when one was given.
"""

from __future__ import annotations

import asyncio
import re
from urllib.parse import urlparse

import dns.asyncresolver
import dns.exception

from footprint.collectors import Context
from footprint.findings import Confidence, Finding, Pivot
from footprint.http import strip_tags, text_of
from footprint.target import PARTICLES, Target, mentions, slug

NAME = "domains"
DESCRIPTION = "Personal domains that resolve (firstlast.com and friends), and the sites other finds link to"
OFFLINE = False
PIVOT = True

TLDS = ["com", "me", "dev", "io", "net", "org"]
PARKED = re.compile(r"(domain (is )?for sale|parked|buy this domain|this domain is (available|registered)|godaddy|sedo|dan\.com|afternic|hugedomains)", re.I)
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def hosts(target: Target) -> list[str]:
    if not (target.name and target.name.last):
        return []
    f = slug(target.name.first)
    last = "".join(slug(p) for p in target.name.last.split() if p.lower() not in PARTICLES) or slug(target.name.last)
    if not f or not last:
        return []
    labels = [f"{f}{last}", f"{f}-{last}", f"{last}{f}", f"{f}{last[:1]}", f"{f[:1]}{last}"]
    tlds = list(TLDS)
    if target.country and len(target.country) == 2 and target.country.lower() not in tlds:
        tlds.append(target.country.lower())
    seen: list[str] = []
    for label in labels:
        for tld in tlds:
            h = f"{label}.{tld}"
            if h not in seen:
                seen.append(h)
    return seen


async def resolves(host: str, resolver: dns.asyncresolver.Resolver) -> bool:
    for rtype in ("A", "AAAA", "CNAME"):
        try:
            await resolver.resolve(host, rtype)
            return True
        except (dns.exception.DNSException, OSError):
            continue
    return False


async def look(url: str, target: Target, ctx: Context, *, guessed: bool) -> Finding | None:
    asked = urlparse(url).netloc
    r = await ctx.http.get(url, source="domains")
    if r is None:
        if guessed and url.startswith("https://"):
            r = await ctx.http.get("http://" + url[len("https://") :], source="domains")
        if r is None:
            if guessed:
                host = urlparse(url).netloc
                return Finding("domain", "Domain resolves, site unreachable", host, "domains", Confidence.INFO, "DNS answers but nothing served; registered at least", {"host": host}, [], target.pivot_round)
            return None
    body = text_of(r, 300_000)
    m = _TITLE.search(body)
    title = re.sub(r"\s+", " ", m.group(1)).strip()[:120] if m else ""
    host = asked if guessed else urlparse(str(r.url)).netloc
    # "linustorvalds.com is for sale" is not the name on a page: drop the host label first.
    label = re.escape(host.split(":")[0].removeprefix("www.").split(".")[0])
    scrub = re.compile(rf"{label}\.[a-z]+", re.I)
    text = scrub.sub(" ", strip_tags(body))
    title = scrub.sub(" ", title).strip()
    if r.status_code >= 400:
        if guessed:
            return Finding("domain", "Domain registered", host, "domains", Confidence.INFO, f"answers HTTP {r.status_code}", {"host": host, "status": r.status_code}, [], target.pivot_round)
        return None
    if PARKED.search(title + " " + text[:2000]):
        return Finding("domain", "Domain registered, parked", host, "domains", Confidence.INFO, title or "parking page", {"host": host, "title": title, "final_url": str(r.url)}, [], target.pivot_round) if guessed else None
    if mentions(target.name, title) or mentions(target.name, text):
        return Finding(
            "domain",
            "Personal site" if guessed else "Linked site",
            str(r.url),
            "domains",
            Confidence.STRONG,
            f"page shows the full name / {title}" if title else "page shows the full name",
            {"host": host, "title": title, "excerpt": text[:300]},
            [Pivot("url", str(r.url), Confidence.STRONG)] if guessed else [],
            target.pivot_round,
        )
    if guessed:
        return Finding("domain", "Domain registered, name not on the page", host, "domains", Confidence.LEAD, title or "a site is served; the name is not on its front page", {"host": host, "title": title}, [], target.pivot_round)
    return Finding("domain", "Linked site", str(r.url), "domains", Confidence.LEAD, f"found via another profile; name not on the front page / {title}" if title else "found via another profile; name not on the front page", {"host": host, "title": title}, [], target.pivot_round)


async def rdap(host: str, ctx: Context) -> dict:
    r, data = await ctx.http.get_json(f"https://rdap.org/domain/{host}", source="RDAP")
    if r is None or r.status_code != 200 or not isinstance(data, dict):
        return {}
    out: dict = {}
    for ev in data.get("events", []):
        if ev.get("eventAction") == "registration":
            out["registered"] = (ev.get("eventDate") or "")[:10]
        if ev.get("eventAction") == "expiration":
            out["expires"] = (ev.get("eventDate") or "")[:10]
    for ent in data.get("entities", []):
        if "registrar" in ent.get("roles", []):
            for v in ent.get("vcardArray", [None, []])[1] or []:
                if v and v[0] == "fn":
                    out["registrar"] = v[3]
    return out


def applies(target: Target) -> bool:
    return bool(hosts(target)) or bool(target.urls)


async def run(target: Target, ctx: Context) -> list[Finding]:
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = 4.0
    out: list[Finding] = []
    guessed = hosts(target) if target.pivot_round == 0 else []
    linked = [u for u in target.urls if u.startswith(("http://", "https://"))]
    total = len(guessed) + len(linked)
    done = 0
    ctx.tick(NAME, 0, total or 1)

    async def one_guess(host: str) -> None:
        nonlocal done
        try:
            if await resolves(host, resolver):
                f = await look(f"https://{host}", target, ctx, guessed=True)
                if f:
                    if f.confidence.rank >= Confidence.STRONG.rank:
                        f.details.update(await rdap(host, ctx))
                    out.append(f)
        finally:
            done += 1
            ctx.tick(NAME, done, total or 1)

    async def one_link(url: str) -> None:
        nonlocal done
        try:
            f = await look(url, target, ctx, guessed=False)
            if f:
                out.append(f)
        finally:
            done += 1
            ctx.tick(NAME, done, total or 1)

    jobs = [one_guess(h) for h in guessed] + [one_link(u) for u in linked]
    await asyncio.gather(*jobs)
    return out
