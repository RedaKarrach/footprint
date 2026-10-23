"""Gravatar: an email address, hashed, is a public profile key. A profile carries a
display name, a location, a bio and links to other accounts; even without a
profile, an avatar tells you the address is registered at Gravatar/WordPress.com.
"""

from __future__ import annotations

import asyncio
import hashlib
import json

from footprint.collectors import Context
from footprint.findings import Confidence, Finding, Pivot
from footprint.http import dig
from footprint.target import Target, mentions

NAME = "gravatar"
DESCRIPTION = "Gravatar profiles and avatars for every likely email address"
OFFLINE = False
PIVOT = True


def email_hash(email: str) -> str:
    return hashlib.md5(email.strip().lower().encode()).hexdigest()  # noqa: S324 - Gravatar's own scheme


async def check(email: str, target: Target, ctx: Context) -> list[Finding]:
    h = email_hash(email)
    r, data = await ctx.http.get_json(f"https://gravatar.com/{h}.json", source="Gravatar")
    if r is None:
        return []
    given = target.is_given("email", email)
    if r.status_code == 200 and data:
        entry = dig(data, "entry.0") or {}
        display = entry.get("displayName") or dig(entry, "name.formatted") or ""
        text = json.dumps(entry, ensure_ascii=False)
        if given:
            conf, why = Confidence.CONFIRMED, "address you gave"
        elif mentions(target.name, text):
            conf, why = Confidence.STRONG, "profile shows the full name"
        else:
            conf, why = Confidence.LEAD, "profile exists; name not on it"
        accounts = [
            {"service": a.get("shortname") or a.get("name") or "", "url": a.get("url", ""), "username": a.get("username", "")}
            for a in entry.get("accounts", [])
            if isinstance(a, dict)
        ]
        urls = [u.get("value") for u in entry.get("urls", []) if isinstance(u, dict) and u.get("value")]
        details = {
            "email": email,
            "display_name": display,
            "username": entry.get("preferredUsername", ""),
            "location": entry.get("currentLocation", ""),
            "about": (entry.get("aboutMe") or "")[:300],
            "profile_url": entry.get("profileUrl", ""),
            "accounts": accounts,
            "urls": urls,
        }
        pivots: list[Pivot] = []
        if conf.rank >= Confidence.STRONG.rank:
            pivots.append(Pivot("email", email, Confidence.STRONG))
            for a in accounts:
                if a["username"]:
                    pivots.append(Pivot("username", a["username"], Confidence.STRONG))
                elif a["url"]:
                    pivots.append(Pivot("url", a["url"], Confidence.STRONG))
            for u in urls:
                pivots.append(Pivot("url", u, Confidence.STRONG))
            if entry.get("preferredUsername"):
                pivots.append(Pivot("username", entry["preferredUsername"], Confidence.STRONG))
            if entry.get("currentLocation"):
                pivots.append(Pivot("location", entry["currentLocation"], Confidence.STRONG))
        ev = why + (f" / {display}" if display else "")
        return [Finding("email", "Gravatar profile", email, "Gravatar", conf, ev, details, pivots, target.pivot_round)]

    # No profile. Does the address at least have an avatar set?
    r2 = await ctx.http.get(f"https://gravatar.com/avatar/{h}?d=404&s=1", source="Gravatar")
    if r2 is not None and r2.status_code == 200:
        conf = Confidence.CONFIRMED if given else Confidence.LEAD
        return [
            Finding(
                "email",
                "Gravatar avatar",
                email,
                "Gravatar",
                conf,
                "the address is registered at Gravatar/WordPress.com (no public profile)",
                {"email": email, "avatar": f"https://gravatar.com/avatar/{h}"},
                [],
                target.pivot_round,
            )
        ]
    return []


def applies(target: Target) -> bool:
    return bool(target.all_emails)


async def run(target: Target, ctx: Context) -> list[Finding]:
    emails = target.all_emails
    done = 0
    out: list[Finding] = []

    async def one(e: str) -> None:
        nonlocal done
        try:
            out.extend(await check(e, target, ctx))
        finally:
            done += 1
            ctx.tick(NAME, done, len(emails))

    ctx.tick(NAME, 0, len(emails))
    await asyncio.gather(*(one(e) for e in emails))
    return out
