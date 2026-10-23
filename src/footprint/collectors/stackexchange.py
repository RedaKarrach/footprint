"""Stack Overflow users whose display name is the target's name. Display names are
not unique, so these stay leads; the location and website on the profile are
usually what settles it.
"""

from __future__ import annotations

from urllib.parse import quote

from footprint.collectors import Context
from footprint.findings import Confidence, Finding
from footprint.target import Target, mentions

NAME = "stackexchange"
DESCRIPTION = "Stack Overflow users with that display name"
OFFLINE = False
PIVOT = False


def applies(target: Target) -> bool:
    return bool(target.name and target.name.last)


async def run(target: Target, ctx: Context) -> list[Finding]:
    assert target.name
    ctx.tick(NAME, 0, 1)
    r, data = await ctx.http.get_json(
        f"https://api.stackexchange.com/2.3/users?inname={quote(target.name.full)}&site=stackoverflow&pagesize=10&order=desc&sort=reputation",
        source="Stack Overflow",
    )
    ctx.tick(NAME, 1, 1)
    if r is None or r.status_code != 200 or not isinstance(data, dict):
        return []
    out: list[Finding] = []
    for u in data.get("items", []):
        display = u.get("display_name") or ""
        if not mentions(target.name, display):
            continue
        details = {
            "display_name": display,
            "location": u.get("location") or "",
            "website": u.get("website_url") or "",
            "reputation": u.get("reputation"),
            "category": "dev",
        }
        ev = f"display name matches / {display}" + (f" / {details['location']}" if details["location"] else "")
        out.append(Finding("profile", "Stack Overflow", u.get("link", ""), "Stack Overflow", Confidence.LEAD, ev, details, [], target.pivot_round))
    return out
