"""Bluesky's public API searches profiles by display name without a login."""

from __future__ import annotations

from urllib.parse import quote

from footprint.collectors import Context
from footprint.findings import Confidence, Finding, Pivot
from footprint.target import Target, mentions

NAME = "bluesky"
DESCRIPTION = "Bluesky profiles whose display name matches"
OFFLINE = False
PIVOT = False


def applies(target: Target) -> bool:
    return bool(target.name and target.name.last)


async def run(target: Target, ctx: Context) -> list[Finding]:
    assert target.name
    ctx.tick(NAME, 0, 1)
    r, data = await ctx.http.get_json(
        f"https://public.api.bsky.app/xrpc/app.bsky.actor.searchActors?q={quote(target.name.full)}&limit=20",
        source="Bluesky",
    )
    ctx.tick(NAME, 1, 1)
    if r is None or r.status_code != 200 or not isinstance(data, dict):
        return []
    out: list[Finding] = []
    for a in data.get("actors", []):
        display = a.get("displayName") or ""
        if not mentions(target.name, display):
            continue
        handle = a.get("handle") or ""
        pivots = []
        if handle and not handle.endswith(".bsky.social"):
            pivots.append(Pivot("url", f"https://{handle}", Confidence.STRONG))
        out.append(
            Finding(
                "profile",
                "Bluesky",
                f"https://bsky.app/profile/{handle}",
                "Bluesky",
                Confidence.STRONG,
                f"display name matches / {display}",
                {"username": handle, "display_name": display, "bio": (a.get("description") or "")[:300], "category": "social"},
                pivots,
                target.pivot_round,
            )
        )
    return out
