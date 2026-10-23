"""Wikidata: is there a notable person with this name? A hit is a lead, since
namesakes are common; the description usually settles it in a second.
"""

from __future__ import annotations

from urllib.parse import quote

from footprint.collectors import Context
from footprint.findings import Confidence, Finding
from footprint.http import dig
from footprint.target import Target, mentions

NAME = "wikidata"
DESCRIPTION = "Notable people with that name on Wikidata and Wikipedia"
OFFLINE = False
PIVOT = False

API = "https://www.wikidata.org/w/api.php"


def applies(target: Target) -> bool:
    return bool(target.name and target.name.last)


async def run(target: Target, ctx: Context) -> list[Finding]:
    assert target.name
    ctx.tick(NAME, 0, 2)
    r, data = await ctx.http.get_json(
        f"{API}?action=wbsearchentities&search={quote(target.name.full)}&language=en&format=json&limit=8", source="Wikidata"
    )
    ctx.tick(NAME, 1, 2)
    if r is None or r.status_code != 200 or not isinstance(data, dict):
        return []
    hits = [h for h in data.get("search", []) if mentions(target.name, h.get("label", ""))]
    if not hits:
        ctx.tick(NAME, 2, 2)
        return []
    ids = "|".join(h["id"] for h in hits)
    r2, ents = await ctx.http.get_json(f"{API}?action=wbgetentities&ids={ids}&props=claims|sitelinks|descriptions&format=json", source="Wikidata")
    ctx.tick(NAME, 2, 2)
    if r2 is None or r2.status_code != 200 or not isinstance(ents, dict):
        return []
    out: list[Finding] = []
    for h in hits:
        ent = dig(ents, f"entities.{h['id']}") or {}
        kinds = [dig(c, "mainsnak.datavalue.value.id") for c in dig(ent, "claims.P31") or []]
        if "Q5" not in kinds:  # not a human
            continue
        desc = h.get("description") or dig(ent, "descriptions.en.value") or ""
        wiki = dig(ent, "sitelinks.enwiki.title")
        details = {"id": h["id"], "description": desc, "wikipedia": f"https://en.wikipedia.org/wiki/{quote(wiki.replace(' ', '_'))}" if wiki else ""}
        out.append(
            Finding(
                "identity",
                "Wikidata person",
                f"https://www.wikidata.org/wiki/{h['id']}",
                "Wikidata",
                Confidence.LEAD,
                f"{h.get('label')}: {desc}" if desc else h.get("label", ""),
                details,
                [],
                target.pivot_round,
            )
        )
    return out
