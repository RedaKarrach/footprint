"""Academic work by name, from OpenAlex. Wider than ORCID: it covers most authors
who have ever published, with their institutions, topics, co-authors and ORCID.
"""

from __future__ import annotations

from urllib.parse import quote

from footprint.collectors import Context
from footprint.findings import Confidence, Finding, Pivot
from footprint.target import Target, fold

NAME = "scholar"
DESCRIPTION = "Researchers with that name on OpenAlex, with institutions, fields and ORCID"
OFFLINE = False
PIVOT = False


def applies(target: Target) -> bool:
    return bool(target.name and target.name.last)


async def run(target: Target, ctx: Context) -> list[Finding]:
    assert target.name
    ctx.tick(NAME, 0, 1)
    key = ctx.env.get("OPENALEX_API_KEY")
    suffix = f"&api_key={key}" if key else ""
    r, data = await ctx.http.get_json(
        f"https://api.openalex.org/authors?search={quote(target.name.full)}&per-page=6{suffix}",
        source="OpenAlex",
    )
    ctx.tick(NAME, 1, 1)
    if r is None or r.status_code != 200 or not isinstance(data, dict):
        return []
    out: list[Finding] = []
    target_insts = {fold(target.company)} if target.company else set()
    for a in data.get("results", []):
        display = a.get("display_name") or ""
        if not display or fold(target.name.first) not in fold(display) or fold(target.name.key_tokens[-1]) not in fold(display):
            continue
        insts = [i.get("display_name") for i in (a.get("last_known_institutions") or []) if i.get("display_name")]
        topics = [t.get("display_name") for t in (a.get("topics") or [])[:4] if t.get("display_name")]
        orcid = (a.get("ids") or {}).get("orcid") or a.get("orcid") or ""
        works = a.get("works_count") or 0
        cited = a.get("cited_by_count") or 0
        conf = Confidence.LEAD
        why = "name matches; academic namesakes are common"
        if target.emails and orcid:
            why = "name matches"
        if target_insts and any(fold(i) in target_insts or any(w in fold(i) for w in target_insts) for i in insts):
            conf, why = Confidence.STRONG, "institution matches the company you gave"
        details = {
            "display_name": display,
            "institutions": insts,
            "topics": topics,
            "orcid": orcid,
            "works": works,
            "cited_by": cited,
            "openalex": a.get("id", ""),
        }
        pivots = [Pivot("url", orcid, Confidence.STRONG)] if (orcid and conf.rank >= Confidence.STRONG.rank) else []
        ev = f"{why} / {display}"
        if insts:
            ev += f" / {', '.join(insts[:2])}"
        if works:
            ev += f" / {works} works, cited {cited}"
        if topics:
            ev += f" / {', '.join(topics[:3])}"
        out.append(Finding("identity", "OpenAlex author", orcid or a.get("id", ""), "OpenAlex", conf, ev, details, pivots, target.pivot_round))
    return out
