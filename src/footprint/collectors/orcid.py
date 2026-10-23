"""ORCID: researchers and their institutions, by given and family name."""

from __future__ import annotations

from urllib.parse import quote

from footprint.collectors import Context
from footprint.findings import Confidence, Finding
from footprint.target import Target, fold

NAME = "orcid"
DESCRIPTION = "Researchers with that name on ORCID, with their institutions"
OFFLINE = False
PIVOT = False


def applies(target: Target) -> bool:
    return bool(target.name and target.name.last)


async def run(target: Target, ctx: Context) -> list[Finding]:
    assert target.name
    ctx.tick(NAME, 0, 1)
    q = quote(f'given-names:"{target.name.first}" AND family-name:"{target.name.last}"')
    r, data = await ctx.http.get_json(
        f"https://pub.orcid.org/v3.0/expanded-search/?q={q}&rows=8", source="ORCID", headers={"Accept": "application/json"}
    )
    ctx.tick(NAME, 1, 1)
    if r is None or r.status_code != 200 or not isinstance(data, dict):
        return []
    out: list[Finding] = []
    target_emails = {e.lower() for e in target.emails}
    for res in data.get("expanded-result") or []:
        oid = res.get("orcid-id")
        if not oid:
            continue
        given = res.get("given-names") or ""
        family = res.get("family-names") or ""
        insts = [i for i in (res.get("institution-name") or []) if i]
        emails = [e.lower() for e in (res.get("email") or []) if e]
        conf = Confidence.LEAD
        why = "name matches; could be a namesake"
        if target_emails & set(emails):
            conf, why = Confidence.CONFIRMED, "lists an address you gave"
        elif target.company and any(fold(target.company) in fold(i) or fold(i) in fold(target.company) for i in insts):
            conf, why = Confidence.STRONG, "institution matches the company you gave"
        out.append(
            Finding(
                "identity",
                "ORCID researcher",
                f"https://orcid.org/{oid}",
                "ORCID",
                conf,
                f"{why} / {given} {family}" + (f" / {', '.join(insts[:3])}" if insts else ""),
                {"id": oid, "display_name": f"{given} {family}".strip(), "institutions": insts, "emails": emails, "other_names": res.get("other-name") or []},
                [],
                target.pivot_round,
            )
        )
    return out
