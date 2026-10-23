"""An organisation by name: its Wikidata entry, its GitHub organisation and the
people who show up there publicly, and its registrations in OpenCorporates.
"""

from __future__ import annotations

from urllib.parse import quote

from footprint.collectors import Context
from footprint.collectors.github import headers as gh_headers
from footprint.findings import Confidence, Finding, Pivot
from footprint.http import dig
from footprint.target import Target, fold

NAME = "company"
DESCRIPTION = "Company by name: Wikidata, GitHub organisation and its public members; OpenCorporates with OPENCORPORATES_API_KEY"
OFFLINE = False
PIVOT = False

API = "https://api.github.com"


def same(a: str, b: str) -> bool:
    fa, fb = fold(a), fold(b)
    return bool(fa and fb) and (fa == fb or fa in fb or fb in fa)


async def wikidata(target: Target, ctx: Context) -> list[Finding]:
    assert target.company
    r, data = await ctx.http.get_json(f"https://www.wikidata.org/w/api.php?action=wbsearchentities&search={quote(target.company)}&language=en&format=json&limit=6", source="Wikidata")
    if r is None or r.status_code != 200 or not isinstance(data, dict):
        return []
    hits = [h for h in data.get("search", []) if same(target.company, h.get("label", ""))]
    if not hits:
        return []
    r2, ents = await ctx.http.get_json(f"https://www.wikidata.org/w/api.php?action=wbgetentities&ids={'|'.join(h['id'] for h in hits[:4])}&props=claims|sitelinks|descriptions&format=json", source="Wikidata")
    if r2 is None or r2.status_code != 200 or not isinstance(ents, dict):
        return []
    out: list[Finding] = []
    for h in hits[:4]:
        ent = dig(ents, f"entities.{h['id']}") or {}
        claims = ent.get("claims") or {}
        kinds = [dig(c, "mainsnak.datavalue.value.id") for c in claims.get("P31") or []]
        if "Q5" in kinds:  # a person, not an organisation
            continue
        website = dig(claims, "P856.0.mainsnak.datavalue.value") or ""
        inception = (dig(claims, "P571.0.mainsnak.datavalue.value.time") or "")[1:11]
        wiki = dig(ent, "sitelinks.enwiki.title")
        desc = h.get("description") or dig(ent, "descriptions.en.value") or ""
        details = {"id": h["id"], "label": h.get("label"), "description": desc, "website": website, "founded": inception, "wikipedia": f"https://en.wikipedia.org/wiki/{quote(wiki.replace(' ', '_'))}" if wiki else ""}
        pivots = []
        if website and not target.domains:
            pivots.append(Pivot("url", website, Confidence.STRONG))
        out.append(Finding("company", "Wikidata", f"https://www.wikidata.org/wiki/{h['id']}", "Wikidata", Confidence.STRONG if same(target.company, h.get("label", "")) else Confidence.LEAD, f"{h.get('label')}: {desc}" + (f" / founded {inception}" if inception else "") + (f" / {website}" if website else ""), details, pivots, target.pivot_round))
    return out


async def github_org(target: Target, ctx: Context) -> list[Finding]:
    assert target.company
    r, data = await ctx.http.get_json(f"{API}/search/users?q={quote(target.company)}+type:org&per_page=5", source="GitHub", headers=gh_headers(ctx))
    if r is None or r.status_code != 200 or not isinstance(data, dict):
        return []
    out: list[Finding] = []
    for item in data.get("items", [])[:3]:
        login = item["login"]
        r2, org = await ctx.http.get_json(f"{API}/orgs/{login}", source="GitHub", headers=gh_headers(ctx))
        if r2 is None or r2.status_code != 200 or not isinstance(org, dict):
            continue
        name = org.get("name") or login
        matched = same(target.company, name) or same(target.company, login) or any(same(d.split(".")[0], login) for d in target.domains)
        conf = Confidence.STRONG if matched else Confidence.LEAD
        r3, members = await ctx.http.get_json(f"{API}/orgs/{login}/public_members?per_page=30", source="GitHub", headers=gh_headers(ctx))
        logins = [m["login"] for m in members] if r3 is not None and r3.status_code == 200 and isinstance(members, list) else []
        details = {"username": login, "display_name": name, "description": (org.get("description") or "")[:200], "website": org.get("blog") or "", "location": org.get("location") or "", "email": org.get("email") or "", "twitter": org.get("twitter_username") or "", "public_repos": org.get("public_repos"), "created": (org.get("created_at") or "")[:10], "public_members": logins, "category": "dev"}
        pivots = []
        if conf == Confidence.STRONG:
            if details["twitter"]:
                pivots.append(Pivot("username", details["twitter"], Confidence.STRONG))
            if details["email"]:
                pivots.append(Pivot("email", details["email"].lower(), Confidence.STRONG))
        why = ("name matches" if matched else "search hit, name differs") + f" / {name}" + (f" / {len(logins)} public members" if logins else "") + (f" / {details['location']}" if details["location"] else "")
        out.append(Finding("company", "GitHub organisation", org.get("html_url") or f"https://github.com/{login}", "GitHub", conf, why, details, pivots, target.pivot_round))
    return out


async def opencorporates(target: Target, ctx: Context) -> list[Finding]:
    assert target.company
    key = ctx.env.get("OPENCORPORATES_API_KEY")
    if not key:
        return []  # the API answers 401 without a key these days; the dorks carry the search link instead
    r, data = await ctx.http.get_json(f"https://api.opencorporates.com/v0.4/companies/search?q={quote(target.company)}&per_page=8&order=score&api_token={key}", source="OpenCorporates")
    if r is None or r.status_code != 200 or not isinstance(data, dict):
        if r is not None and r.status_code in (401, 403, 429):
            ctx.http.errors.append({"source": "OpenCorporates", "url": "api.opencorporates.com", "error": f"refused ({r.status_code}); check OPENCORPORATES_API_KEY"})
        return []
    out: list[Finding] = []
    for item in dig(data, "results.companies") or []:
        c = item.get("company") or {}
        name = c.get("name") or ""
        conf = Confidence.STRONG if same(target.company, name) else Confidence.LEAD
        details = {"name": name, "number": c.get("company_number", ""), "jurisdiction": c.get("jurisdiction_code", ""), "status": c.get("current_status", ""), "incorporated": c.get("incorporation_date", ""), "dissolved": c.get("dissolution_date", ""), "type": c.get("company_type", ""), "address": (c.get("registered_address_in_full") or "")[:200]}
        why = f"{name} / {details['jurisdiction'].upper()} {details['number']}" + (f" / {details['status']}" if details["status"] else "") + (f" / incorporated {details['incorporated']}" if details["incorporated"] else "")
        out.append(Finding("company", "Registered company", c.get("opencorporates_url") or "", "OpenCorporates", conf, why, details, [], target.pivot_round))
    return out[:6]


def applies(target: Target) -> bool:
    return bool(target.company) and target.pivot_round == 0


async def run(target: Target, ctx: Context) -> list[Finding]:
    out: list[Finding] = []
    steps = (wikidata, github_org, opencorporates)
    ctx.tick(NAME, 0, len(steps))
    for i, step in enumerate(steps):
        out += await step(target, ctx)
        ctx.tick(NAME, i + 1, len(steps))
    return out
