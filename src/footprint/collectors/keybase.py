"""Keybase: people prove ownership of their other accounts there, so one hit hands
you a verified list of Twitter, GitHub, Reddit, Hacker News handles and websites.
Searchable by full name and by handle, no key needed.
"""

from __future__ import annotations

from urllib.parse import quote

from footprint.collectors import Context
from footprint.findings import Confidence, Finding, Pivot
from footprint.http import dig
from footprint.target import Target, mentions

NAME = "keybase"
DESCRIPTION = "Keybase users with that name or handle, and the accounts they proved they own"
OFFLINE = False
PIVOT = True

API = "https://keybase.io/_/api/1.0"
SERVICES = ("twitter", "github", "reddit", "hackernews", "facebook", "mastodon")


def _finding(username: str, full_name: str, conf: Confidence, why: str, proofs: list[dict], location: str, bio: str, target: Target) -> Finding:
    pivots: list[Pivot] = []
    if conf.rank >= Confidence.STRONG.rank:
        for p in proofs:
            if p["service"] in SERVICES and p["handle"]:
                pivots.append(Pivot("username", p["handle"], Confidence.STRONG))
            elif p["service"] in ("dns", "generic_web_site", "web") and p["handle"]:
                host = p["handle"]
                pivots.append(Pivot("url", host if host.startswith("http") else f"https://{host}", Confidence.STRONG))
        if location:
            pivots.append(Pivot("location", location, Confidence.STRONG))
    details = {"username": username, "display_name": full_name, "location": location, "bio": bio[:300], "proofs": proofs, "category": "identity"}
    ev = why + (f" / {full_name}" if full_name else "")
    if proofs:
        ev += " / proofs: " + ", ".join(f"{p['service']}:{p['handle']}" for p in proofs[:6])
    return Finding("identity", "Keybase", f"https://keybase.io/{username}", "Keybase", conf, ev, details, pivots, target.pivot_round)


async def by_name(target: Target, ctx: Context) -> list[Finding]:
    assert target.name
    r, data = await ctx.http.get_json(f"{API}/user/autocomplete.json?q={quote(target.name.full)}", source="Keybase")
    if r is None or r.status_code != 200 or not isinstance(data, dict):
        return []
    out: list[Finding] = []
    for comp in data.get("completions", [])[:10]:
        c = comp.get("components") or {}
        username = dig(c, "username.val") or ""
        full = dig(c, "full_name.val") or ""
        if not username or not mentions(target.name, full):
            continue
        proofs = [{"service": s, "handle": dig(c, f"{s}.val")} for s in SERVICES if dig(c, f"{s}.val")]
        for w in c.get("websites") or []:
            if isinstance(w, dict) and w.get("val"):
                proofs.append({"service": "web", "handle": w["val"]})
        out.append(_finding(username, full, Confidence.STRONG, "full name matches", proofs, "", "", target))
    return out


async def by_handle(handles: list[str], target: Target, ctx: Context) -> list[Finding]:
    out: list[Finding] = []
    for i in range(0, len(handles), 10):
        batch = handles[i : i + 10]
        r, data = await ctx.http.get_json(f"{API}/user/lookup.json?usernames={','.join(batch)}&fields=basics,profile,proofs_summary", source="Keybase")
        if r is None or r.status_code != 200 or not isinstance(data, dict):
            continue
        for u in data.get("them") or []:
            if not isinstance(u, dict):
                continue
            username = dig(u, "basics.username") or ""
            full = dig(u, "profile.full_name") or ""
            location = dig(u, "profile.location") or ""
            bio = dig(u, "profile.bio") or ""
            proofs = [
                {"service": p.get("proof_type", ""), "handle": p.get("nametag", ""), "url": p.get("human_url") or p.get("service_url", "")}
                for p in dig(u, "proofs_summary.all") or []
            ]
            if target.is_given("username", username):
                conf, why = Confidence.CONFIRMED, "handle you gave"
            elif mentions(target.name, f"{full} {bio}"):
                conf, why = Confidence.STRONG, "profile shows the full name"
            else:
                conf, why = Confidence.LEAD, "handle exists; name not on the profile"
            out.append(_finding(username, full, conf, why, proofs, location, bio, target))
    return out


def applies(target: Target) -> bool:
    return bool(target.name) or bool(target.all_usernames)


async def run(target: Target, ctx: Context) -> list[Finding]:
    out: list[Finding] = []
    ctx.tick(NAME, 0, 2)
    if target.name and target.name.last and target.pivot_round == 0:
        out += await by_name(target, ctx)
    ctx.tick(NAME, 1, 2)
    handles = [h for h in target.all_usernames if h.replace("_", "").isalnum() and len(h) <= 16]
    if handles:
        out += await by_handle(handles, target, ctx)
    ctx.tick(NAME, 2, 2)
    return out
