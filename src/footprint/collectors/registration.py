"""Who registered a domain and when (RDAP, the successor of WHOIS), and who an IP
address block belongs to.
"""

from __future__ import annotations

from footprint.collectors import Context
from footprint.findings import Confidence, Finding
from footprint.target import Target

NAME = "registration"
DESCRIPTION = "Domain registration (RDAP): registrar, dates, registrant when public; IP block owners"
OFFLINE = False
PIVOT = True


def vcard(entity: dict) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in (entity.get("vcardArray") or [None, []])[1] or []:
        if not item:
            continue
        key, value = item[0], item[3]
        if key in ("fn", "org", "email") and isinstance(value, str):
            out[key] = value
        if key == "adr" and isinstance(value, list):
            country = value[-1] if value else ""
            if country:
                out["country"] = country
    return out


async def domain(d: str, target: Target, ctx: Context) -> list[Finding]:
    r, data = await ctx.http.get_json(f"https://rdap.org/domain/{d}", source="RDAP")
    if r is None or r.status_code != 200 or not isinstance(data, dict):
        return []
    events = {e.get("eventAction"): (e.get("eventDate") or "")[:10] for e in data.get("events", [])}
    registrar = registrant = ""
    abuse = ""
    reg_fields: dict[str, str] = {}
    for ent in data.get("entities", []):
        roles = ent.get("roles", [])
        card = vcard(ent)
        if "registrar" in roles:
            registrar = card.get("fn", "") or ent.get("handle", "")
            for sub in ent.get("entities", []):
                if "abuse" in sub.get("roles", []):
                    abuse = vcard(sub).get("email", "")
        if "registrant" in roles:
            reg_fields = card
            registrant = card.get("org") or card.get("fn") or ""
    status = [s for s in data.get("status", []) if "prohibited" not in s]
    ns = [n.get("ldhName", "").lower() for n in data.get("nameservers", [])]
    details = {
        "domain": d,
        "registrar": registrar,
        "registered": events.get("registration", ""),
        "updated": events.get("last changed", ""),
        "expires": events.get("expiration", ""),
        "registrant": registrant,
        "registrant_country": reg_fields.get("country", ""),
        "registrant_email": reg_fields.get("email", ""),
        "abuse": abuse,
        "nameservers": ns,
        "status": status,
    }
    why = []
    if events.get("registration"):
        why.append(f"registered {events['registration']}")
    if events.get("expiration"):
        why.append(f"expires {events['expiration']}")
    if registrar:
        why.append(f"at {registrar}")
    if registrant:
        why.append(f"registrant: {registrant}" + (f" ({reg_fields.get('country')})" if reg_fields.get("country") else ""))
    else:
        why.append("registrant redacted")
    return [Finding("domain", "Registration", d, "RDAP", Confidence.CONFIRMED, "; ".join(why), details, [], target.pivot_round)]


async def ip(addr: str, target: Target, ctx: Context) -> list[Finding]:
    r, data = await ctx.http.get_json(f"https://rdap.org/ip/{addr}", source="RDAP")
    if r is None or r.status_code != 200 or not isinstance(data, dict):
        return []
    name = data.get("name", "")
    org = country = abuse = ""
    for ent in data.get("entities", []):
        card = vcard(ent)
        if "registrant" in ent.get("roles", []) and not org:
            org = card.get("org") or card.get("fn") or ent.get("handle", "")
        if "abuse" in ent.get("roles", []):
            abuse = abuse or card.get("email", "")
        for sub in ent.get("entities", []):
            if "abuse" in sub.get("roles", []):
                abuse = abuse or vcard(sub).get("email", "")
    country = data.get("country", "") or country
    rng = f"{data.get('startAddress', '')} - {data.get('endAddress', '')}"
    details = {"ip": addr, "network": name, "range": rng, "org": org, "country": country, "abuse": abuse, "handle": data.get("handle", "")}
    why = " / ".join(x for x in [name, org, country, f"abuse: {abuse}" if abuse else ""] if x)
    return [Finding("host", "Block owner", addr, "RDAP", Confidence.CONFIRMED if target.pivot_round == 0 else Confidence.STRONG, why, details, [], target.pivot_round)]


def applies(target: Target) -> bool:
    return bool(target.domains) or bool(target.ips)


async def run(target: Target, ctx: Context) -> list[Finding]:
    jobs = [domain(d.lower(), target, ctx) for d in target.domains] + [ip(a, target, ctx) for a in target.ips]
    ctx.tick(NAME, 0, len(jobs))
    out: list[Finding] = []
    for i, coro in enumerate(jobs):
        out += await coro
        ctx.tick(NAME, i + 1, len(jobs))
    return out
