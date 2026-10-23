"""DNS records of a domain: where it is hosted, who handles its mail, and whether
the mail can be spoofed (SPF and DMARC). Also hands the addresses on to the host
collector for round two.
"""

from __future__ import annotations

import asyncio

import dns.asyncresolver
import dns.exception

from footprint.collectors import Context
from footprint.findings import Confidence, Finding, Pivot
from footprint.target import Target

NAME = "dns"
DESCRIPTION = "DNS records of each domain: hosts, mail, name servers, SPF and DMARC"
OFFLINE = False
PIVOT = False

MAIL_PROVIDERS = {
    "google": "Google Workspace",
    "outlook": "Microsoft 365",
    "office365": "Microsoft 365",
    "pphosted": "Proofpoint",
    "mimecast": "Mimecast",
    "proton": "Proton",
    "zoho": "Zoho",
    "ovh": "OVH",
    "ionos": "IONOS",
    "mail.protection": "Microsoft 365",
    "messagingengine": "Fastmail",
    "icloud": "iCloud",
    "yandex": "Yandex",
    "secureserver": "GoDaddy",
    "barracuda": "Barracuda",
}


async def records(resolver: dns.asyncresolver.Resolver, name: str, rtype: str) -> list[str]:
    try:
        answer = await resolver.resolve(name, rtype)
    except (dns.exception.DNSException, OSError):
        return []
    out = []
    for r in answer:
        if rtype == "MX":
            out.append(f"{r.preference} {str(r.exchange).rstrip('.')}")
        elif rtype == "TXT":
            out.append("".join(s.decode() if isinstance(s, bytes) else str(s) for s in r.strings))
        else:
            out.append(str(r).rstrip("."))
    return sorted(out)


async def one(domain: str, resolver: dns.asyncresolver.Resolver, target: Target) -> list[Finding]:
    a, aaaa, mx, ns, txt, cname, dmarc = await asyncio.gather(
        records(resolver, domain, "A"),
        records(resolver, domain, "AAAA"),
        records(resolver, domain, "MX"),
        records(resolver, domain, "NS"),
        records(resolver, domain, "TXT"),
        records(resolver, domain, "CNAME"),
        records(resolver, f"_dmarc.{domain}", "TXT"),
    )
    out: list[Finding] = []
    conf = Confidence.CONFIRMED
    if not (a or aaaa or mx or ns or cname):
        return [Finding("dns", "No DNS", domain, "dns", Confidence.INFO, "the name does not resolve; expired, mistyped, or never registered", {"domain": domain}, [], target.pivot_round)]
    if a or aaaa:
        out.append(
            Finding(
                "dns",
                "Addresses",
                ", ".join(a + aaaa),
                "dns",
                conf,
                f"{domain} points here" + (" (via CNAME " + cname[0] + ")" if cname else ""),
                {"domain": domain, "a": a, "aaaa": aaaa, "cname": cname},
                [Pivot("ip", ip, Confidence.STRONG) for ip in a[:3]],
                target.pivot_round,
            )
        )
    if ns:
        out.append(Finding("dns", "Name servers", ", ".join(ns), "dns", conf, "who serves the zone; usually says who hosts the DNS", {"domain": domain, "ns": ns}, [], target.pivot_round))
    if mx:
        hosts = [m.split(" ", 1)[1] for m in mx]
        provider = next((label for key, label in MAIL_PROVIDERS.items() if any(key in h for h in hosts)), "")
        out.append(Finding("dns", "Mail", ", ".join(hosts), "dns", conf, f"mail for @{domain} goes to {provider}" if provider else f"mail for @{domain} goes to its own servers", {"domain": domain, "mx": mx, "provider": provider}, [], target.pivot_round))
    else:
        out.append(Finding("dns", "Mail", "none", "dns", Confidence.INFO, f"no MX record: @{domain} addresses do not receive mail", {"domain": domain}, [], target.pivot_round))
    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    if spf:
        includes = [p.split(":", 1)[1] for p in spf[0].split() if p.startswith("include:")]
        policy = next((p for p in spf[0].split() if p.endswith("all")), "")
        out.append(Finding("dns", "SPF", spf[0][:200], "dns", conf, ("sends through " + ", ".join(includes[:5]) + "; " if includes else "") + {"-all": "strict", "~all": "soft fail", "?all": "neutral, spoofable", "+all": "allows anyone, spoofable"}.get(policy, "no all rule"), {"domain": domain, "includes": includes, "policy": policy}, [], target.pivot_round))
    else:
        out.append(Finding("dns", "SPF", "none", "dns", Confidence.INFO, "no SPF record: anyone can send mail that looks like it is from this domain", {"domain": domain}, [], target.pivot_round))
    if dmarc:
        policy = next((p.split("=", 1)[1] for p in dmarc[0].replace(" ", "").split(";") if p.startswith("p=")), "")
        out.append(Finding("dns", "DMARC", dmarc[0][:200], "dns", conf, {"reject": "spoofed mail is rejected", "quarantine": "spoofed mail goes to spam", "none": "monitor only: spoofed mail is still delivered"}.get(policy, "present"), {"domain": domain, "policy": policy}, [], target.pivot_round))
    else:
        out.append(Finding("dns", "DMARC", "none", "dns", Confidence.INFO, "no DMARC record: receivers have no instruction to reject spoofed mail", {"domain": domain}, [], target.pivot_round))
    other = [t for t in txt if not t.lower().startswith("v=spf1")]
    verifications = [t for t in other if "verification" in t.lower() or "site-verification" in t.lower() or "domain-verification" in t.lower() or "=" in t]
    if verifications:
        services = sorted({t.split("=", 1)[0].split("-")[0].strip("_") for t in verifications if "=" in t})
        out.append(Finding("dns", "TXT verifications", ", ".join(services)[:200], "dns", conf, "services the domain was verified with: a list of what the organisation uses", {"domain": domain, "txt": other}, [], target.pivot_round))
    return out


def applies(target: Target) -> bool:
    return bool(target.domains)


async def run(target: Target, ctx: Context) -> list[Finding]:
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = 5.0
    ctx.tick(NAME, 0, len(target.domains))
    out: list[Finding] = []
    for i, d in enumerate(target.domains):
        out += await one(d.lower(), resolver, target)
        ctx.tick(NAME, i + 1, len(target.domains))
    return out
