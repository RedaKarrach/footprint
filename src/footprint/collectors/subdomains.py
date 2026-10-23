"""Subdomains from certificate transparency (crt.sh): every TLS certificate ever
issued for a name under the domain is public, so staging, vpn, mail and admin
hosts show up here whether or not they are linked from anywhere.
"""

from __future__ import annotations

import re
from urllib.parse import quote

from footprint.collectors import Context
from footprint.findings import Confidence, Finding
from footprint.target import Target

NAME = "subdomains"
DESCRIPTION = "Subdomains seen in TLS certificates (crt.sh), with the interesting ones flagged"
OFFLINE = False
PIVOT = False

INTERESTING = re.compile(r"^(dev|staging|stage|test|uat|qa|beta|demo|vpn|remote|mail|smtp|imap|webmail|owa|autodiscover|admin|portal|intranet|internal|git|gitlab|jenkins|ci|jira|confluence|wiki|api|s3|backup|db|sql|ftp|sftp|vpn\d*|old|legacy|cpanel|whm|plesk|grafana|kibana|prometheus|sso|login|auth|idp|okta|citrix|rdp)[.-]", re.I)
LIMIT = 80


async def one(domain: str, target: Target, ctx: Context) -> list[Finding]:
    r, data = await ctx.http.get_json(f"https://crt.sh/?q={quote('%.' + domain)}&output=json", source="crt.sh")
    if r is None or r.status_code != 200 or not isinstance(data, list):
        return []
    first_seen: dict[str, str] = {}
    for row in data:
        for name in str(row.get("name_value", "")).split("\n"):
            name = name.strip().lower().lstrip("*.")
            if not name or not name.endswith("." + domain) or name == domain:
                continue
            seen = (row.get("not_before") or "")[:10]
            if name not in first_seen or (seen and seen < first_seen[name]):
                first_seen[name] = seen
    names = sorted(first_seen, key=lambda n: (not INTERESTING.match(n), n))
    out: list[Finding] = []
    for n in names[:LIMIT]:
        hot = bool(INTERESTING.match(n))
        out.append(
            Finding(
                "subdomain",
                "Interesting host" if hot else "Host",
                n,
                "crt.sh",
                Confidence.CONFIRMED,
                (f"certificate first seen {first_seen[n]}" if first_seen[n] else "seen in a certificate") + ("; the name suggests an internal or admin system" if hot else ""),
                {"domain": domain, "first_seen": first_seen[n], "interesting": hot},
                [],
                target.pivot_round,
            )
        )
    if len(names) > LIMIT:
        out.append(Finding("subdomain", "More", f"{len(names) - LIMIT} more hosts not listed", "crt.sh", Confidence.INFO, f"https://crt.sh/?q=%25.{domain} has the full list", {"domain": domain, "total": len(names)}, [], target.pivot_round))
    return out


def applies(target: Target) -> bool:
    return bool(target.domains) and target.pivot_round == 0


async def run(target: Target, ctx: Context) -> list[Finding]:
    out: list[Finding] = []
    ctx.tick(NAME, 0, len(target.domains))
    for i, d in enumerate(target.domains):
        out += await one(d.lower(), target, ctx)
        ctx.tick(NAME, i + 1, len(target.domains))
    return out
