"""urlscan.io: a public archive of page scans. For a domain it shows when it was
last scanned, what server and IP it resolved to, and the other domains that loaded
on the page (trackers, CDNs, APIs it talks to).
"""

from __future__ import annotations

from urllib.parse import quote

from footprint.collectors import Context
from footprint.findings import Confidence, Finding, Pivot
from footprint.target import Target

NAME = "urlscan"
DESCRIPTION = "Public page scans of the domain (urlscan.io): when, what IP and server, the domains it loads"
OFFLINE = False
PIVOT = False


async def one(domain: str, target: Target, ctx: Context) -> list[Finding]:
    r, data = await ctx.http.get_json(f"https://urlscan.io/api/v1/search/?q=domain:{quote(domain)}&size=20", source="urlscan.io")
    if r is None or r.status_code != 200 or not isinstance(data, dict):
        if r is not None and r.status_code == 429:
            ctx.http.errors.append({"source": "urlscan.io", "url": "urlscan.io", "error": "rate limited (429); try again in a minute or set a URLSCAN_API_KEY header"})
        return []
    results = data.get("results") or []
    if not results:
        return []
    latest = results[0]
    page = latest.get("page") or {}
    out: list[Finding] = [
        Finding(
            "website",
            "Last public scan",
            f"https://urlscan.io/search/#domain:{domain}",
            "urlscan.io",
            Confidence.CONFIRMED,
            f"{data.get('total', len(results))} scans on urlscan; latest resolved to {page.get('ip', '?')} ({page.get('server', '?')}, {page.get('country', '?')}) on {(latest.get('task') or {}).get('time', '')[:10]}",
            {"domain": domain, "scans": data.get("total", len(results)), "ip": page.get("ip", ""), "server": page.get("server", ""), "country": page.get("country", ""), "asn": page.get("asnname", "")},
            [Pivot("ip", page["ip"], Confidence.STRONG)] if page.get("ip") else [],
            target.pivot_round,
        )
    ]
    # The IPs the domain has resolved to across its scan history: hosting changes show up here.
    ips: dict[str, str] = {}
    for res in results:
        page = res.get("page") or {}
        ip = page.get("ip")
        if ip:
            ips.setdefault(ip, (res.get("task") or {}).get("time", "")[:10])
    if len(ips) > 1:
        out.append(
            Finding(
                "host",
                "IPs seen over time (urlscan)",
                ", ".join(sorted(ips)),
                "urlscan.io",
                Confidence.STRONG,
                f"the domain has resolved to {len(ips)} addresses across its scan history",
                {"domain": domain, "ips": sorted(ips)},
                [Pivot("ip", ip, Confidence.LEAD) for ip in sorted(ips)],
                target.pivot_round,
            )
        )
    return out


def applies(target: Target) -> bool:
    return bool(target.domains)


async def run(target: Target, ctx: Context) -> list[Finding]:
    ctx.tick(NAME, 0, len(target.domains))
    out: list[Finding] = []
    for i, d in enumerate(target.domains):
        out += await one(d.lower(), target, ctx)
        ctx.tick(NAME, i + 1, len(target.domains))
    return out
