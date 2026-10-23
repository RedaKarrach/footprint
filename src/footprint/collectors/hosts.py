"""An IP address: where it is, who runs it, what name it answers to, and what
Shodan has already seen open on it (InternetDB, free, nothing is scanned by us).
"""

from __future__ import annotations

import asyncio
import ipaddress

import dns.asyncresolver
import dns.exception
import dns.reversename

from footprint.collectors import Context
from footprint.findings import Confidence, Finding
from footprint.target import Target

NAME = "hosts"
DESCRIPTION = "IP addresses: location and network (ipwho.is), reverse DNS, open ports and CVEs seen by Shodan InternetDB"
OFFLINE = False
PIVOT = True


PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128")]


def valid(ip: str) -> bool:
    """A public address: not RFC 1918, loopback or link-local (documentation ranges are fine)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not any(addr in n for n in PRIVATE)


async def reverse(ip: str) -> str:
    try:
        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = 4.0
        answer = await resolver.resolve(dns.reversename.from_address(ip), "PTR")
        return str(answer[0]).rstrip(".")
    except (dns.exception.DNSException, OSError, ValueError):
        return ""


async def geolocate(ip: str, ctx: Context) -> dict | None:
    """ipwho.is first (https, no key), ip-api.com as the fallback (http only)."""
    r, d = await ctx.http.get_json(f"https://ipwho.is/{ip}", source="ipwho.is")
    if r is not None and r.status_code == 200 and isinstance(d, dict) and d.get("success"):
        c = d.get("connection") or {}
        flags = [k for k in ("hosting", "proxy", "vpn", "tor") if (d.get("security") or {}).get(k) or d.get(k)]
        asn = c.get("asn")
        return {"source": "ipwho.is", "country": d.get("country", ""), "region": d.get("region", ""), "city": d.get("city", ""), "isp": c.get("isp", ""), "org": c.get("org", ""), "as": f"AS{asn} {c.get('domain', '')}".strip() if asn else "", "flags": flags}
    r, d = await ctx.http.get_json(
        f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as,asname,reverse,mobile,proxy,hosting",
        source="ip-api",
    )
    if r is not None and r.status_code == 200 and isinstance(d, dict) and d.get("status") == "success":
        flags = [k for k in ("hosting", "proxy", "mobile") if d.get(k)]
        return {"source": "ip-api", "country": d.get("country", ""), "region": d.get("regionName", ""), "city": d.get("city", ""), "isp": d.get("isp", ""), "org": d.get("org", ""), "as": d.get("as", ""), "flags": flags}
    return None


async def one(ip: str, target: Target, ctx: Context) -> list[Finding]:
    out: list[Finding] = []
    conf = Confidence.CONFIRMED if target.pivot_round == 0 else Confidence.STRONG
    rp = target.pivot_round
    if not valid(ip):
        return [Finding("host", "Address", ip, "hosts", Confidence.INFO, "not a public IP address", {"ip": ip}, [], rp)]
    ptr_task = asyncio.create_task(reverse(ip))
    geo = await geolocate(ip, ctx)
    ptr = await ptr_task
    if geo:
        where = ", ".join(x for x in [geo["city"], geo["region"], geo["country"]] if x)
        out.append(
            Finding(
                "host",
                "Address",
                ip,
                geo["source"],
                conf,
                f"{where} / {geo['isp']} / {geo['as']}" + (f" / {', '.join(geo['flags'])}" if geo["flags"] else ""),
                {"ip": ip, **{k: v for k, v in geo.items() if k != "source"}, "reverse": ptr},
                [],
                rp,
            )
        )
    if ptr:
        out.append(Finding("host", "Reverse DNS", ptr, "dns", conf, f"{ip} answers to this name", {"ip": ip, "ptr": ptr}, [], rp))
    r, sh = await ctx.http.get_json(f"https://internetdb.shodan.io/{ip}", source="Shodan InternetDB")
    if r is not None and r.status_code == 200 and isinstance(sh, dict):
        ports = sh.get("ports") or []
        vulns = sh.get("vulns") or []
        hostnames = sh.get("hostnames") or []
        cpes = sh.get("cpes") or []
        if ports:
            out.append(Finding("host", "Open ports (Shodan)", ", ".join(str(p) for p in sorted(ports)), "Shodan InternetDB", conf, "as last seen by Shodan's crawlers; footprint did not scan anything", {"ip": ip, "ports": sorted(ports), "tags": sh.get("tags") or []}, [], rp))
        if cpes:
            out.append(Finding("host", "Software (Shodan)", ", ".join(c.replace("cpe:/a:", "").replace("cpe:/o:", "") for c in cpes[:10]), "Shodan InternetDB", conf, "from service banners", {"ip": ip, "cpes": cpes}, [], rp))
        if vulns:
            out.append(Finding("host", "Known CVEs (Shodan)", ", ".join(sorted(vulns)[:12]) + (f" (+{len(vulns) - 12})" if len(vulns) > 12 else ""), "Shodan InternetDB", conf, f"{len(vulns)} CVEs matched to the banners; unverified, but a hint of patch hygiene", {"ip": ip, "vulns": sorted(vulns)}, [], rp))
        if hostnames:
            out.append(Finding("host", "Other names on this address", ", ".join(hostnames[:12]), "Shodan InternetDB", conf, "sites sharing the server", {"ip": ip, "hostnames": hostnames}, [], rp))
    return out


def applies(target: Target) -> bool:
    return bool(target.ips)


async def run(target: Target, ctx: Context) -> list[Finding]:
    ips = list(dict.fromkeys(target.ips))[:10]
    ctx.tick(NAME, 0, len(ips))
    results = await asyncio.gather(*(one(ip, target, ctx) for ip in ips))
    ctx.tick(NAME, len(ips), len(ips))
    return [f for group in results for f in group]
