"""Domain, company, IP and website collectors against a mocked internet."""

from __future__ import annotations

import pytest

from footprint.collectors import company, hosts, registration, subdomains, website
from footprint.collectors.dorks import build
from footprint.findings import Confidence
from footprint.target import Target, company_handles

ACME = Target(company="Acme Robotics", domains=["acme-robotics.example"])


def test_company_handles():
    assert company_handles("Acme Robotics Inc", ["acme.example"])[:3] == ["acmerobotics", "acme", "acmeroboticsinc"]
    assert "acme" in company_handles("Acme Robotics Inc", ["acme.example"])
    t = Target(company="Acme Robotics")
    assert t.all_usernames[0] == "acmerobotics"


@pytest.mark.asyncio
async def test_registration_domain_and_ip(ctx_factory):
    rdap_domain = {
        "events": [{"eventAction": "registration", "eventDate": "2019-03-02T00:00:00Z"}, {"eventAction": "expiration", "eventDate": "2027-03-02T00:00:00Z"}],
        "entities": [
            {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Namecheap"]]], "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@namecheap.example"]]]}]},
            {"roles": ["registrant"], "vcardArray": ["vcard", [["org", {}, "text", "Acme Robotics Ltd"], ["adr", {}, "text", ["", "", "", "", "", "", "GB"]]]]},
        ],
        "nameservers": [{"ldhName": "NS1.EXAMPLE"}],
        "status": ["active"],
    }
    rdap_ip = {"name": "ACME-NET", "startAddress": "203.0.113.0", "endAddress": "203.0.113.255", "country": "GB", "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Acme Hosting"]]]}, {"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@acme.example"]]]}]}
    ctx, _ = ctx_factory([(r"rdap.org/domain/acme-robotics.example", 200, rdap_domain), (r"rdap.org/ip/203.0.113.7", 200, rdap_ip)])
    out = await registration.run(Target(domains=["acme-robotics.example"], ips=["203.0.113.7"]), ctx)
    by = {f.title: f for f in out}
    reg = by["Registration"]
    assert reg.details["registrar"] == "Namecheap" and reg.details["registered"] == "2019-03-02"
    assert reg.details["registrant"] == "Acme Robotics Ltd" and reg.details["registrant_country"] == "GB"
    assert reg.details["abuse"] == "abuse@namecheap.example"
    assert by["Block owner"].details["org"] == "Acme Hosting" and "abuse@acme.example" in by["Block owner"].evidence
    await ctx.http.close()


@pytest.mark.asyncio
async def test_subdomains_flags_interesting(ctx_factory):
    rows = [
        {"name_value": "www.acme-robotics.example\n*.acme-robotics.example", "not_before": "2020-01-01T00:00:00"},
        {"name_value": "vpn.acme-robotics.example", "not_before": "2021-05-05T00:00:00"},
        {"name_value": "vpn.acme-robotics.example", "not_before": "2019-05-05T00:00:00"},
        {"name_value": "blog.acme-robotics.example", "not_before": "2022-01-01T00:00:00"},
        {"name_value": "acme-robotics.example", "not_before": "2020-01-01T00:00:00"},
        {"name_value": "other.example", "not_before": "2020-01-01T00:00:00"},
    ]
    ctx, _ = ctx_factory([(r"crt.sh", 200, rows)])
    out = await subdomains.run(ACME, ctx)
    names = [f.value for f in out]
    assert names[0] == "vpn.acme-robotics.example"  # interesting first
    assert set(names) == {"vpn.acme-robotics.example", "www.acme-robotics.example", "blog.acme-robotics.example"}
    vpn = next(f for f in out if f.value.startswith("vpn"))
    assert vpn.details["interesting"] and vpn.details["first_seen"] == "2019-05-05"
    await ctx.http.close()


@pytest.mark.asyncio
async def test_website_reads_stack_contacts_and_links(ctx_factory):
    page = """<html><head><title>Acme Robotics - robots that sort</title>
    <meta name="description" content="We build sorting robots."><meta name="generator" content="WordPress 6.5">
    <script src="/wp-content/themes/x.js"></script><script src="https://www.googletagmanager.com/gtag/js"></script>
    </head><body>Call +44 20 7946 0958 or write to hello@acme-robotics.example.
    <a href="https://www.linkedin.com/company/acme-robotics">LinkedIn</a> <a href="https://x.com/acmerobotics">X</a>
    <a href="https://github.com/acme-robotics">GitHub</a> <img src="logo@2x.png"></body></html>"""
    import httpx

    def handler(request: httpx.Request) -> httpx.Response:
        u = str(request.url)
        if u == "https://acme-robotics.example/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /wp-admin/\nDisallow: /internal/\nSitemap: https://acme-robotics.example/sitemap.xml", request=request)
        if u.startswith("https://acme-robotics.example"):
            return httpx.Response(200, text=page, headers={"server": "nginx", "set-cookie": "sess=1; Path=/", "strict-transport-security": "max-age=1"}, request=request)
        if "wayback/available" in u and "timestamp" in u:
            return httpx.Response(200, json={"archived_snapshots": {"closest": {"timestamp": "20190412000000", "url": "http://web.archive.org/web/20190412000000/http://acme-robotics.example/"}}}, request=request)
        if "wayback/available" in u:
            return httpx.Response(200, json={"archived_snapshots": {"closest": {"timestamp": "20261001000000", "url": "http://web.archive.org/web/20261001000000/http://acme-robotics.example/"}}}, request=request)
        return httpx.Response(404, request=request)

    from footprint.collectors import Context
    from footprint.http import Http

    ctx = Context(http=Http(transport=httpx.MockTransport(handler)), env={})
    out = await website.run(Target(domains=["acme-robotics.example"], country="GB"), ctx)
    by = {f.title: f for f in out}
    assert "WordPress" in by["Runs on"].value and "Google Tag Manager" in by["Runs on"].value and "server: nginx" in by["Runs on"].value
    assert by["Front page"].details["title"].startswith("Acme Robotics")
    emails = [f for f in out if f.category == "email"]
    assert [f.value for f in emails] == ["hello@acme-robotics.example"]
    assert emails[0].pivots[0].value == "hello@acme-robotics.example"
    assert by["Phone number on the site"].value == "+44 20 7946 0958"
    assert "linkedin" in by["Social links"].details["social"]
    assert {p.value for p in by["Social links"].pivots} == {"acmerobotics", "acme-robotics"}
    assert "missing CSP" in by["Security headers"].value and "HSTS" not in by["Security headers"].value
    assert by["Cookies set"].value == "sess"
    assert "/wp-admin/" in by["robots.txt asks crawlers to skip"].value
    assert by["Wayback Machine"].details["first"] == "2019-04-12"
    await ctx.http.close()


@pytest.mark.asyncio
async def test_hosts_geo_and_shodan(ctx_factory):
    ctx, _ = ctx_factory(
        [
            (r"ipwho.is/203.0.113.7", 200, {"success": True, "country": "United Kingdom", "region": "England", "city": "London", "connection": {"asn": 64500, "org": "Acme", "isp": "Acme Hosting", "domain": "acme.example"}, "security": {"hosting": True}}),
            (r"internetdb.shodan.io/203.0.113.7", 200, {"ports": [443, 22, 80], "vulns": ["CVE-2024-0001"], "hostnames": ["acme-robotics.example"], "cpes": ["cpe:/a:nginx:nginx"], "tags": []}),
        ]
    )
    out = await hosts.run(Target(ips=["203.0.113.7", "10.0.0.1"]), ctx)
    by = {(f.title, f.value): f for f in out}
    assert "London" in by[("Address", "203.0.113.7")].evidence and "hosting" in by[("Address", "203.0.113.7")].evidence
    assert by[("Open ports (Shodan)", "22, 80, 443")].confidence == Confidence.CONFIRMED
    assert ("Known CVEs (Shodan)", "CVE-2024-0001") in by
    assert by[("Address", "10.0.0.1")].evidence == "not a public IP address"
    await ctx.http.close()


@pytest.mark.asyncio
async def test_company_sources(ctx_factory):
    ctx, _ = ctx_factory(
        [
            (r"wbsearchentities", 200, {"search": [{"id": "Q1", "label": "Acme Robotics", "description": "robotics company"}]}),
            (r"wbgetentities", 200, {"entities": {"Q1": {"claims": {"P31": [{"mainsnak": {"datavalue": {"value": {"id": "Q4830453"}}}}], "P856": [{"mainsnak": {"datavalue": {"value": "https://acme-robotics.example"}}}], "P571": [{"mainsnak": {"datavalue": {"value": {"time": "+2015-06-01T00:00:00Z"}}}}]}, "sitelinks": {"enwiki": {"title": "Acme Robotics"}}}}}),
            (r"api.github.com/search/users", 200, {"items": [{"login": "acme-robotics"}]}),
            (r"api.github.com/orgs/acme-robotics/public_members", 200, [{"login": "jane"}, {"login": "bob"}]),
            (r"api.github.com/orgs/acme-robotics$", 200, {"login": "acme-robotics", "name": "Acme Robotics", "html_url": "https://github.com/acme-robotics", "blog": "https://acme-robotics.example", "location": "London", "twitter_username": "acmerobotics", "public_repos": 12, "created_at": "2016-01-01T00:00:00Z"}),
            (r"opencorporates.com/v0.4/companies/search", 200, {"results": {"companies": [{"company": {"name": "ACME ROBOTICS LTD", "company_number": "12345678", "jurisdiction_code": "gb", "current_status": "Active", "incorporation_date": "2015-06-01", "opencorporates_url": "https://opencorporates.com/companies/gb/12345678"}}]}}),
        ]
    )
    ctx.env = {"OPENCORPORATES_API_KEY": "k"}
    out = await company.run(ACME, ctx)
    by = {f.title: f for f in out}
    assert by["Wikidata"].confidence == Confidence.STRONG and by["Wikidata"].details["founded"] == "2015-06-01"
    assert by["GitHub organisation"].details["public_members"] == ["jane", "bob"]
    assert ("username", "acmerobotics") in {(p.kind, p.value) for p in by["GitHub organisation"].pivots}
    assert by["Registered company"].details["number"] == "12345678" and by["Registered company"].confidence == Confidence.STRONG
    await ctx.http.close()


def test_dorks_for_domain_company_ip():
    qs = [q for _, q in build(Target(company="Acme Robotics", domains=["acme.example"], ips=["203.0.113.7"]))]
    assert any("site:linkedin.com/company" in q for q in qs)
    assert any("site:*.acme.example" in q for q in qs)
    assert any("shodan.io/host/203.0.113.7" in q for q in qs)
    assert any('"@acme.example"' in q for q in qs)
