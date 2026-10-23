"""The v0.2 collectors (scholar, hackernews, code, urlscan, subdomain merge) and the
website email filter, against a mocked internet."""

from __future__ import annotations

import httpx
import pytest

from footprint.collectors import Context, code, hackernews, scholar, subdomains, urlscan, website
from footprint.collectors.website import is_real_email
from footprint.findings import Confidence
from footprint.target import Target, parse_name

NORA = parse_name("Nora Fielding")


def test_is_real_email_filters_placeholders():
    assert is_real_email("reda@doxeva.com")
    assert is_real_email("post@halvardlogistics.example")
    assert not is_real_email("you@domain.com")
    assert not is_real_email("name@example.com")
    assert not is_real_email("user@email.com")
    assert not is_real_email("logo@2x.png")
    assert not is_real_email("a1b2c3d4e5f6a7b8@sentry.io")


@pytest.mark.asyncio
async def test_scholar_name_and_institution(ctx_factory):
    body = {"results": [{"display_name": "Nora Fielding", "works_count": 40, "cited_by_count": 900, "ids": {"orcid": "https://orcid.org/0000-0002-1825-0097"}, "last_known_institutions": [{"display_name": "University of Lisbon"}], "topics": [{"display_name": "Marine biology"}]}]}
    ctx, _ = ctx_factory([(r"api.openalex.org/authors", 200, body)])
    out = await scholar.run(Target(name=NORA, company="University of Lisbon"), ctx)
    assert len(out) == 1
    assert out[0].confidence == Confidence.STRONG
    assert "University of Lisbon" in out[0].evidence
    assert out[0].value == "https://orcid.org/0000-0002-1825-0097"
    await ctx.http.close()


@pytest.mark.asyncio
async def test_scholar_namesake_is_a_lead(ctx_factory):
    body = {"results": [{"display_name": "Nora Fielding", "works_count": 3, "cited_by_count": 5, "ids": {}, "last_known_institutions": [{"display_name": "Somewhere Else"}], "topics": []}, {"display_name": "Bob Jones", "works_count": 1, "ids": {}}]}
    ctx, _ = ctx_factory([(r"api.openalex.org/authors", 200, body)])
    out = await scholar.run(Target(name=NORA), ctx)
    assert len(out) == 1 and out[0].confidence == Confidence.LEAD
    await ctx.http.close()


@pytest.mark.asyncio
async def test_hackernews_by_handle_and_name(ctx_factory):
    ctx, _ = ctx_factory(
        [
            (r"tags=author_norafx", 200, {"nbHits": 212, "hits": [{"story_title": "Show HN: my thing", "objectID": "1"}]}),
            (r"tags=author_ghost", 200, {"nbHits": 0, "hits": []}),
            (r"query=Nora%20Fielding", 200, {"hits": [{"objectID": "99", "title": "Ask HN", "comment_text": "I agree with Nora Fielding on this", "author": "x", "created_at": "2023-01-01T00:00:00Z"}, {"objectID": "100", "comment_text": "unrelated", "author": "y"}]}),
        ]
    )
    t = Target(name=NORA, usernames=["norafx"])
    out = await hackernews.run(t, ctx)
    prof = [f for f in out if f.category == "profile"]
    ment = [f for f in out if f.category == "mention"]
    assert prof and prof[0].confidence == Confidence.CONFIRMED and "212" in prof[0].evidence
    assert len(ment) == 1 and ment[0].value.endswith("id=99")
    await ctx.http.close()


@pytest.mark.asyncio
async def test_code_needs_token_and_finds_commits(ctx_factory, monkeypatch):
    monkeypatch.setattr(code, "token", lambda env: "tok")
    ctx, _ = ctx_factory(
        [
            (r"search/commits", 200, {"total_count": 12, "items": [{"commit": {"author": {"name": "Nora Fielding"}}, "repository": {"full_name": "nora/site"}, "html_url": "https://github.com/x"}]}),
            (r"search/code", 200, {"total_count": 3, "items": [{"path": "config.py", "html_url": "https://github.com/a/b/blob/config.py", "repository": {"full_name": "a/b"}}]}),
        ]
    )
    t = Target(name=NORA, emails=["nora@example.com"])
    out = await code.run(t, ctx)
    commits = [f for f in out if f.title == "Commits by this address"]
    assert commits and commits[0].confidence == Confidence.CONFIRMED and "Nora Fielding" in commits[0].evidence
    await ctx.http.close()


@pytest.mark.asyncio
async def test_code_skips_without_token(ctx_factory, monkeypatch):
    monkeypatch.setattr(code, "token", lambda env: "")
    ctx, _ = ctx_factory([])
    out = await code.run(Target(name=NORA, emails=["nora@example.com"]), ctx)
    assert out == []
    assert any("needs a GitHub token" in e["error"] for e in ctx.http.errors)
    await ctx.http.close()


@pytest.mark.asyncio
async def test_urlscan_latest_and_ip_history(ctx_factory):
    body = {
        "total": 42,
        "results": [
            {"page": {"ip": "203.0.113.9", "server": "nginx", "country": "US", "asnname": "ACME"}, "task": {"time": "2026-10-01T00:00:00Z"}},
            {"page": {"ip": "198.51.100.2"}, "task": {"time": "2024-01-01T00:00:00Z"}},
        ],
    }
    ctx, _ = ctx_factory([(r"urlscan.io/api/v1/search", 200, body)])
    out = await urlscan.run(Target(domains=["acme.example"]), ctx)
    by = {f.title: f for f in out}
    assert "203.0.113.9" in by["Last public scan"].evidence
    assert by["IPs seen over time (urlscan)"].details["ips"] == ["198.51.100.2", "203.0.113.9"]
    await ctx.http.close()


@pytest.mark.asyncio
async def test_subdomains_merges_hackertarget(ctx_factory):
    crt = [{"name_value": "www.acme.example", "not_before": "2020-01-01T00:00:00"}]
    ht = "www.acme.example,203.0.113.1\nvpn.acme.example,203.0.113.2\nacme.example,203.0.113.3"
    ctx, _ = ctx_factory([(r"crt.sh", 200, crt), (r"hackertarget.com/hostsearch", 200, ht)])
    out = await subdomains.run(Target(domains=["acme.example"]), ctx)
    names = {f.value: f for f in out if f.title != "More"}
    assert "vpn.acme.example" in names
    assert names["vpn.acme.example"].source == "hackertarget"
    assert names["vpn.acme.example"].details["live"] is True
    assert names["vpn.acme.example"].details["interesting"] is True
    await ctx.http.close()


@pytest.mark.asyncio
async def test_website_wayback_urls(ctx_factory):
    page = "<html><head><title>Acme</title></head><body>hi</body></html>"

    def handler(request: httpx.Request) -> httpx.Response:
        u = str(request.url)
        if "cdx/search" in u:
            return httpx.Response(200, json=[["original"], ["https://acme.example/backup.sql"], ["https://acme.example/about"], ["https://acme.example/admin/login"]], request=request)
        if "wayback/available" in u and "timestamp" in u:
            return httpx.Response(200, json={"archived_snapshots": {"closest": {"timestamp": "20150101000000", "url": "http://x"}}}, request=request)
        if "wayback/available" in u:
            return httpx.Response(200, json={"archived_snapshots": {"closest": {"timestamp": "20260101000000", "url": "http://y"}}}, request=request)
        if u.startswith("https://acme.example") and "robots" not in u:
            return httpx.Response(200, text=page, request=request)
        return httpx.Response(404, request=request)

    from footprint.http import Http

    ctx = Context(http=Http(transport=httpx.MockTransport(handler)), env={})
    out = await website.run(Target(domains=["acme.example"]), ctx)
    by = {f.title: f for f in out}
    assert by["Archived URLs"].details["count"] == 3
    assert "Archived files worth a look" in by
    assert any("backup.sql" in u for u in by["Archived files worth a look"].details["urls"])
    await ctx.http.close()
