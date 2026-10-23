"""Collectors against a mocked internet."""

from __future__ import annotations

import json

import pytest

from footprint.collectors import breaches, github, gravatar, keybase, search, usernames
from footprint.collectors.usernames import sites
from footprint.findings import Confidence
from footprint.target import Target, parse_name
from tests.conftest import profile_page

NORA = parse_name("Nora Fielding")


def test_sites_json_is_well_formed():
    names = [s["name"] for s in sites()]
    assert len(names) == len(set(names)) >= 50
    for s in sites():
        assert "{u}" in s["url"]
        assert s["kind"] in {"status", "text", "present", "json"}
        if s["kind"] == "text":
            assert s["missing_text"]
        if s["kind"] == "present":
            assert s["present_text"]


@pytest.mark.asyncio
async def test_username_status_site_strong_lead_and_missing(ctx_factory):
    site = {"name": "Fake", "category": "social", "url": "https://fake.test/{u}", "probe": "https://fake.test/{u}", "kind": "status", "pattern": r"^[a-z.]+$"}
    ctx, _ = ctx_factory(
        [
            (r"fake.test/norafielding$", 200, profile_page("Nora Fielding on Fake")),
            (r"fake.test/nora.fielding$", 200, profile_page("Someone Else")),
        ]
    )
    t = Target(name=NORA)
    strong = await usernames.check(site, "norafielding", t, ctx)
    lead = await usernames.check(site, "nora.fielding", t, ctx)
    missing = await usernames.check(site, "nfielding", t, ctx)
    assert strong.confidence == Confidence.STRONG and "Nora Fielding on Fake" in strong.evidence
    assert lead.confidence == Confidence.LEAD
    assert missing is None
    await ctx.http.close()


@pytest.mark.asyncio
async def test_username_handle_itself_is_not_evidence(ctx_factory):
    site = {"name": "Fake", "category": "social", "url": "https://fake.test/{u}", "probe": "https://fake.test/{u}", "kind": "status", "pattern": r"^[a-z_]+$"}
    ctx, _ = ctx_factory([(r"fake.test/nora_fielding$", 200, profile_page("nora_fielding | Fake"))])
    f = await usernames.check(site, "nora_fielding", Target(name=NORA), ctx)
    assert f.confidence == Confidence.LEAD
    await ctx.http.close()


@pytest.mark.asyncio
async def test_username_given_handle_is_confirmed_and_redirect_home_is_missing(ctx_factory):
    site = {"name": "Fake", "category": "social", "url": "https://fake.test/{u}", "probe": "https://fake.test/{u}", "kind": "status", "pattern": r"^[a-z]+$"}
    ctx, _ = ctx_factory([(r"fake.test/norafx$", 200, profile_page("x"))])
    f = await usernames.check(site, "norafx", Target(name=NORA, usernames=["norafx"]), ctx)
    assert f.confidence == Confidence.CONFIRMED
    await ctx.http.close()

    # a 302 to the home page must not count as "exists"
    import httpx

    def handler(request):
        if request.url.path == "/ghost":
            return httpx.Response(302, headers={"location": "https://fake.test/"}, request=request)
        return httpx.Response(200, text="<title>Home</title>", request=request)

    from footprint.http import Http

    http = Http(transport=httpx.MockTransport(handler))
    from footprint.collectors import Context

    f = await usernames.check(site, "ghost", Target(name=NORA), Context(http=http, env={}))
    assert f is None
    await http.close()


@pytest.mark.asyncio
async def test_username_json_site_extracts_and_pivots(ctx_factory):
    site = next(s for s in sites() if s["name"] == "GitHub")
    body = {"login": "norafielding", "name": "Nora Fielding", "bio": "designer", "location": "Lisbon", "blog": "https://nora.example", "twitter_username": "norafx", "company": None, "email": None}
    ctx, _ = ctx_factory([(r"api.github.com/users/norafielding", 200, body)])
    f = await usernames.check(site, "norafielding", Target(name=NORA), ctx)
    assert f.confidence == Confidence.STRONG
    assert f.details["location"] == "Lisbon"
    kinds = {(p.kind, p.value) for p in f.pivots}
    assert ("username", "norafx") in kinds and ("url", "https://nora.example") in kinds
    await ctx.http.close()


@pytest.mark.asyncio
async def test_username_json_list_and_null(ctx_factory):
    hn = next(s for s in sites() if s["name"] == "Hacker News")
    duo = next(s for s in sites() if s["name"] == "Duolingo")
    ctx, _ = ctx_factory(
        [
            (r"firebaseio.com/v0/user/ghost.json", 200, "null"),
            (r"firebaseio.com/v0/user/nora.json", 200, {"id": "nora", "about": "I am Nora Fielding"}),
            (r"duolingo.com/.*username=ghost", 200, {"users": []}),
            (r"duolingo.com/.*username=nora", 200, {"users": [{"name": "Nora Fielding", "bio": ""}]}),
        ]
    )
    t = Target(name=NORA)
    assert await usernames.check(hn, "ghost", t, ctx) is None
    assert (await usernames.check(hn, "nora", t, ctx)).confidence == Confidence.STRONG
    assert await usernames.check(duo, "ghost", t, ctx) is None
    assert (await usernames.check(duo, "nora", t, ctx)).confidence == Confidence.STRONG
    await ctx.http.close()


@pytest.mark.asyncio
async def test_username_blocked_answers_are_not_findings(ctx_factory):
    site = {"name": "Wall", "category": "social", "url": "https://wall.test/{u}", "probe": "https://wall.test/{u}", "kind": "status"}
    ctx, _ = ctx_factory([(r"wall.test/", 403, "blocked")])
    assert await usernames.check(site, "norafielding", Target(name=NORA), ctx) is None
    assert ctx.http.blocked == {"Wall": 1}
    await ctx.http.close()


@pytest.mark.asyncio
async def test_gravatar_profile_and_avatar(ctx_factory):
    profile = {"entry": [{"displayName": "Nora Fielding", "preferredUsername": "norafx", "currentLocation": "Lisbon", "accounts": [{"shortname": "github", "url": "https://github.com/norafx", "username": "norafx"}], "urls": [{"value": "https://nora.example"}]}]}
    h_profile = gravatar.email_hash("nora.fielding@gmail.com")
    h_avatar = gravatar.email_hash("norafielding@gmail.com")
    ctx, _ = ctx_factory([(rf"gravatar.com/{h_profile}.json", 200, profile), (rf"gravatar.com/avatar/{h_avatar}", 200, "png")])
    t = Target(name=NORA)
    out = await gravatar.run(t, ctx)
    by = {f.value: f for f in out}
    assert by["nora.fielding@gmail.com"].confidence == Confidence.STRONG
    assert {p.value for p in by["nora.fielding@gmail.com"].pivots} >= {"norafx", "https://nora.example", "nora.fielding@gmail.com", "Lisbon"}
    assert by["norafielding@gmail.com"].title == "Gravatar avatar"
    assert by["norafielding@gmail.com"].confidence == Confidence.LEAD
    assert len(out) == 2
    await ctx.http.close()


@pytest.mark.asyncio
async def test_breaches_only_given_addresses_unless_breach_all(ctx_factory):
    analytics = {"ExposedBreaches": {"breaches_details": [{"breach": "LinkedIn", "domain": "linkedin.com", "xposed_date": "2012", "xposed_data": "Emails;Passwords", "details": "..."}]}}
    ctx, log = ctx_factory([(r"xposedornot.com/v1/breach-analytics\?email=nora@example.com", 200, analytics)])
    t = Target(name=NORA, emails=["nora@example.com"])
    out = await breaches.run(t, ctx)
    assert any(f.category == "breach" and f.title == "LinkedIn" and f.confidence == Confidence.CONFIRMED for f in out)
    assert any(f.category == "email" and "1 breach" in f.evidence for f in out)
    assert all("nora@example.com" in u for u in log)  # guessed addresses were not sent anywhere
    await ctx.http.close()


@pytest.mark.asyncio
async def test_breaches_hibp_with_key(ctx_factory):
    ctx, _ = ctx_factory(
        [
            (r"xposedornot", 404, {"Error": "Not found"}),
            (r"haveibeenpwned.com/api/v3/breachedaccount/nora@example.com", 200, [{"Name": "Adobe", "Title": "Adobe", "BreachDate": "2013-10-04", "DataClasses": ["Email addresses", "Passwords"], "Domain": "adobe.com", "PwnCount": 1}]),
        ]
    )
    ctx.env = {"HIBP_API_KEY": "k"}
    out = await breaches.run(Target(emails=["nora@example.com"]), ctx)
    assert any(f.source == "HIBP" and f.title == "Adobe" for f in out)
    await ctx.http.close()


@pytest.mark.asyncio
async def test_github_name_search_profile_and_commit_emails(ctx_factory):
    ctx, _ = ctx_factory(
        [
            (r"api.github.com/search/users", 200, {"items": [{"login": "norafx"}, {"login": "other"}]}),
            (r"api.github.com/users/norafx/events/public", 200, [{"type": "PushEvent", "payload": {"commits": [{"author": {"name": "Nora Fielding", "email": "nora@fielding.example"}}, {"author": {"name": "bot", "email": "x@users.noreply.github.com"}}]}}]),
            (r"api.github.com/users/norafx$", 200, {"login": "norafx", "name": "Nora Fielding", "html_url": "https://github.com/norafx", "blog": "nora.example", "twitter_username": "norafx"}),
            (r"api.github.com/users/other$", 200, {"login": "other", "name": "Nora F.", "html_url": "https://github.com/other"}),
        ]
    )
    out = await github.run(Target(name=NORA), ctx)
    by = {(f.category, f.value): f for f in out}
    assert by[("profile", "https://github.com/norafx")].confidence == Confidence.STRONG
    assert by[("profile", "https://github.com/other")].confidence == Confidence.LEAD
    assert by[("email", "nora@fielding.example")].confidence == Confidence.STRONG
    assert ("email", "x@users.noreply.github.com") not in by
    assert ("url", "https://nora.example") in {(p.kind, p.value) for p in by[("profile", "https://github.com/norafx")].pivots}
    await ctx.http.close()


@pytest.mark.asyncio
async def test_keybase_by_name_and_handle(ctx_factory):
    auto = {"completions": [{"components": {"username": {"val": "norafx"}, "full_name": {"val": "Nora Fielding"}, "twitter": {"val": "norafx"}, "github": {"val": "norafx"}, "websites": [{"val": "nora.example"}]}}]}
    lookup = {"them": [{"basics": {"username": "norafielding"}, "profile": {"full_name": "Nora Fielding", "location": "Lisbon", "bio": ""}, "proofs_summary": {"all": [{"proof_type": "reddit", "nametag": "norafx", "human_url": "https://reddit.com/u/norafx"}]}}, None]}
    ctx, _ = ctx_factory([(r"user/autocomplete.json", 200, auto), (r"user/lookup.json", 200, lookup)])
    out = await keybase.run(Target(name=NORA), ctx)
    by = {f.value: f for f in out}
    assert by["https://keybase.io/norafx"].confidence == Confidence.STRONG
    assert by["https://keybase.io/norafielding"].confidence == Confidence.STRONG
    assert {p.value for f in out for p in f.pivots} >= {"norafx", "https://nora.example"}
    await ctx.http.close()


@pytest.mark.asyncio
async def test_search_keeps_only_results_with_the_identifiers(ctx_factory):
    rss = (
        "<?xml version='1.0'?><rss><channel>"
        "<item><title>Nora Fielding - Designer</title><link>https://nora.example/about</link><description>Call +1 650-253-0000 for commissions.</description></item>"
        "<item><title>Random page</title><link>https://junk.example</link><description>nothing here</description></item>"
        "<item><title>Nora Fielding on Fake</title><link>https://fake.test/norafielding</link><description>profile</description></item>"
        "</channel></rss>"
    )
    ctx, _ = ctx_factory([(r"bing.com/search", 200, rss)])
    ctx.engines = ("bing",)
    search.PAUSE = 0
    out = await search.run(Target(name=NORA, phone="+1 650-253-0000"), ctx)
    by = {f.value: f for f in out}
    assert by["https://nora.example/about"].confidence == Confidence.STRONG
    assert by["https://fake.test/norafielding"].confidence == Confidence.LEAD
    assert "https://junk.example" not in by
    await ctx.http.close()


def test_search_queries_shape():
    qs = search.queries(Target(name=NORA, phone="+1 650-253-0000", emails=["nora@example.com"], usernames=["norafx"]))
    labels = [label for label, _ in qs]
    assert labels[:2] == ["name", "name+phone"]
    assert "phone" in labels and "email" in labels and "handle" in labels
    assert len(qs) <= 10


def test_search_ddg_unwrap():
    assert search.unwrap_ddg("//duckduckgo.com/l/?uddg=https%3A%2F%2Fnora.example%2F&rut=abc") == "https://nora.example/"


def test_json_roundtrip_of_findings():
    from footprint.findings import Finding, Pivot, Result

    r = Result(target={"name": "Nora Fielding"})
    r.add([Finding("profile", "Fake", "https://fake.test/n", "Fake", Confidence.LEAD, "x", {"username": "n"}, [Pivot("username", "n")])])
    r.add([Finding("profile", "Fake", "https://fake.test/n/", "Fake", Confidence.STRONG, "better")])  # same key, higher confidence wins
    assert len(r.findings) == 1 and r.findings[0].confidence == Confidence.STRONG
    back = Result.from_json(json.dumps(r.to_dict()))
    assert back.findings[0].value == "https://fake.test/n/"
    assert back.findings[0].confidence == Confidence.STRONG
