import pytest

from footprint.collectors import Context
from footprint.collectors import phone as phone_mod
from footprint.collectors.dorks import build
from footprint.findings import Confidence
from footprint.target import Target, parse_name


@pytest.mark.asyncio
async def test_phone_offline_facts():
    t = Target(phone="+1 650-253-0000")
    out = await phone_mod.run(t, Context(http=None))  # type: ignore[arg-type]
    by = {f.title: f for f in out}
    assert by["Number"].value == "+16502530000"
    assert by["Number"].confidence == Confidence.CONFIRMED
    assert "United States" in by["Country"].value
    assert "Mountain View" in by["Area"].value
    assert "America/Los_Angeles" in by["Time zone"].value
    assert "(650) 253-0000" in by["Formats"].value


@pytest.mark.asyncio
async def test_phone_national_with_country_hint():
    t = Target(phone="06 12 34 56 78", country="FR")
    out = await phone_mod.run(t, Context(http=None))  # type: ignore[arg-type]
    by = {f.title: f for f in out}
    assert by["Number"].value == "+33612345678"
    assert by["Line type"].value == "mobile"
    assert by["Country"].value.startswith("France")


@pytest.mark.asyncio
async def test_phone_unparseable():
    out = await phone_mod.run(Target(phone="hello"), Context(http=None))  # type: ignore[arg-type]
    assert len(out) == 1 and out[0].confidence == Confidence.INFO


def test_search_variants_dedup():
    num = phone_mod.parse("+212612345678", None)
    v = phone_mod.search_variants(num)
    assert v[0] == "+212 612-345678" or v[0].startswith("+212")
    assert len(v) == len(set(v))


def test_dorks_cover_name_phone_email_handle():
    t = Target(name=parse_name("Nora Fielding"), phone="+1 650-253-0000", emails=["nora@example.com"], usernames=["norafx"], company="Acme", domains=["acme.com"], location="Lisbon")
    qs = [q for _, q in build(t)]
    assert any("linkedin.com" in q for q in qs)
    assert any("(650) 253-0000" in q for q in qs)
    assert any("nora@example.com" in q for q in qs)
    assert any('"norafx"' in q for q in qs)
    assert any("site:acme.com" in q for q in qs)
    assert any("Lisbon" in q for q in qs)
