"""The dns collector with a stubbed resolver."""

from __future__ import annotations

import pytest

from footprint.collectors import Context
from footprint.collectors import dns as dns_mod
from footprint.findings import Confidence
from footprint.target import Target

ANSWERS = {
    ("acme.example", "A"): ["203.0.113.7"],
    ("acme.example", "MX"): ["10 aspmx.l.google.com", "20 alt1.aspmx.l.google.com"],
    ("acme.example", "NS"): ["ns1.cloudflare.com", "ns2.cloudflare.com"],
    ("acme.example", "TXT"): ["v=spf1 include:_spf.google.com include:sendgrid.net ~all", "google-site-verification=abc", "MS=ms123"],
    ("_dmarc.acme.example", "TXT"): ["v=DMARC1; p=none; rua=mailto:d@acme.example"],
}


@pytest.fixture(autouse=True)
def stub_records(monkeypatch):
    async def fake(resolver, name, rtype):  # noqa: ANN001
        return ANSWERS.get((name, rtype), [])

    monkeypatch.setattr(dns_mod, "records", fake)


@pytest.mark.asyncio
async def test_dns_reads_mail_spf_dmarc():
    out = await dns_mod.run(Target(domains=["acme.example"]), Context(http=None))  # type: ignore[arg-type]
    by = {f.title: f for f in out}
    assert by["Addresses"].value == "203.0.113.7"
    assert by["Addresses"].pivots[0].kind == "ip"
    assert "Google Workspace" in by["Mail"].evidence
    assert "sendgrid.net" in by["SPF"].evidence and "soft fail" in by["SPF"].evidence
    assert "monitor only" in by["DMARC"].evidence and by["DMARC"].details["policy"] == "none"
    assert "google" in by["TXT verifications"].value and "MS" in by["TXT verifications"].value


@pytest.mark.asyncio
async def test_dns_nothing():
    out = await dns_mod.run(Target(domains=["gone.example"]), Context(http=None))  # type: ignore[arg-type]
    assert len(out) == 1 and out[0].title == "No DNS" and out[0].confidence == Confidence.INFO
