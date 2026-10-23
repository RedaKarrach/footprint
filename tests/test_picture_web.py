"""The picture synthesis and the web layer's query parsing and payload."""

from __future__ import annotations

import pytest

from footprint.findings import Confidence, Finding, Result
from footprint.picture import picture
from footprint.web import clean_domain, picture_dict, target_from_query


def result_with(findings: list[Finding], target: dict) -> Result:
    r = Result(target=target)
    r.add(findings)
    return r


def test_picture_person_dev_contact_location_exposure():
    fs = [
        Finding("phone", "Number", "+442079460958", "phone", Confidence.CONFIRMED, "", {"line_type": "fixed line", "country": "United Kingdom", "carrier": ""}),
        Finding("profile", "GitHub", "https://github.com/nf", "GitHub", Confidence.STRONG, "", {"location": "London"}),
        Finding("profile", "Dev.to", "https://dev.to/nf", "Dev.to", Confidence.STRONG, "", {"location": "London"}),
        Finding("email", "Gravatar profile", "nf@example.com", "Gravatar", Confidence.CONFIRMED, "", {"email": "nf@example.com"}),
        Finding("breach", "LinkedIn", "nf@example.com in LinkedIn", "XposedOrNot", Confidence.STRONG, "", {"email": "nf@example.com"}),
        Finding("mention", "A page", "https://news.example/x", "Bing", Confidence.STRONG, "", {}),
    ]
    p = picture(result_with(fs, {"name": "Nora Fielding", "phone": "+442079460958"}))
    assert "writes code in the open" in p.headline
    labels = dict(p.lines)
    assert "+442079460958" in labels["reach at"] and "nf@example.com" in labels["reach at"]
    assert "London" in labels["seems to be in"]
    assert "LinkedIn" in labels["worth closing"]
    assert any(w == "GitHub" for w, _ in p.open_first)


def test_picture_dedupes_country_codes():
    fs = [
        Finding("host", "Address", "1.1.1.1", "ipwho.is", Confidence.STRONG, "", {"city": "Brisbane", "country": "Australia", "registrant_country": "AU"}),
    ]
    p = picture(result_with(fs, {"ips": ["1.1.1.1"]}))
    loc = dict(p.lines)["seems to be in"]
    assert "AU" not in loc.split(", ")
    assert "Brisbane" in loc and "Australia" in loc


def test_picture_domain_spoofable_and_subdomains():
    fs = [
        Finding("dns", "DMARC", "v=DMARC1; p=none", "dns", Confidence.CONFIRMED, "", {"policy": "none"}),
        Finding("subdomain", "Interesting host", "vpn.acme.example", "crt.sh", Confidence.CONFIRMED, "", {"interesting": True}),
        Finding("website", "Runs on", "WordPress, nginx", "website", Confidence.CONFIRMED, "", {}),
    ]
    p = picture(result_with(fs, {"domains": ["acme.example"]}))
    labels = dict(p.lines)
    assert "spoofed" in labels["worth closing"]
    assert "vpn.acme.example" in labels["worth closing"]
    assert labels["site runs on"].startswith("WordPress")


def test_picture_empty():
    assert not picture(result_with([], {"name": "Nobody Here"}))


def test_clean_domain():
    assert clean_domain("https://www.Example.com/path") == "example.com"
    assert clean_domain("Example.com:8080") == "example.com"


def test_target_from_query_person():
    t = target_from_query({"kind": ["person"], "name": ["Nora Fielding"], "email": ["a@x.com, b@y.com"], "username": ["@nf"], "phone": ["+44 20 7946 0958"]})
    assert t.name.full == "Nora Fielding"
    assert t.emails == ["a@x.com", "b@y.com"]
    assert t.usernames == ["nf"]
    assert t.phone == "+44 20 7946 0958"


def test_target_from_query_domain_and_ip():
    t = target_from_query({"kind": ["domain"], "domain": ["https://www.acme.example/x"]})
    assert t.domains == ["acme.example"]
    t2 = target_from_query({"kind": ["ip"], "ip": ["1.2.3.4"]})
    assert t2.ips == ["1.2.3.4"]


def test_public_mode_allows_recon():
    t = target_from_query({"kind": ["domain"], "domain": ["acme.example"]}, public=True)
    assert t.domains == ["acme.example"]
    t2 = target_from_query({"kind": ["username"], "username": ["acme"]}, public=True)
    assert t2.usernames == ["acme"]


def test_public_mode_refuses_people():
    for q in (
        {"kind": ["person"], "name": ["Jane Doe"]},
        {"kind": ["phone"], "phone": ["+15551234567"]},
        {"kind": ["email"], "email": ["jane@example.com"]},
        {"kind": ["domain"], "domain": ["acme.example"], "name": ["Jane"]},
        {"kind": ["domain"], "domain": ["acme.example"], "phone": ["+15551234567"]},
    ):
        with pytest.raises(ValueError):
            target_from_query(q, public=True)


def test_public_mode_strips_person_fields_even_if_allowed_kind():
    # a name smuggled onto a username lookup is refused, not silently used
    with pytest.raises(ValueError):
        target_from_query({"kind": ["username"], "username": ["acme"], "name": ["Jane Doe"]}, public=True)


def test_picture_dict_shape():
    fs = [Finding("profile", "GitHub", "https://github.com/nf", "GitHub", Confidence.STRONG, "", {"location": "London"})]
    d = picture_dict(result_with(fs, {"name": "Nora Fielding"}))
    assert set(d) == {"headline", "lines", "open_first"}
    assert isinstance(d["lines"], list)
