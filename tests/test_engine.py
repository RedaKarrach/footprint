"""The engine end to end, on a mocked internet: round one, pivots, round two, report."""

from __future__ import annotations

import pytest
from click.testing import CliRunner

from footprint import engine
from footprint.cli import main
from footprint.findings import Confidence
from footprint.report import render as render_html
from footprint.target import Target, parse_name
from tests.conftest import make_transport, profile_page

NORA = parse_name("Nora Fielding")


@pytest.mark.asyncio
async def test_engine_pivots_from_a_strong_profile():
    log: list[str] = []
    transport = make_transport(
        [
            # round one: the GitHub probe for a guessed handle shows the name and a twitter handle
            (r"api.github.com/users/norafielding$", 200, {"login": "norafielding", "name": "Nora Fielding", "twitter_username": "nfx_draws", "blog": "https://nora.example"}),
            # round two: the pivot handle exists on Mastodon with the name on it
            (r"mastodon.social/api/v1/accounts/lookup\?acct=nfx_draws", 200, {"display_name": "Nora Fielding", "note": "", "fields": []}),
            # the linked site shows the name too
            (r"^https://nora.example/?$", 200, profile_page("Nora Fielding, illustrator")),
        ],
        log,
    )
    opts = engine.Options(modules=["usernames", "domains"], pivot=True, timeout=5)
    result = await engine.run(Target(name=NORA), opts, transport=transport)
    by = {(f.source, f.value): f for f in result.findings}
    gh = by[("GitHub", "https://github.com/norafielding")]
    assert gh.confidence == Confidence.STRONG and gh.round == 0
    mast = by[("Mastodon", "https://mastodon.social/@nfx_draws")]
    assert mast.confidence == Confidence.STRONG and mast.round == 1
    site = by[("domains", "https://nora.example")]
    assert site.title == "Linked site" and site.confidence == Confidence.STRONG
    assert result.target["pivots"]["usernames"] == ["nfx_draws"]
    assert result.checks == len(log)
    assert result.finished


@pytest.mark.asyncio
async def test_engine_no_pivot_and_offline():
    transport = make_transport([])
    result = await engine.run(Target(name=NORA, phone="+1 650-253-0000"), engine.Options(offline=True), transport=transport)
    assert set(result.modules) == {"phone", "dorks"}
    assert result.checks == 0
    assert result.count("phone", Confidence.CONFIRMED) >= 3


def test_selected_modules_rejects_unknown():
    with pytest.raises(ValueError):
        engine.selected_modules(engine.Options(modules=["nope"]))
    assert "search" not in engine.selected_modules(engine.Options(skip=["search"]))


def test_html_report_renders(tmp_path):
    import asyncio

    transport = make_transport([(r"api.github.com/users/norafielding$", 200, {"login": "norafielding", "name": "Nora Fielding"})])
    result = asyncio.run(engine.run(Target(name=NORA, phone="+1 650-253-0000"), engine.Options(modules=["usernames", "phone", "dorks"], pivot=False), transport=transport))
    html = render_html(result)
    assert "<title>footprint: Nora Fielding" in html
    assert "https://github.com/norafielding" in html
    assert "Mountain View" in html
    assert "footprint-result" in html


def test_cli_offline_commands():
    r = CliRunner()
    out = r.invoke(main, ["candidates", "Nora", "Fielding", "-d", "acme.com"])
    assert out.exit_code == 0 and "nora.fielding@acme.com" in out.output
    out = r.invoke(main, ["dorks", "Nora Fielding", "--phone", "+1 650-253-0000"])
    assert out.exit_code == 0 and 'site:linkedin.com/in' in out.output
    out = r.invoke(main, ["sites"])
    assert out.exit_code == 0 and "GitHub" in out.output
    out = r.invoke(main, ["modules"])
    assert out.exit_code == 0 and "usernames" in out.output
    out = r.invoke(main, ["find"])
    assert out.exit_code != 0 and "at least" in out.output
    out = r.invoke(main, ["find", "Nora Fielding", "--phone", "+1 650-253-0000", "--offline", "-q"])
    assert out.exit_code == 0 and "Mountain View" in out.output


def test_cli_demo_and_report(tmp_path):
    r = CliRunner()
    out = r.invoke(main, ["demo", "--html", str(tmp_path / "d.html")])
    assert out.exit_code == 0, out.output
    assert (tmp_path / "d.html").exists()
    assert "footprint" in out.output
