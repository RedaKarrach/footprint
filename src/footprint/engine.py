"""Run the collectors, then run the ones that pivot on what round one found."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

import httpx

from footprint import __version__
from footprint.collectors import MODULE_NAMES, Context, load
from footprint.findings import Confidence, Finding, Result
from footprint.http import Http
from footprint.target import Target, parse_name

Progress = Callable[[str, str, int, int], None]


@dataclass
class Options:
    modules: list[str] | None = None  # None = all
    skip: list[str] = field(default_factory=list)
    offline: bool = False
    pivot: bool = True
    timeout: float = 12.0
    concurrency: int = 24
    proxy: str | None = None
    engines: tuple[str, ...] = ("bing", "mojeek")
    breach_all: bool = False


def selected_modules(opts: Options) -> list[str]:
    names = list(opts.modules) if opts.modules else list(MODULE_NAMES)
    unknown = [n for n in names + list(opts.skip) if n not in MODULE_NAMES]
    if unknown:
        raise ValueError(f"unknown module(s): {', '.join(unknown)}. Known: {', '.join(MODULE_NAMES)}")
    names = [n for n in names if n not in opts.skip]
    if opts.offline:
        names = [n for n in names if load(n).OFFLINE]
    return names


def pivots_from(findings: list[Finding], target: Target) -> Target | None:
    """A second target made of the identifiers round one confirmed, minus what we already had."""
    known_users = {u.lower() for u in target.all_usernames}
    known_emails = {e.lower() for e in target.all_emails}
    known_urls = {u.lower().rstrip("/") for u in target.urls}
    known_ips = {ip for ip in target.ips}
    users: list[str] = []
    emails: list[str] = []
    urls: list[str] = []
    ips: list[str] = []
    found_name: str | None = None
    for f in findings:
        if f.confidence.rank < Confidence.STRONG.rank:
            continue
        for p in f.pivots:
            if p.confidence.rank < Confidence.STRONG.rank:
                continue
            v = p.value.strip()
            if p.kind == "username":
                v = v.lstrip("@")
                if v and v.lower() not in known_users and v.lower() not in (u.lower() for u in users) and len(v) <= 39:
                    users.append(v)
            elif p.kind == "email":
                if "@" in v and v.lower() not in known_emails and v.lower() not in emails:
                    emails.append(v.lower())
            elif p.kind == "url":
                key = v.lower().rstrip("/")
                if v.startswith(("http://", "https://")) and key not in known_urls and key not in (u.lower().rstrip("/") for u in urls):
                    urls.append(v)
            elif p.kind == "ip":
                if v not in known_ips and v not in ips:
                    ips.append(v)
            elif p.kind == "name" and target.name is None and found_name is None and len(v.split()) >= 2:
                found_name = v
    if not (users or emails or urls or ips or found_name):
        return None
    return Target(
        name=parse_name(found_name) if found_name else target.name,
        emails=emails[:12],
        usernames=users[:12],
        urls=urls[:12],
        ips=ips[:6],
        company=target.company,
        country=target.country,
        location=target.location,
        pivot_round=1,
    )


FindingsSink = Callable[[str, list[Finding]], None]


async def run_round(target: Target, names: list[str], ctx: Context, result: Result, progress: Progress | None, sink: FindingsSink | None = None) -> list[Finding]:
    mods = [load(n) for n in names if load(n).applies(target)]
    if target.pivot_round:
        mods = [m for m in mods if m.PIVOT]
    found: list[Finding] = []

    async def one(mod) -> None:  # noqa: ANN001
        if progress:
            progress("start", mod.NAME, 0, 0)
        try:
            out = await mod.run(target, ctx)
            for f in out:
                f.round = target.pivot_round
            found.extend(out)
            if sink and out:
                sink(mod.NAME, out)
            if progress:
                progress("done", mod.NAME, len(out), 0)
        except Exception as e:  # noqa: BLE001 - keep the other collectors' results
            result.errors.append({"source": mod.NAME, "url": "", "error": f"{type(e).__name__}: {e}"[:300]})
            if progress:
                progress("error", mod.NAME, 0, 0)

    await asyncio.gather(*(one(m) for m in mods))
    return found


async def run(target: Target, opts: Options, progress: Progress | None = None, transport: httpx.AsyncBaseTransport | None = None, sink: FindingsSink | None = None) -> Result:
    names = selected_modules(opts)
    http = Http(timeout=opts.timeout, concurrency=opts.concurrency, proxy=opts.proxy, transport=transport)
    ctx = Context(http=http, progress=progress, engines=opts.engines, breach_all=opts.breach_all)
    result = Result(target=target.to_dict(), modules=names, version=__version__)
    try:
        first = await run_round(target, names, ctx, result, progress, sink)
        result.add(first)
        if opts.pivot and not opts.offline:
            second = pivots_from(first, target)
            if second is not None:
                if progress:
                    progress("pivot", "", len(second.usernames), len(second.emails) + len(second.urls))
                result.add(await run_round(second, names, ctx, result, progress, sink))
                result.target["pivots"] = {"usernames": second.usernames, "emails": second.emails, "urls": second.urls, "ips": second.ips}
    finally:
        await http.close()
    result.errors.extend(http.errors)
    result.checks = http.checks
    result.blocked = dict(http.blocked)
    result.finished = datetime.now(UTC).isoformat(timespec="seconds")
    return result
