"""Where an email, a handle or a domain shows up in public code: GitHub code search
and commit search. An address committed to a repo is a strong tie and sometimes a
real name; a domain in code can be an integration, a customer, or a leak.
"""

from __future__ import annotations

from urllib.parse import quote

from footprint.collectors import Context
from footprint.collectors.github import headers as gh_headers
from footprint.collectors.github import token
from footprint.findings import Confidence, Finding, Pivot
from footprint.http import dig
from footprint.target import Target

NAME = "code"
DESCRIPTION = "GitHub code and commits that contain a given email, handle or domain (needs a GitHub token)"
OFFLINE = False
PIVOT = True

API = "https://api.github.com"


async def code_search(term: str, label: str, target: Target, ctx: Context, conf: Confidence) -> list[Finding]:
    r, data = await ctx.http.get_json(f"{API}/search/code?q={quote(chr(34) + term + chr(34))}&per_page=5", source="GitHub code", headers=gh_headers(ctx))
    if r is None or r.status_code != 200 or not isinstance(data, dict):
        if r is not None and r.status_code == 403:
            ctx.http.errors.append({"source": "GitHub code", "url": "api.github.com/search/code", "error": "code search needs a token and has a low rate limit; set GITHUB_TOKEN"})
        return []
    total = data.get("total_count") or 0
    if not total:
        return []
    items = data.get("items") or []
    repos = sorted({dig(i, "repository.full_name") for i in items if dig(i, "repository.full_name")})
    first = items[0]
    return [
        Finding(
            "code",
            f"{label} in public code",
            term,
            "GitHub code",
            conf,
            f"{total} file(s), e.g. {dig(first, 'repository.full_name')}/{first.get('path', '')}",
            {"term": term, "total": total, "repos": repos[:8], "example": first.get("html_url", "")},
            [],
            target.pivot_round,
        )
    ]


async def commit_search(email: str, target: Target, ctx: Context, conf: Confidence) -> list[Finding]:
    r, data = await ctx.http.get_json(f"{API}/search/commits?q=author-email:{quote(email)}&per_page=5&sort=author-date", source="GitHub commits", headers=gh_headers(ctx))
    if r is None or r.status_code != 200 or not isinstance(data, dict):
        return []
    total = data.get("total_count") or 0
    if not total:
        return []
    items = data.get("items") or []
    authors = sorted({dig(i, "commit.author.name") for i in items if dig(i, "commit.author.name")})
    repos = sorted({dig(i, "repository.full_name") for i in items if dig(i, "repository.full_name")})
    pivots = [Pivot("name", a, Confidence.STRONG) for a in authors if target.name is None]
    return [
        Finding(
            "code",
            "Commits by this address",
            email,
            "GitHub commits",
            conf,
            f"{total} commit(s) as {', '.join(authors) or 'unknown'}" + (f" in {', '.join(repos[:4])}" if repos else ""),
            {"email": email, "total": total, "authors": authors, "repos": repos[:8], "example": dig(items[0], "html_url") or ""},
            pivots,
            target.pivot_round,
        )
    ]


def applies(target: Target) -> bool:
    if not (target.emails or target.usernames or target.domains or target.all_emails or (target.pivot_round and (target.emails or target.usernames))):
        return False
    return True


async def run(target: Target, ctx: Context) -> list[Finding]:
    if not token(ctx.env):
        if target.pivot_round == 0:
            ctx.http.errors.append({"source": "GitHub code", "url": "", "error": "skipped: code search needs a GitHub token (GITHUB_TOKEN, or log in with the gh CLI)"})
        return []
    # Only identifiers we have a reason to trust: given ones, or confirmed in round one.
    emails = [e.lower() for e in target.emails] if target.pivot_round == 0 else target.all_emails
    handles = [h.lstrip("@") for h in target.usernames]
    domains = list(target.domains)
    jobs: list = []
    for e in emails[:4]:
        conf = Confidence.CONFIRMED if target.is_given("email", e) else Confidence.STRONG
        jobs.append(("commit", e, conf))
        jobs.append(("code", e, "Email", conf))
    for h in handles[:3]:
        conf = Confidence.CONFIRMED if target.is_given("username", h) else Confidence.STRONG
        jobs.append(("code", h, "Handle", conf))
    for d in domains[:2]:
        jobs.append(("code", d, "Domain", Confidence.LEAD))
    total = len(jobs)
    done = 0
    ctx.tick(NAME, 0, total or 1)
    out: list[Finding] = []
    for job in jobs:
        if job[0] == "commit":
            out += await commit_search(job[1], target, ctx, job[2])
        else:
            out += await code_search(job[1], job[2], target, ctx, job[3])
        done += 1
        ctx.tick(NAME, done, total or 1)
    return out
