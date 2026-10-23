"""GitHub: search users by display name, read the profile, and read the email
addresses people leave in their public commits.

Set GITHUB_TOKEN for a higher rate limit. Without it, the token of a logged-in
`gh` CLI is used if there is one; without that, the anonymous limit (60/h) runs
out after a couple of people.
"""

from __future__ import annotations

import asyncio
import re
import subprocess
from urllib.parse import quote

from footprint.collectors import Context
from footprint.findings import Confidence, Finding, Pivot
from footprint.target import Target, mentions

NAME = "github"
DESCRIPTION = "GitHub users with that name, their profile, and emails left in public commits"
OFFLINE = False
PIVOT = True

API = "https://api.github.com"


def token(env: dict[str, str]) -> str:
    """GITHUB_TOKEN or GH_TOKEN, else whatever `gh auth token` has, else nothing."""
    tok = env.get("GITHUB_TOKEN") or env.get("GH_TOKEN")
    if tok:
        return tok
    if "_gh_token" not in env:
        env["_gh_token"] = ""
        try:
            out = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=5, check=False)
            if out.returncode == 0:
                env["_gh_token"] = out.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
    return env["_gh_token"]


def headers(ctx: Context) -> dict[str, str]:
    h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    tok = token(ctx.env)
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    return h


async def profile(login: str, target: Target, ctx: Context, *, given: bool) -> Finding | None:
    r, u = await ctx.http.get_json(f"{API}/users/{login}", source="GitHub", headers=headers(ctx))
    if r is None or r.status_code != 200 or not isinstance(u, dict):
        return None
    name = u.get("name") or ""
    if given:
        conf, why = Confidence.CONFIRMED, "handle you gave"
    elif mentions(target.name, name):
        conf, why = Confidence.STRONG, "profile name matches"
    elif mentions(target.name, " ".join(str(u.get(k) or "") for k in ("bio", "login", "blog", "company"))):
        conf, why = Confidence.STRONG, "profile shows the full name"
    else:
        conf, why = Confidence.LEAD, "search matched the name only partly"
    details = {
        "username": u.get("login"),
        "display_name": name,
        "bio": (u.get("bio") or "")[:300],
        "location": u.get("location") or "",
        "company": u.get("company") or "",
        "website": u.get("blog") or "",
        "email": u.get("email") or "",
        "twitter": u.get("twitter_username") or "",
        "public_repos": u.get("public_repos"),
        "created": (u.get("created_at") or "")[:10],
        "category": "dev",
    }
    pivots: list[Pivot] = []
    if conf.rank >= Confidence.STRONG.rank:
        if details["twitter"]:
            pivots.append(Pivot("username", details["twitter"], Confidence.STRONG))
        if details["website"].startswith(("http://", "https://")):
            pivots.append(Pivot("url", details["website"], Confidence.STRONG))
        elif details["website"]:
            pivots.append(Pivot("url", "https://" + details["website"], Confidence.STRONG))
        if details["email"]:
            pivots.append(Pivot("email", details["email"].lower(), Confidence.STRONG))
        if details["location"]:
            pivots.append(Pivot("location", details["location"], Confidence.STRONG))
    ev = why + (f" / {name}" if name else "")
    return Finding("profile", "GitHub", u.get("html_url") or f"https://github.com/{login}", "GitHub", conf, ev, details, pivots, target.pivot_round)


async def commit_emails(login: str, conf: Confidence, target: Target, ctx: Context) -> list[Finding]:
    r, events = await ctx.http.get_json(f"{API}/users/{login}/events/public?per_page=100", source="GitHub", headers=headers(ctx))
    if r is None or r.status_code != 200 or not isinstance(events, list):
        return []
    found: dict[str, str] = {}
    for ev in events:
        if ev.get("type") != "PushEvent":
            continue
        for c in (ev.get("payload") or {}).get("commits") or []:
            a = c.get("author") or {}
            email = (a.get("email") or "").lower()
            if not email or "@" not in email or email.endswith("users.noreply.github.com"):
                continue
            author = a.get("name") or ""
            if author.lower() == login.lower() or mentions(target.name, author) or re.sub(r"\W", "", author.lower()) == re.sub(r"\W", "", login.lower()):
                found.setdefault(email, author)
    return [
        Finding(
            "email",
            "Email in public commits",
            email,
            "GitHub",
            conf,
            f"commit author '{author}' on github.com/{login}",
            {"email": email, "username": login, "author": author},
            [Pivot("email", email, Confidence.STRONG)],
            target.pivot_round,
        )
        for email, author in found.items()
    ]


def applies(target: Target) -> bool:
    return bool(target.name) or bool(target.usernames)


async def run(target: Target, ctx: Context) -> list[Finding]:
    out: list[Finding] = []
    logins: dict[str, bool] = {u.lstrip("@"): True for u in target.usernames}
    if target.name and target.name.last and target.pivot_round == 0:
        q = quote(f'"{target.name.full}" in:name')
        r, data = await ctx.http.get_json(f"{API}/search/users?q={q}&per_page=8", source="GitHub", headers=headers(ctx))
        if r is not None and r.status_code == 200 and isinstance(data, dict):
            for item in data.get("items", [])[:8]:
                logins.setdefault(item["login"], False)
        elif r is not None and r.status_code in (403, 429):
            ctx.http.errors.append({"source": "GitHub", "url": "api.github.com/search/users", "error": "rate limited; set GITHUB_TOKEN for more"})
    ctx.tick(NAME, 0, len(logins) or 1)
    profiles = await asyncio.gather(*(profile(login, target, ctx, given=given) for login, given in logins.items()))
    done = 0
    for f in profiles:
        done += 1
        ctx.tick(NAME, done, len(logins) or 1)
        if f is None:
            continue
        out.append(f)
        if f.confidence.rank >= Confidence.STRONG.rank:
            out.extend(await commit_emails(f.details["username"], f.confidence, target, ctx))
    return out
