"""Has an address shown up in a data breach? XposedOrNot answers without a key.
Have I Been Pwned answers with more detail if HIBP_API_KEY is set.

Only addresses footprint has a reason to believe are the target's are checked:
the ones the user typed, and the ones a profile confirmed (pivot round). Pass
--breach-all to check every guessed address too.
"""

from __future__ import annotations

import asyncio

from footprint.collectors import Context
from footprint.findings import Confidence, Finding
from footprint.target import Target

NAME = "breaches"
DESCRIPTION = "Breach exposure of confirmed addresses (XposedOrNot; HIBP with HIBP_API_KEY)"
OFFLINE = False
PIVOT = True


def emails_to_check(target: Target, ctx: Context) -> list[str]:
    if ctx.breach_all or target.pivot_round > 0:
        return target.all_emails
    return [e.lower() for e in target.emails]


async def xposedornot(email: str, conf: Confidence, target: Target, ctx: Context) -> list[Finding]:
    r, data = await ctx.http.get_json(
        f"https://api.xposedornot.com/v1/breach-analytics?email={email}", source="XposedOrNot"
    )
    out: list[Finding] = []
    if r is None:
        return out
    if r.status_code == 200 and isinstance(data, dict):
        details = (data.get("ExposedBreaches") or {}).get("breaches_details") or []
        for b in details:
            name = b.get("breach") or "?"
            out.append(
                Finding(
                    "breach",
                    name,
                    f"{email} in {name}",
                    "XposedOrNot",
                    conf,
                    (b.get("details") or "")[:200],
                    {
                        "email": email,
                        "breach": name,
                        "domain": b.get("domain", ""),
                        "date": str(b.get("xposed_date", "")),
                        "data": b.get("xposed_data", ""),
                        "records": b.get("xposed_records", ""),
                        "industry": b.get("industry", ""),
                    },
                    [],
                    target.pivot_round,
                )
            )
        if not details:
            # Older shape: {"breaches": [["A", "B"]]}
            r2, d2 = await ctx.http.get_json(f"https://api.xposedornot.com/v1/check-email/{email}", source="XposedOrNot")
            if r2 is not None and r2.status_code == 200 and isinstance(d2, dict):
                for name in (d2.get("breaches") or [[]])[0]:
                    out.append(Finding("breach", name, f"{email} in {name}", "XposedOrNot", conf, "", {"email": email, "breach": name}, [], target.pivot_round))
    return out


async def hibp(email: str, conf: Confidence, target: Target, ctx: Context) -> list[Finding]:
    key = ctx.env.get("HIBP_API_KEY")
    if not key:
        return []
    r, data = await ctx.http.get_json(
        f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false",
        source="HIBP",
        headers={"hibp-api-key": key, "user-agent": "footprint"},
    )
    if r is None or r.status_code != 200 or not isinstance(data, list):
        if r is not None and r.status_code == 401:
            ctx.http.errors.append({"source": "HIBP", "url": "haveibeenpwned.com", "error": "HIBP_API_KEY was rejected (401)"})
        return []
    return [
        Finding(
            "breach",
            b.get("Title") or b.get("Name") or "?",
            f"{email} in {b.get('Name')}",
            "HIBP",
            conf,
            (b.get("Description") or "")[:200],
            {
                "email": email,
                "breach": b.get("Name", ""),
                "domain": b.get("Domain", ""),
                "date": b.get("BreachDate", ""),
                "data": "; ".join(b.get("DataClasses", [])),
                "records": b.get("PwnCount", ""),
            },
            [],
            target.pivot_round,
        )
        for b in data
    ]


def applies(target: Target) -> bool:
    return bool(target.emails) or (target.pivot_round == 0 and bool(target.all_emails))


async def run(target: Target, ctx: Context) -> list[Finding]:
    emails = emails_to_check(target, ctx)
    done = 0
    out: list[Finding] = []

    async def one(e: str) -> None:
        nonlocal done
        conf = Confidence.CONFIRMED if target.is_given("email", e) else (Confidence.STRONG if target.pivot_round else Confidence.LEAD)
        try:
            found = await xposedornot(e, conf, target, ctx) + await hibp(e, conf, target, ctx)
            if found:
                names = sorted({f.details.get("breach", f.title) for f in found})
                found.append(
                    Finding("email", "In data breaches", e, "breaches", conf, f"{len(names)} breach(es): " + ", ".join(names[:8]) + (" ..." if len(names) > 8 else ""), {"email": e, "breaches": names}, [], target.pivot_round)
                )
            out.extend(found)
        finally:
            done += 1
            ctx.tick(NAME, done, len(emails))

    ctx.tick(NAME, 0, len(emails))
    # XposedOrNot rate-limits; a few at a time is plenty.
    for i in range(0, len(emails), 3):
        await asyncio.gather(*(one(e) for e in emails[i : i + 3]))
    return out
