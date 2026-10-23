"""The picture: a factual roll-up of a result. Not guesses, just the findings read
back in order of what someone would do with them: who this is, where to reach them,
where they are, what is exposed, and the best links to open first.

Everything here is derived from findings already shown below it, so it never claims
more than the evidence. It exists because a long list of rows is not an answer, and
the first question is always "so what does this add up to".
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from footprint.findings import Confidence, Result

DEV_SOURCES = {"GitHub", "GitLab", "Codeberg", "Dev.to", "Stack Overflow", "Hacker News", "Hugging Face", "Codeforces", "LeetCode", "OpenAlex"}
SOCIAL_SOURCES = {"Mastodon", "Bluesky", "Pinterest", "YouTube", "SoundCloud", "Flickr", "Snapchat", "Telegram", "VK"}


@dataclass
class Picture:
    headline: str = ""
    lines: list[tuple[str, str]] = field(default_factory=list)  # (label, text)
    open_first: list[tuple[str, str]] = field(default_factory=list)  # (what, url)

    def __bool__(self) -> bool:
        return bool(self.lines or self.open_first)


def _locations(result: Result) -> list[str]:
    seen: Counter[str] = Counter()
    for f in result.findings:
        if f.confidence.rank < Confidence.STRONG.rank:
            continue
        for key in ("location", "city", "region", "registrant_country", "country"):
            v = f.details.get(key)
            if isinstance(v, str) and v.strip() and len(v) <= 60 and v.lower() not in ("none", "earth"):
                seen[v.strip()] += 1
    picks = [loc for loc, _ in seen.most_common(8)]
    # Drop bare two-letter country codes once a spelled-out place is present, and
    # drop any value already contained in a longer one ("AU" under "Australia").
    out: list[str] = []
    for loc in picks:
        low = loc.lower()
        if len(loc) == 2 and loc.isupper() and any(len(o) > 2 for o in picks):
            continue
        if any(low != o.lower() and low in o.lower() for o in picks):
            continue
        if loc not in out:
            out.append(loc)
    return out[:3]


def picture(result: Result) -> Picture:
    p = Picture()
    strong = [f for f in result.findings if f.confidence.rank >= Confidence.STRONG.rank]
    t = result.target

    # Who / what is this.
    subject = t.get("name") or t.get("company") or (t.get("domains") or [None])[0] or (t.get("emails") or [None])[0] or (t.get("usernames") and f"@{t['usernames'][0]}") or "this target"

    if t.get("name") or t.get("usernames"):
        dev = sum(1 for f in strong if f.source in DEV_SOURCES)
        social = sum(1 for f in strong if f.source in SOCIAL_SOURCES)
        academic = any(f.source in ("OpenAlex", "ORCID") and f.confidence.rank >= Confidence.STRONG.rank for f in strong)
        role = []
        if dev >= 2:
            role.append("writes code in the open")
        if academic:
            role.append("publishes research")
        if social >= 2 and dev < 2:
            role.append("active on social platforms")
        headline = subject
        if role:
            headline += ": " + ", ".join(role)
        p.headline = headline
    elif t.get("company") or t.get("domains"):
        p.headline = subject

    # Where to reach them: confirmed contact points.
    contacts: list[str] = []
    if t.get("phone"):
        phone_f = next((f for f in result.findings if f.category == "phone" and f.title == "Number"), None)
        if phone_f:
            d = phone_f.details
            contacts.append(f"{phone_f.value} ({d.get('line_type', '')} in {d.get('country', '')}{', ' + d.get('carrier') if d.get('carrier') else ''})")
    confirmed_emails = sorted({f.details.get("email", f.value) for f in result.findings if f.category == "email" and f.confidence == Confidence.CONFIRMED and "@" in f.details.get("email", f.value)})
    strong_emails = sorted({f.details.get("email", f.value) for f in result.findings if f.category == "email" and f.confidence == Confidence.STRONG and "@" in f.details.get("email", f.value)})
    for e in (confirmed_emails + strong_emails)[:4]:
        contacts.append(e)
    if contacts:
        p.lines.append(("reach at", ", ".join(dict.fromkeys(contacts))))

    # Where they are.
    locs = _locations(result)
    if locs:
        p.lines.append(("seems to be in", ", ".join(locs)))

    # What they run (domain/company).
    tech = next((f for f in result.findings if f.category == "website" and f.title == "Runs on"), None)
    if tech:
        p.lines.append(("site runs on", tech.value[:120]))
    mail = next((f for f in result.findings if f.category == "dns" and f.title == "Mail" and f.details.get("provider")), None)
    if mail:
        p.lines.append(("mail through", mail.details["provider"]))

    # What is exposed.
    exposures: list[str] = []
    breaches = sorted({f.title for f in result.findings if f.category == "breach"})
    if breaches:
        exposures.append(f"{len(breaches)} breach(es): {', '.join(breaches[:6])}")
    spoofable = [f for f in result.findings if f.category == "dns" and f.title == "DMARC" and f.details.get("policy") in ("none", "")]
    if spoofable:
        exposures.append("mail can be spoofed (DMARC not enforced)")
    hot_subs = [f.value for f in result.findings if f.category == "subdomain" and f.details.get("interesting")]
    if hot_subs:
        exposures.append(f"{len(hot_subs)} internal-looking host(s): {', '.join(hot_subs[:4])}")
    cves = next((f for f in result.findings if f.category == "host" and "CVE" in f.title), None)
    if cves:
        exposures.append(f"a host with known CVEs ({cves.details.get('ip', '')})")
    archived = next((f for f in result.findings if f.category == "website" and f.title == "Archived files worth a look"), None)
    if archived:
        exposures.append("files of interest in the Wayback Machine")
    code = [f for f in result.findings if f.category == "code"]
    if code:
        exposures.append(f"appears in public code ({len(code)} search(es) hit)")
    if exposures:
        p.lines.append(("worth closing", "; ".join(exposures)))

    # Open these first: the single best link per kind, highest confidence.
    picks: list[tuple[str, str]] = []
    best_profile = next((f for f in strong if f.category in ("profile", "identity") and f.value.startswith("http")), None)
    if best_profile:
        picks.append((best_profile.source, best_profile.value))
    site = next((f for f in result.findings if f.category in ("domain", "website") and f.title in ("Personal site", "Front page") and f.value.startswith("http")), None)
    if site:
        picks.append(("their site", site.value))
    mention = next((f for f in result.findings if f.category == "mention" and f.confidence.rank >= Confidence.STRONG.rank), None) or next((f for f in result.findings if f.category == "mention"), None)
    if mention:
        picks.append(("a page about them", mention.value))
    p.open_first = picks[:4]
    return p
