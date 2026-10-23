"""The target of a run: a name, a phone number, and whatever else the user knows.

Everything footprint checks starts here. A full name becomes the handles and
addresses a person is likely to have picked; the collectors then go and see
which of those exist and whether the page they find mentions the name.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

# Free mail providers people actually use for personal accounts, most common first.
PROVIDERS = ["gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "icloud.com", "proton.me", "live.com"]

# Surname particles that belong to the last name: "van der Berg", "el Amrani", "de la Cruz".
PARTICLES = {
    "de", "da", "di", "du", "del", "della", "der", "den", "van", "von", "el", "al", "la", "le",
    "bin", "ibn", "ben", "ait", "ould", "mac", "st", "san",
}

_NON_WORD = re.compile(r"[^a-z0-9]+")


def fold(text: str) -> str:
    """Lowercase ASCII with accents stripped: Zoe Mueller-Levy with accents -> plain letters."""
    return unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode().lower()


def slug(text: str) -> str:
    """Letters and digits only: Jean-Luc -> jeanluc."""
    return _NON_WORD.sub("", fold(text))


@dataclass(frozen=True)
class Name:
    raw: str
    first: str
    last: str
    middles: tuple[str, ...] = ()

    @property
    def full(self) -> str:
        return " ".join([self.first, *self.middles, self.last]).strip()

    @property
    def tokens(self) -> tuple[str, ...]:
        """Folded tokens used to recognise the name on a page: every part of two letters or more."""
        parts = [self.first, *self.middles, *self.last.split()]
        return tuple(t for t in (fold(p) for p in parts) if len(t) >= 2 and t not in PARTICLES)

    @property
    def key_tokens(self) -> tuple[str, ...]:
        """First and last name only, folded. Both must appear for a page to count as a match."""
        last = [t for t in fold(self.last).split() if t not in PARTICLES] or fold(self.last).split()
        out = [fold(self.first)] + last[-1:]
        return tuple(t for t in out if t)


def parse_name(raw: str) -> Name | None:
    tokens = [t for t in re.split(r"[\s,]+", raw.strip()) if t]
    if not tokens:
        return None
    if len(tokens) == 1:
        return Name(raw=raw.strip(), first=tokens[0], last="")
    first, *middle, last = tokens
    # Pull particles into the surname so "Ahmed el Amrani" keeps "el Amrani" together.
    while middle and middle[-1].lower() in PARTICLES:
        last = f"{middle.pop()} {last}"
    return Name(raw=raw.strip(), first=first, last=last, middles=tuple(middle))


def mentions(name: Name | None, text: str) -> bool:
    """True when the text contains the first and last name (accents and case ignored).

    Multi-word surnames count when their last word is present, so "Garcia" is
    enough for "Maria Garcia Lopez" when the page abbreviates it.
    """
    if name is None or not text:
        return False
    hay = fold(text)
    keys = name.key_tokens
    if not keys:
        return False
    if len(keys) == 1:
        return bool(re.search(rf"(?<![a-z]){re.escape(keys[0])}(?![a-z])", hay))
    first, last = (re.escape(k) for k in keys)
    # "first last", "first middle last", "last first", "last, first": the two names
    # have to sit together, so "Nora Smith and Bob Fielding" does not count.
    together = rf"(?<![a-z]){first}(?![a-z])(?:\W{{1,3}}[a-z.]{{1,24}}){{0,2}}\W{{1,3}}{last}(?![a-z])"
    reversed_ = rf"(?<![a-z]){last}(?![a-z])\W{{1,3}}{first}(?![a-z])"
    return bool(re.search(together, hay) or re.search(reversed_, hay))


def _last_parts(name: Name) -> list[str]:
    return [slug(p) for p in name.last.split() if p.lower() not in PARTICLES] or [slug(name.last)]


def username_candidates(name: Name, limit: int = 8) -> list[str]:
    """Handles someone with this name is likely to have chosen, most common first.

    Built from real-world habits: firstlast, first.last, first_last, flast,
    lastfirst. "firstl" (mohamedk) is left out on purpose: it exists everywhere
    and is nobody in particular. Single names return just the name.
    """
    f = slug(name.first)
    last_parts = _last_parts(name)
    last = "".join(last_parts)
    if not last:
        return [f] if f else []
    m = "".join(slug(p)[:1] for p in name.middles)
    raw = [
        f"{f}{last}",
        f"{f}.{last}",
        f"{f}_{last}",
        f"{f}-{last}",
        f"{f[:1]}{last}",
        f"{last}{f}",
        f"{last}.{f}",
        f"{f}{m}{last}" if m else "",
        f"{f}.{m}.{last}" if m else "",
        f"{f[:1]}{m}{last}" if m else "",
        f"{last}_{f}",
        f"{f}{last_parts[-1]}" if len(last_parts) > 1 else "",
    ]
    out: list[str] = []
    for u in raw:
        if u and u not in out and 2 <= len(u) <= 39:
            out.append(u)
    return out[:limit]


def email_locals(name: Name, limit: int = 5) -> list[str]:
    """The local part of addresses a person is likely to have: first.last, firstlast, flast..."""
    f = slug(name.first)
    last = "".join(_last_parts(name))
    if not last:
        return [f] if f else []
    raw = [
        f"{f}.{last}", f"{f}{last}", f"{f}_{last}", f"{f[:1]}{last}",
        f"{last}.{f}", f"{f}.{last[:1]}", f"{last}{f}", f"{f}-{last}",
    ]
    out: list[str] = []
    for u in raw:
        if u and u not in out:
            out.append(u)
    return out[:limit]


def email_candidates(
    name: Name, company: str | None = None, providers: list[str] | None = None, per_provider: int = 4
) -> list[str]:
    locals_ = email_locals(name, limit=8)
    out: list[str] = []
    if company:
        out += [f"{u}@{company}" for u in locals_]
    for p in providers or PROVIDERS:
        out += [f"{u}@{p}" for u in locals_[:per_provider]]
    return out


def company_handles(company: str, domains: list[str] | None = None, limit: int = 4) -> list[str]:
    """Handles an organisation is likely to use: acmeinc, acme, acme-inc, plus the domain label."""
    words = [slug(w) for w in re.split(r"[\s&,.-]+", company) if slug(w)]
    stop = {"inc", "ltd", "llc", "sarl", "sa", "gmbh", "co", "corp", "corporation", "company", "the", "plc", "sas", "bv", "ag"}
    core = [w for w in words if w not in stop] or words
    raw = ["".join(core)] + [slug(d.split(".")[0]) for d in domains or []] + ["".join(words), "-".join(core), "_".join(core)]
    out: list[str] = []
    for u in raw:
        if u and 2 <= len(u) <= 39 and u not in out:
            out.append(u)
    return out[:limit]


@dataclass
class Target:
    """What the user told us. Every field is optional; the collectors use what is there."""

    name: Name | None = None
    phone: str | None = None
    emails: list[str] = field(default_factory=list)
    usernames: list[str] = field(default_factory=list)
    company: str | None = None  # an organisation's name
    domains: list[str] = field(default_factory=list)  # websites and mail domains: example.com
    ips: list[str] = field(default_factory=list)
    country: str | None = None  # ISO 3166-1 alpha-2, used to parse a national phone number
    location: str | None = None  # a city or country name, used in search queries only
    urls: list[str] = field(default_factory=list)  # personal sites to look at (given, or found in round one)
    pivot_round: int = 0

    @property
    def label(self) -> str:
        bits = []
        if self.name:
            bits.append(self.name.full)
        if self.phone:
            bits.append(self.phone)
        bits += self.emails + [f"@{u}" for u in self.usernames]
        if self.company:
            bits.append(self.company)
        bits += self.domains + self.ips
        return " / ".join(bits) or "(empty target)"

    @property
    def work_domain(self) -> str | None:
        """The domain work addresses would be on, when one was given."""
        return self.domains[0] if self.domains else None

    def to_dict(self) -> dict:
        return {
            "name": self.name.full if self.name else None,
            "phone": self.phone,
            "emails": list(self.emails),
            "usernames": list(self.usernames),
            "company": self.company,
            "domains": list(self.domains),
            "ips": list(self.ips),
            "country": self.country,
            "location": self.location,
            "urls": list(self.urls),
        }

    @property
    def all_usernames(self) -> list[str]:
        """User-supplied handles first, then the ones derived from the name (or the company)."""
        out = [u.lstrip("@") for u in self.usernames]
        if self.pivot_round == 0:
            if self.name:
                out += [u for u in username_candidates(self.name) if u not in out]
            elif self.company:
                out += [u for u in company_handles(self.company, self.domains) if u not in out]
        return out

    @property
    def all_emails(self) -> list[str]:
        out = [e.lower() for e in self.emails]
        if self.name and self.pivot_round == 0:
            out += [e for e in email_candidates(self.name, self.work_domain) if e not in out]
        return out

    def is_given(self, kind: str, value: str) -> bool:
        """Did the user type this identifier themselves (as opposed to footprint guessing it)?"""
        if self.pivot_round:
            return False  # round-two identifiers came from a page, not from the user
        v = value.lower().lstrip("@")
        if kind == "username":
            return v in {u.lower().lstrip("@") for u in self.usernames}
        if kind == "email":
            return v in {e.lower() for e in self.emails}
        return False
