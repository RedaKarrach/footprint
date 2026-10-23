"""What a run produces: findings with a confidence level, plus the pivots they open."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import StrEnum


class Confidence(StrEnum):
    CONFIRMED = "confirmed"  # about an identifier the user gave us (their phone, their email, their handle)
    STRONG = "strong"  # a guessed identifier, but the page we found shows the target's full name
    LEAD = "lead"  # a guessed identifier exists somewhere; the name was not seen on it
    INFO = "info"  # derived offline, or context (a search query to run, a format of the number)

    @property
    def rank(self) -> int:
        return {"confirmed": 3, "strong": 2, "lead": 1, "info": 0}[self.value]


CATEGORIES = {
    "phone": "Phone number",
    "identity": "Identity",
    "company": "Company",
    "profile": "Profiles",
    "email": "Email addresses",
    "breach": "Breaches",
    "code": "In public code",
    "domain": "Domains",
    "dns": "DNS",
    "subdomain": "Subdomains",
    "website": "Website",
    "host": "Hosts",
    "mention": "Web mentions",
    "dork": "Queries to run by hand",
}


@dataclass
class Pivot:
    kind: str  # username | email | url | name | location
    value: str
    confidence: Confidence = Confidence.STRONG


@dataclass
class Finding:
    category: str
    title: str
    value: str
    source: str
    confidence: Confidence
    evidence: str = ""
    details: dict = field(default_factory=dict)
    pivots: list[Pivot] = field(default_factory=list)
    round: int = 0

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.category, self.source.lower(), self.value.lower().rstrip("/"))

    def to_dict(self) -> dict:
        d = asdict(self)
        d["confidence"] = self.confidence.value
        d["pivots"] = [{"kind": p.kind, "value": p.value, "confidence": p.confidence.value} for p in self.pivots]
        return d

    @classmethod
    def from_dict(cls, d: dict) -> Finding:
        return cls(
            category=d["category"],
            title=d["title"],
            value=d["value"],
            source=d["source"],
            confidence=Confidence(d["confidence"]),
            evidence=d.get("evidence", ""),
            details=d.get("details", {}),
            pivots=[
                Pivot(p["kind"], p["value"], Confidence(p.get("confidence", "strong"))) for p in d.get("pivots", [])
            ],
            round=d.get("round", 0),
        )


@dataclass
class Result:
    target: dict
    findings: list[Finding] = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)
    checks: int = 0
    started: str = field(default_factory=lambda: datetime.now(UTC).isoformat(timespec="seconds"))
    finished: str = ""
    modules: list[str] = field(default_factory=list)
    version: str = ""
    blocked: dict[str, int] = field(default_factory=dict)

    def add(self, new: list[Finding]) -> None:
        """Merge findings, keeping the higher confidence when the same thing is found twice."""
        index = {f.key: i for i, f in enumerate(self.findings)}
        for f in new:
            i = index.get(f.key)
            if i is None:
                index[f.key] = len(self.findings)
                self.findings.append(f)
            elif f.confidence.rank > self.findings[i].confidence.rank:
                self.findings[i] = f

    def by_category(self, category: str) -> list[Finding]:
        return sorted(
            (f for f in self.findings if f.category == category),
            key=lambda f: (-f.confidence.rank, f.source.lower(), f.value),
        )

    def count(self, category: str | None = None, min_confidence: Confidence = Confidence.INFO) -> int:
        return sum(
            1
            for f in self.findings
            if (category is None or f.category == category) and f.confidence.rank >= min_confidence.rank
        )

    def to_dict(self) -> dict:
        return {
            "footprint": self.version,
            "target": self.target,
            "started": self.started,
            "finished": self.finished,
            "modules": self.modules,
            "checks": self.checks,
            "summary": {
                cat: {c.value: sum(1 for f in self.findings if f.category == cat and f.confidence == c) for c in Confidence}
                for cat in CATEGORIES
            },
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
            "blocked": self.blocked,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    @classmethod
    def from_dict(cls, d: dict) -> Result:
        r = cls(
            target=d.get("target", {}),
            checks=d.get("checks", 0),
            started=d.get("started", ""),
            finished=d.get("finished", ""),
            modules=d.get("modules", []),
            version=d.get("footprint", ""),
            blocked=d.get("blocked", {}),
        )
        r.findings = [Finding.from_dict(x) for x in d.get("findings", [])]
        r.errors = d.get("errors", [])
        return r

    @classmethod
    def from_json(cls, text: str) -> Result:
        return cls.from_dict(json.loads(text))
