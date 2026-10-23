"""Collectors: each one knows how to turn part of a Target into findings.

A collector is a module with:

    NAME        short id used in --modules / --skip
    DESCRIPTION one line for `footprint modules`
    OFFLINE     True when it never touches the network
    PIVOT       True when it should run again on identifiers found in round one
    applies(target) -> bool
    run(target, ctx) -> list[Finding]

The engine runs every applicable collector concurrently and merges the results.
"""

from __future__ import annotations

import importlib
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from types import ModuleType

from footprint.http import Http

MODULE_NAMES = [
    "phone",
    "dorks",
    "usernames",
    "gravatar",
    "breaches",
    "github",
    "keybase",
    "bluesky",
    "wikidata",
    "orcid",
    "scholar",
    "stackexchange",
    "hackernews",
    "code",
    "search",
    "domains",
    "company",
    "dns",
    "registration",
    "urlscan",
    "subdomains",
    "website",
    "hosts",
]


@dataclass
class Context:
    http: Http
    progress: Callable[[str, str, int, int], None] | None = None
    engines: tuple[str, ...] = ("bing", "mojeek")
    breach_all: bool = False
    env: dict[str, str] = field(default_factory=lambda: dict(os.environ))

    def tick(self, name: str, done: int, total: int) -> None:
        if self.progress:
            self.progress("tick", name, done, total)


def load(name: str) -> ModuleType:
    return importlib.import_module(f"footprint.collectors.{name}")


def all_modules() -> list[ModuleType]:
    return [load(n) for n in MODULE_NAMES]
