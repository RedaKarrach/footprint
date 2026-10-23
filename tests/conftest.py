"""Everything here runs offline: httpx.MockTransport plays every site."""

from __future__ import annotations

import json
import re
from collections.abc import Callable

import httpx
import pytest

from footprint.collectors import Context
from footprint.http import Http

Route = tuple[str, int, str | dict | list | None]


def make_transport(routes: list[Route], log: list[str] | None = None) -> httpx.MockTransport:
    """routes: (url regex, status, body). JSON bodies are dumped. First match wins; 404 otherwise."""

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if log is not None:
            log.append(url)
        for pattern, status, body in routes:
            if re.search(pattern, url):
                if isinstance(body, dict | list):
                    return httpx.Response(status, json=body, request=request)
                return httpx.Response(status, text=body or "", request=request)
        return httpx.Response(404, text="not found", request=request)

    return httpx.MockTransport(handler)


@pytest.fixture
def ctx_factory() -> Callable[[list[Route]], tuple[Context, list[str]]]:
    def factory(routes: list[Route]) -> tuple[Context, list[str]]:
        log: list[str] = []
        http = Http(transport=make_transport(routes, log))
        return Context(http=http, env={}), log

    return factory


def profile_page(name: str) -> str:
    return f"<html><head><title>{name}</title></head><body><h1>{name}</h1><p>hello</p></body></html>"


def jsonl(obj: object) -> str:
    return json.dumps(obj)
