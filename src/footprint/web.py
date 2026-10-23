"""A small local web UI for footprint.

`footprint web` starts an HTTP server on localhost and opens a page where you fill
in what you have and watch the findings arrive. It is the same engine as the CLI,
so it reads only public sources and keeps everything on your machine.

It binds to 127.0.0.1 by default: only this computer can reach it. `--host 0.0.0.0`
opens it to your network, which is for putting it on a box you control, not for
publishing a people-search site to the world.
"""

from __future__ import annotations

import asyncio
import json
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from urllib.parse import parse_qs, urlparse

from footprint import __version__, engine
from footprint.findings import Result
from footprint.picture import picture
from footprint.report import render as render_html
from footprint.target import Target, parse_name


def asset(name: str) -> bytes:
    return resources.files("footprint.data").joinpath(name).read_bytes()


def clean_domain(value: str) -> str:
    v = value.strip().lower()
    if "://" in v:
        v = urlparse(v).netloc
    return v.split("/")[0].split(":")[0].removeprefix("www.")


# In public mode the hosted instance is a recon tool for infrastructure and
# organisations, not a people-finder. These are the kinds it will answer; a request
# to look up a person by name, phone or email is refused. The private (default)
# server, the one you run on your own machine, has no such limit.
PUBLIC_KINDS = ("domain", "company", "ip", "username")
PERSON_FIELDS = ("name", "phone", "email")


def target_from_query(q: dict[str, list[str]], public: bool = False) -> Target:
    def one(key: str) -> str:
        return (q.get(key, [""])[0] or "").strip()

    def many(key: str) -> list[str]:
        return [x.strip() for x in one(key).replace(";", ",").split(",") if x.strip()]

    if public:
        kind = one("kind")
        if kind and kind not in PUBLIC_KINDS:
            raise ValueError("This public instance looks up domains, companies, IPs and handles, not people. Run footprint on your own machine for name, phone or email lookups.")
        if any(one(f) or many(f) for f in PERSON_FIELDS):
            raise ValueError("This public instance does not look people up by name, phone or email. Run footprint on your own machine for that.")

    name = "" if public else one("name")
    t = Target(
        name=parse_name(name) if name else None,
        phone=None if public else (one("phone") or None),
        emails=[] if public else [e.lower() for e in many("email")],
        usernames=[u.lstrip("@") for u in many("username")],
        company=one("company") or None,
        domains=[clean_domain(d) for d in many("domain") if clean_domain(d)],
        ips=many("ip"),
        country=(one("country") or "").upper() or None,
        location=None if public else (one("location") or None),
    )
    return t


def picture_dict(result: Result) -> dict:
    p = picture(result)
    return {"headline": p.headline, "lines": p.lines, "open_first": p.open_first}


def result_payload(result: Result) -> dict:
    d = result.to_dict()
    d["picture"] = picture_dict(result)
    return d


class Handler(BaseHTTPRequestHandler):
    server_version = f"footprint/{__version__}"
    public = False
    rate_window: dict[str, list[float]] = {}

    def log_message(self, *args: object) -> None:  # quiet
        pass

    def _rate_ok(self) -> bool:
        """A light per-IP limit, only on the public build, so one visitor cannot
        drain the shared API budget for everyone."""
        if not self.public:
            return True
        import time

        ip = self.headers.get("x-forwarded-for", self.client_address[0]).split(",")[0].strip()
        now = time.time()
        hits = [t for t in self.rate_window.get(ip, []) if now - t < 600]
        if len(hits) >= 12:
            return False
        hits.append(now)
        self.rate_window[ip] = hits
        return True

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        route = parsed.path
        q = parse_qs(parsed.query)
        try:
            if route == "/" or route == "/index.html":
                self._send(200, asset("web.html"), "text/html; charset=utf-8")
            elif route == "/app.js":
                self._send(200, asset("web.js"), "text/javascript; charset=utf-8")
            elif route == "/mode":
                self._send(200, json.dumps({"public": self.public, "allowed": list(PUBLIC_KINDS), "version": __version__}).encode(), "application/json")
            elif route in ("/run", "/result.json", "/report") and not self._rate_ok():
                self._send(429, json.dumps({"error": "Too many lookups from your address. Wait a few minutes, or run footprint on your own machine with no limit."}).encode(), "application/json")
            elif route == "/run":
                self._stream(q)
            elif route in ("/result.json", "/report"):
                self._oneshot(q, route)
            else:
                self._send(404, b"not found", "text/plain")
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _opts(self) -> engine.Options:
        return engine.Options(engines=("bing", "mojeek"))

    def _stream(self, q: dict[str, list[str]]) -> None:
        try:
            target = target_from_query(q, public=self.public)
        except Exception as e:  # noqa: BLE001
            self._send(400, json.dumps({"error": str(e)}).encode(), "application/json")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()

        lock = threading.Lock()

        def sse(event: str, data: dict) -> None:
            chunk = f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n".encode()
            with lock:
                self.wfile.write(chunk)
                self.wfile.flush()

        def on_progress(ev: str, mod: str, a: int, b: int) -> None:
            if ev == "start":
                sse("start", {"module": mod})
            elif ev == "pivot":
                sse("pivot", {"usernames": a, "rest": b})

        def on_findings(mod: str, findings: list) -> None:
            sse("module", {"module": mod, "findings": [f.to_dict() for f in findings]})

        async def go() -> Result:
            return await engine.run(target, self._opts(), progress=on_progress, sink=on_findings)

        try:
            result = asyncio.run(go())
            sse("done", result_payload(result))
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:  # noqa: BLE001
            try:
                sse("done", {"error": f"{type(e).__name__}: {e}", "findings": [], "errors": [{"source": "footprint", "error": str(e)}]})
            except OSError:
                pass

    def _oneshot(self, q: dict[str, list[str]], route: str) -> None:
        try:
            target = target_from_query(q, public=self.public)
        except Exception as e:  # noqa: BLE001
            self._send(400, json.dumps({"error": str(e)}).encode(), "application/json")
            return
        result = asyncio.run(engine.run(target, self._opts()))
        if route == "/result.json":
            self._send(200, result.to_json().encode("utf-8"), "application/json; charset=utf-8")
        else:
            self._send(200, render_html(result).encode("utf-8"), "text/html; charset=utf-8")


def serve(host: str = "127.0.0.1", port: int = 8713, open_browser: bool = True, public: bool = False) -> None:
    Handler.public = public
    httpd = ThreadingHTTPServer((host, port), Handler)
    url = f"http://{'127.0.0.1' if host in ('0.0.0.0', '::') else host}:{port}/"
    shown = host if host not in ("0.0.0.0", "::") else f"{host} (every interface on this machine)"
    print(f"footprint {__version__} is serving at {url}")
    print(f"  bound to {shown}")
    if public:
        print("  PUBLIC mode: domains, companies, IPs and handles only; no name/phone/email lookups.")
    elif host in ("0.0.0.0", "::"):
        print("  reachable from your network. For a public instance, add --public so it is not a people-finder.")
    print("  press Ctrl+C to stop.")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped.")
    finally:
        httpd.server_close()


def main() -> None:
    """Entry point for container hosts: reads PORT and FOOTPRINT_PUBLIC from the env."""
    import os

    port = int(os.environ.get("PORT", "7860"))
    public = os.environ.get("FOOTPRINT_PUBLIC", "1") not in ("0", "", "false", "no")
    serve(host="0.0.0.0", port=port, open_browser=False, public=public)  # noqa: S104 - a container binds every interface by design


if __name__ == "__main__":
    main()
