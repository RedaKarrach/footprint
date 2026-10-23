"""A single-file HTML report: the same sections as the terminal, with links."""

from __future__ import annotations

import html
import json
from collections import defaultdict

from footprint.findings import Confidence, Finding, Result
from footprint.output import target_line

CSS = """
:root { --bg:#0a0908; --panel:#14110c; --line:#2a2416; --acc:#f5b841; --acc-dim:#8a6a1f; --text:#e8e2d6; --dim:#8c8578; --green:#5ff28a; --cyan:#7fd7ff; --red:#ff6b6b; }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--text); font:14px/1.5 "IBM Plex Mono", ui-monospace, Menlo, Consolas, monospace; }
.wrap { max-width:1100px; margin:0 auto; padding:28px 18px 60px; }
h1 { color:var(--acc); font-size:22px; margin:0 0 4px; }
h1 small { color:var(--dim); font-weight:400; font-size:13px; margin-left:10px; }
h2 { color:var(--acc); font-size:15px; margin:30px 0 8px; border-bottom:1px dashed var(--line); padding-bottom:4px; }
.panel { background:var(--panel); border:1px solid var(--acc-dim); border-radius:6px; padding:12px 14px; margin:14px 0; }
.meta { color:var(--dim); font-size:12.5px; }
table { width:100%; border-collapse:collapse; font-size:13px; }
th { text-align:left; color:var(--dim); font-weight:400; border-bottom:1px solid var(--line); padding:4px 8px; }
td { padding:5px 8px; border-bottom:1px solid #1a160f; vertical-align:top; word-break:break-word; }
a { color:var(--cyan); text-decoration:none; } a:hover { text-decoration:underline; }
.c-confirmed { color:var(--green); font-weight:600; } .c-strong { color:var(--acc); font-weight:600; } .c-lead { color:var(--cyan); } .c-info { color:var(--dim); }
.dim { color:var(--dim); } .k { color:var(--text); font-weight:600; } .hot { color:var(--acc); font-weight:600; }
.snip { color:var(--dim); font-size:12px; }
code { background:#1a160f; padding:1px 5px; border-radius:3px; }
details summary { cursor:pointer; color:var(--dim); margin:6px 0; }
.foot { margin-top:40px; color:var(--dim); font-size:12px; border-top:1px dashed var(--line); padding-top:12px; }
.picture { border-color:var(--text); }
.pic-label { color:var(--dim); font-size:11px; text-transform:uppercase; letter-spacing:.1em; margin-bottom:6px; }
.pic-head { color:var(--acc); font-weight:600; font-size:15px; margin-bottom:6px; }
.pic-val { color:var(--text); } .pic-warn { color:var(--red); }
"""


def esc(s: object) -> str:
    return html.escape(str(s if s is not None else ""))


def link(url: str, text: str | None = None) -> str:
    if url.startswith(("http://", "https://")):
        return f'<a href="{esc(url)}" target="_blank" rel="noopener noreferrer">{esc(text or url)}</a>'
    return esc(text or url)


def conf(c: Confidence) -> str:
    return f'<span class="c-{c.value}">{c.value}</span>'


def table(headers: list[str], rows: list[list[str]]) -> str:
    if not rows:
        return ""
    h = "".join(f"<th>{esc(x)}</th>" for x in headers)
    b = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{h}</tr></thead><tbody>{b}</tbody></table>"


def extras(f: Finding, skip: tuple[str, ...] = ()) -> str:
    parts = []
    for k, v in f.details.items():
        if k in skip or k in ("username", "display_name", "category", "proofs", "accounts", "urls", "domain", "ip", "email", "formats", "search_variants", "snippet", "query", "engine", "kind"):
            continue
        if isinstance(v, str) and v:
            parts.append(f"<span class='dim'>{esc(k)}:</span> {esc(v)[:120]}")
        elif isinstance(v, list) and v and all(isinstance(x, str) for x in v):
            parts.append(f"<span class='dim'>{esc(k)}:</span> {esc(', '.join(v[:12]))[:200]}")
    return " ".join(parts)


def generic(fs: list[Finding], value_header: str, linked: bool = True) -> str:
    rows = []
    for f in fs:
        value = link(f.value) if linked else esc(f.value)
        rows.append([f"<span class='k'>{esc(f.title)}</span>", value, conf(f.confidence), f"{esc(f.evidence)}<br><span class='snip'>{extras(f)}</span>"])
    return table(["What", value_header, "Conf", "Why"], rows)


def profiles(fs: list[Finding]) -> str:
    rows = []
    for f in fs:
        rows.append([f"<span class='k'>{esc(f.source)}</span>", esc(f.details.get("username", "")), conf(f.confidence), link(f.value), f"{esc(f.evidence)}<br><span class='snip'>{extras(f)}</span>"])
    return table(["Site", "Handle", "Conf", "URL", "Why"], rows)


def render(result: Result) -> str:
    who = target_line(result.target)
    counts = {c: sum(1 for f in result.findings if f.confidence == c and f.category != "dork") for c in Confidence}
    parts = [f"<h1>footprint <small>{esc(who)}</small></h1>"]
    parts.append(
        f"<div class='panel'><div>{conf(Confidence.CONFIRMED)} {counts[Confidence.CONFIRMED]} &nbsp; {conf(Confidence.STRONG)} {counts[Confidence.STRONG]} &nbsp; {conf(Confidence.LEAD)} {counts[Confidence.LEAD]} &nbsp; {conf(Confidence.INFO)} {counts[Confidence.INFO]}</div>"
        f"<div class='meta'>{result.checks} checks, {esc(result.started)} to {esc(result.finished)}, modules: {esc(', '.join(result.modules))}"
        + (f", {len(result.errors)} errors" if result.errors else "")
        + "</div></div>"
    )

    from footprint.picture import picture

    pic = picture(result)
    if pic:
        rows = ""
        if pic.headline:
            rows += f"<div class='pic-head'>{esc(pic.headline)}</div>"
        for label, text in pic.lines:
            cls = "pic-warn" if label == "worth closing" else "pic-val"
            rows += f"<div><span class='dim'>{esc(label)}:</span> <span class='{cls}'>{esc(text)}</span></div>"
        if pic.open_first:
            rows += "<div class='dim' style='margin-top:6px'>open first:</div>"
            for what, url in pic.open_first:
                rows += f"<div>&nbsp;&nbsp;<span class='k'>{esc(what)}</span> {link(url)}</div>"
        parts.append(f"<div class='panel picture'><div class='pic-label'>the picture</div>{rows}</div>")

    def section(title: str, body: str) -> None:
        if body:
            parts.append(f"<h2>{esc(title)}</h2>{body}")

    phone = result.by_category("phone")
    section("Phone number", table(["", "", ""], [[f"<span class='k'>{esc(f.title)}</span>", esc(f.value), f"<span class='dim'>{esc(f.evidence)}</span>"] for f in phone]))
    section("Company", generic(result.by_category("company"), "Where"))
    section("Identity", generic(result.by_category("identity"), "Where"))
    prof = result.by_category("profile")
    sure = [f for f in prof if f.confidence.rank >= Confidence.STRONG.rank]
    leads = [f for f in prof if f.confidence == Confidence.LEAD]
    section(f"Profiles tied to the target ({len(sure)})", profiles(sure))
    if leads:
        by_handle: dict[str, list[Finding]] = defaultdict(list)
        for f in leads:
            by_handle[f.details.get("username", "?")].append(f)
        inner = "".join(f"<p><span class='k'>{esc(h)}</span> <span class='dim'>({len(fs)})</span>: " + ", ".join(link(f.value, f.source) for f in sorted(fs, key=lambda f: f.source)) + "</p>" for h, fs in sorted(by_handle.items(), key=lambda kv: -len(kv[1])))
        parts.append(f"<h2>Profile leads ({len(leads)})</h2><p class='dim'>The handle exists on the site; the target's name was not on the page. Open the ones that fit the person you know.</p>{inner}")
    section("Email addresses", generic(result.by_category("email"), "Address", linked=False))
    breaches = result.by_category("breach")
    section(f"Breaches ({len(breaches)})", table(["Address", "Breach", "When", "Exposed", "Via"], [[esc(f.details.get("email", "")), f"<span class='k'>{esc(f.title)}</span>", esc(str(f.details.get("date", ""))[:10]), esc(f.details.get("data", "")), f"<span class='dim'>{esc(f.source)}</span>"] for f in sorted(breaches, key=lambda f: (f.details.get("email", ""), str(f.details.get("date", ""))))]))
    section("In public code", generic(result.by_category("code"), "Identifier", linked=False))
    section("Domains", generic(result.by_category("domain"), "Domain"))
    section("DNS", generic(result.by_category("dns"), "Record", linked=False))
    section("Website", generic(result.by_category("website"), "Value"))
    subs = result.by_category("subdomain")
    if subs:
        hot = [f for f in subs if f.details.get("interesting")]
        rest = [f for f in subs if not f.details.get("interesting") and f.title != "More"]
        more = [f for f in subs if f.title == "More"]
        body = "".join(f"<p><span class='hot'>{esc(f.value)}</span> <span class='dim'>{esc(f.evidence)}</span></p>" for f in hot)
        if rest:
            body += "<p>" + ", ".join(esc(f.value) for f in rest) + f" <span class='dim'>({len(rest)} other hosts)</span></p>"
        body += "".join(f"<p class='dim'>{esc(f.value)}: {esc(f.evidence)}</p>" for f in more)
        parts.append(f"<h2>Subdomains ({len(hot) + len(rest)})</h2>{body}")
    section("Hosts", generic(result.by_category("host"), "Value", linked=False))
    mentions = result.by_category("mention")
    section(f"Web mentions ({len(mentions)})", table(["Conf", "Page", "Why"], [[conf(f.confidence), f"<span class='k'>{esc(f.title)}</span><br>{link(f.value)}<br><span class='snip'>{esc(f.details.get('snippet', ''))}</span>", f"{esc(f.evidence)}<br><span class='dim'>{esc(f.source)}: <code>{esc(f.details.get('query', ''))}</code></span>"] for f in mentions]))
    dorks = result.by_category("dork")
    if dorks:
        rows = []
        for f in dorks:
            links = " · ".join(link(u, k) for k, u in f.details.items() if u)
            rows.append([f"<span class='dim'>{esc(f.title)}</span>", f"<code>{esc(f.value)}</code>" if not f.value.startswith("http") else link(f.value), links])
        parts.append(f"<h2>Queries to run by hand ({len(dorks)})</h2><p class='dim'>Google blocks scripts, so these are links for you to click.</p>" + table(["Finds", "Query", ""], rows))
    if result.errors:
        parts.append(f"<details><summary>{len(result.errors)} errors</summary>" + table(["Source", "URL", "Error"], [[esc(e.get("source", "")), esc(e.get("url", "")), esc(e.get("error", ""))] for e in result.errors]) + "</details>")
    parts.append("<div class='foot'>confirmed = about something you gave &nbsp; strong = a guess whose page shows the name &nbsp; lead = a guess that exists, name not seen on it &nbsp; info = context. Generated by footprint " + esc(result.version) + ". The raw result is embedded below.</div>")
    raw = json.dumps(result.to_dict(), ensure_ascii=False).replace("</", "<\\/")
    parts.append(f"<script type='application/json' id='footprint-result'>{raw}</script>")
    return f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>footprint: {esc(who)}</title><style>{CSS}</style></head><body><div class='wrap'>{''.join(parts)}</div></body></html>"
