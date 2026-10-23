"""Terminal rendering with rich: a summary panel, then one section per category."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime

from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from footprint.findings import Confidence, Finding, Result

STYLE = {
    Confidence.CONFIRMED: "bold green",
    Confidence.STRONG: "bold yellow",
    Confidence.LEAD: "cyan",
    Confidence.INFO: "dim",
}
ACCENT = "yellow"
NOUNS = {
    "identity": ("identity", "identities"),
    "company": ("company record", "company records"),
    "breach": ("breach", "breaches"),
    "mention": ("web mention", "web mentions"),
    "subdomain": ("subdomain", "subdomains"),
    "website": ("website fact", "website facts"),
    "host": ("host fact", "host facts"),
    "dns": ("DNS record", "DNS records"),
    "email": ("email address", "email addresses"),
    "profile": ("profile", "profiles"),
    "domain": ("domain", "domains"),
    "code": ("code hit", "code hits"),
}


def noun(category: str, n: int) -> str:
    one, many = NOUNS.get(category, (category, category + "s"))
    return f"{n} {one if n == 1 else many}"


def conf(c: Confidence) -> Text:
    return Text(c.value, style=STYLE[c])


def duration(result: Result) -> str:
    try:
        a = datetime.fromisoformat(result.started)
        b = datetime.fromisoformat(result.finished)
        s = (b - a).total_seconds()
        return f"{s:.0f}s" if s >= 1 else f"{s * 1000:.0f}ms"
    except ValueError:
        return "?"


def target_line(t: dict) -> str:
    bits = [t.get("name"), t.get("phone"), *t.get("emails", []), *[f"@{u}" for u in t.get("usernames", [])], t.get("company"), *t.get("domains", []), *t.get("ips", [])]
    return " / ".join(b for b in bits if b)


def header(result: Result) -> Panel:
    who = Text()
    who.append("footprint", style=f"bold {ACCENT}")
    who.append("  ")
    who.append(target_line(result.target), style="bold")
    lines = [who, Text("")]
    counts = {c: sum(1 for f in result.findings if f.confidence == c and f.category != "dork") for c in Confidence}
    summary = Text()
    for c, label in ((Confidence.CONFIRMED, "confirmed"), (Confidence.STRONG, "strong"), (Confidence.LEAD, "leads"), (Confidence.INFO, "info")):
        summary.append(f"{counts[c]} {label}", style=STYLE[c])
        summary.append("  ")
    lines.append(summary)
    sure = [f for f in result.findings if f.confidence.rank >= Confidence.STRONG.rank and f.category not in ("phone", "dork")]
    if sure:
        by_cat: dict[str, int] = defaultdict(int)
        for f in sure:
            by_cat[f.category] += 1
        parts = [noun(c, n) for c, n in sorted(by_cat.items(), key=lambda kv: -kv[1])]
        lines.append(Text("With this to start from, a stranger gets to: " + ", ".join(parts) + ".", style="white"))
    else:
        lines.append(Text("Nothing was tied to the target with confidence. The leads below still deserve a look.", style="dim"))
    meta = f"{result.checks} checks in {duration(result)}"
    if result.blocked:
        meta += f" / {sum(result.blocked.values())} answers from {len(result.blocked)} sites looked like a block"
    if result.errors:
        meta += f" / {len(result.errors)} errors (--debug to list)"
    piv = result.target.get("pivots")
    if piv:
        bits = [f"{len(v)} {k}" for k, v in piv.items() if v]
        if bits:
            meta += " / round two on " + ", ".join(bits)
    lines.append(Text(meta, style="dim"))
    return Panel(Group(*lines), border_style=ACCENT, box=box.ROUNDED, padding=(0, 1))


def section(title: str, body) -> Group:  # noqa: ANN001
    return Group(Text(""), Text(f" {title}", style=f"bold {ACCENT}"), body)


def kv_table(fs: list[Finding]) -> Table:
    t = Table(box=None, show_header=False, padding=(0, 1))
    t.add_column(style="bold", no_wrap=True)
    t.add_column(overflow="fold")
    t.add_column(style="dim", overflow="fold")
    for f in fs:
        t.add_row(f.title, f.value, f.evidence)
    return t


def profiles_table(fs: list[Finding]) -> Table:
    t = Table(box=box.SIMPLE_HEAD, padding=(0, 1), show_edge=False)
    t.add_column("Site", style="bold", no_wrap=True)
    t.add_column("Handle", no_wrap=True)
    t.add_column("Conf", no_wrap=True)
    t.add_column("URL", overflow="fold", style="cyan")
    t.add_column("Why", style="dim", overflow="fold")
    for f in fs:
        t.add_row(f.source, f.details.get("username", "") or f.details.get("display_name", ""), conf(f.confidence), f.value, f.evidence)
    return t


def leads_grouped(fs: list[Finding]) -> Table:
    by_handle: dict[str, list[str]] = defaultdict(list)
    for f in fs:
        by_handle[f.details.get("username", "?")].append(f.source)
    t = Table(box=None, show_header=False, padding=(0, 1))
    t.add_column(style="cyan", no_wrap=True)
    t.add_column(overflow="fold")
    for handle, sites in sorted(by_handle.items(), key=lambda kv: -len(kv[1])):
        note = "  (taken almost everywhere: a common handle, probably many different people)" if len(sites) >= 18 else ""
        t.add_row(handle, Text(", ".join(sorted(sites)) + note, style="dim"))
    return t


def generic_table(fs: list[Finding], value_header: str = "Value") -> Table:
    t = Table(box=box.SIMPLE_HEAD, padding=(0, 1), show_edge=False)
    t.add_column("What", style="bold", no_wrap=True)
    t.add_column(value_header, overflow="fold", style="cyan")
    t.add_column("Conf", no_wrap=True)
    t.add_column("Why", style="dim", overflow="fold")
    for f in fs:
        t.add_row(f.title, f.value, conf(f.confidence), f.evidence)
    return t


def breaches_table(fs: list[Finding]) -> Table:
    t = Table(box=box.SIMPLE_HEAD, padding=(0, 1), show_edge=False)
    t.add_column("Address", style="bold", no_wrap=True)
    t.add_column("Breach", no_wrap=True)
    t.add_column("When", no_wrap=True, style="dim")
    t.add_column("Exposed", overflow="fold")
    t.add_column("Via", style="dim", no_wrap=True)
    for f in sorted(fs, key=lambda f: (f.details.get("email", ""), str(f.details.get("date", "")))):
        t.add_row(f.details.get("email", ""), f.title, str(f.details.get("date", ""))[:10], str(f.details.get("data", ""))[:120], f.source)
    return t


def mentions_table(fs: list[Finding]) -> Table:
    t = Table(box=box.SIMPLE_HEAD, padding=(0, 1), show_edge=False)
    t.add_column("Conf", no_wrap=True)
    t.add_column("Page", overflow="fold")
    t.add_column("Why", style="dim", overflow="fold", max_width=48)
    for f in fs:
        page = Text()
        page.append(f.title + "\n", style="bold")
        page.append(f.value, style="cyan")
        snippet = f.details.get("snippet", "")
        if snippet:
            page.append("\n" + snippet[:200], style="dim")
        t.add_row(conf(f.confidence), page, f"{f.evidence} ({f.source})")
    return t


def subdomains_table(fs: list[Finding]) -> Table:
    t = Table(box=None, show_header=False, padding=(0, 1))
    t.add_column(overflow="fold")
    t.add_column(style="dim", overflow="fold")
    hot = [f for f in fs if f.details.get("interesting")]
    rest = [f for f in fs if not f.details.get("interesting") and f.title != "More"]
    more = [f for f in fs if f.title == "More"]
    for f in hot:
        t.add_row(Text(f.value, style="bold yellow"), f.evidence)
    if rest:
        t.add_row(Text(", ".join(f.value for f in rest), style="cyan"), f"{len(rest)} other hosts seen in certificates")
    for f in more:
        t.add_row(Text(f.value, style="dim"), f.evidence)
    return t


def dorks_table(fs: list[Finding]) -> Table:
    t = Table(box=None, show_header=False, padding=(0, 1))
    t.add_column(style="dim", no_wrap=True)
    t.add_column(overflow="fold")
    for f in fs:
        t.add_row(f.title, Text(f.value, style="cyan"))
    return t


def picture_panel(result: Result) -> Panel | None:
    from footprint.picture import picture

    pic = picture(result)
    if not pic:
        return None
    lines: list = []
    if pic.headline:
        lines.append(Text(pic.headline, style=f"bold {ACCENT}"))
    for label, text in pic.lines:
        row = Text()
        row.append(f"{label}: ", style="dim")
        style = "white"
        if label == "worth closing":
            style = "red"
        row.append(text, style=style)
        lines.append(row)
    if pic.open_first:
        lines.append(Text(""))
        lines.append(Text("open first:", style="dim"))
        for what, url in pic.open_first:
            row = Text("  ")
            row.append(f"{what}  ", style="bold")
            row.append(url, style="cyan")
            lines.append(row)
    return Panel(Group(*lines), title="the picture", title_align="left", border_style="white", box=box.ROUNDED, padding=(0, 1))


def render(console: Console, result: Result, show_all: bool = False, debug: bool = False) -> None:
    console.print(header(result))
    pic = picture_panel(result)
    if pic is not None:
        console.print(pic)
    phone = result.by_category("phone")
    if phone:
        console.print(section("Phone number", kv_table(phone)))
    company = result.by_category("company")
    if company:
        console.print(section("Company", generic_table(company, "Where")))
    identity = result.by_category("identity")
    if identity:
        console.print(section("Identity", generic_table(identity, "Where")))
    profiles = result.by_category("profile")
    sure = [f for f in profiles if f.confidence.rank >= Confidence.STRONG.rank]
    leads = [f for f in profiles if f.confidence == Confidence.LEAD]
    if sure:
        console.print(section(f"Profiles tied to the target ({len(sure)})", profiles_table(sure)))
    if leads:
        if show_all:
            console.print(section(f"Profile leads: the handle exists, the name was not on the page ({len(leads)})", profiles_table(leads)))
        else:
            console.print(section(f"Profile leads: the handle exists, the name was not on the page ({len(leads)}, --all for URLs)", leads_grouped(leads)))
    emails = result.by_category("email")
    if emails:
        console.print(section("Email addresses", generic_table(emails, "Address")))
    breaches = result.by_category("breach")
    if breaches:
        console.print(section(f"Breaches ({len(breaches)})", breaches_table(breaches)))
    code = result.by_category("code")
    if code:
        console.print(section("In public code", generic_table(code, "Identifier")))
    domains = result.by_category("domain")
    if domains:
        console.print(section("Domains", generic_table(domains, "Domain")))
    dns = result.by_category("dns")
    if dns:
        console.print(section("DNS", kv_table(dns)))
    website = result.by_category("website")
    if website:
        console.print(section("Website", kv_table(website)))
    subs = result.by_category("subdomain")
    if subs:
        console.print(section(f"Subdomains ({len([f for f in subs if f.title != 'More'])})", subdomains_table(subs)))
    hosts = result.by_category("host")
    if hosts:
        console.print(section("Hosts", kv_table(hosts)))
    mentions = result.by_category("mention")
    if mentions:
        shown = mentions if show_all else mentions[:12]
        extra = f", {len(mentions) - len(shown)} more with --all" if len(mentions) > len(shown) else ""
        console.print(section(f"Web mentions ({len(mentions)}{extra})", mentions_table(shown)))
    dorks = result.by_category("dork")
    if dorks:
        if show_all:
            console.print(section(f"Queries to run by hand ({len(dorks)})", dorks_table(dorks)))
        else:
            console.print(section(f"Queries to run by hand ({len(dorks)})", Text("  Google blocks scripts, so these are for you. `footprint dorks ...` prints them; --all shows them here.", style="dim")))
    if debug and result.errors:
        t = Table(box=box.SIMPLE_HEAD, padding=(0, 1), show_edge=False)
        t.add_column("Source", style="bold", no_wrap=True)
        t.add_column("URL", overflow="fold", style="dim")
        t.add_column("Error", overflow="fold")
        for e in result.errors:
            t.add_row(e.get("source", ""), e.get("url", ""), e.get("error", ""))
        console.print(section(f"Errors ({len(result.errors)})", t))
    if debug and result.blocked:
        console.print(section("Sites that answered like a block", Text(", ".join(f"{k} ({v})" for k, v in sorted(result.blocked.items())), style="dim")))
    console.print()
    console.print(Text("  confirmed = about something you gave   strong = a guess whose page shows the name   lead = a guess that exists, name not seen   info = context", style="dim"))
