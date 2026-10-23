"""footprint: what can a stranger find out from a name, a number, a domain, a company?"""

from __future__ import annotations

import asyncio
import ipaddress
import sys
from importlib import resources
from pathlib import Path
from urllib.parse import urlparse

import click
from rich.console import Console
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn

from footprint import __version__, engine
from footprint.collectors import MODULE_NAMES, load
from footprint.collectors.dorks import build as build_dorks
from footprint.collectors.dorks import google_url
from footprint.collectors.usernames import sites
from footprint.findings import Result
from footprint.output import render
from footprint.report import render as render_html
from footprint.target import Target, email_candidates, parse_name, username_candidates

PHONE_EXAMPLE = "+212 6 12 34 56 78, +33 6 12 34 56 78 or +1 415 555 0134"

MENU = """
  What do you have?

    1  a person          a name, and whatever else you know about them
    2  a phone number    with the country code first: +212 6 12 34 56 78
    3  an email address
    4  a handle          a username, from anywhere
    5  a domain          a website or a mail domain
    6  a company         a name; add the domain if you know it
    7  an IP address

  Give it all of the above at once with:  footprint find "Name" -p +1... -e ... -u ... -c "Company" -d example.com --ip 1.2.3.4
"""

EPILOG = (
    "Run it on yourself, your company, or someone who asked you to. Everything footprint reads is "
    "public already. Putting it on one screen is the point, and the thing to be careful with."
)


def clean_domain(value: str) -> str:
    v = value.strip().lower()
    if "://" in v:
        v = urlparse(v).netloc
    return v.split("/")[0].split(":")[0].removeprefix("www.")


def make_target(
    name: str = "",
    phone: str | None = None,
    emails: tuple[str, ...] = (),
    usernames: tuple[str, ...] = (),
    company: str | None = None,
    domains: tuple[str, ...] = (),
    ips: tuple[str, ...] = (),
    country: str | None = None,
    location: str | None = None,
    urls: tuple[str, ...] = (),
) -> Target:
    for ip in ips:
        try:
            ipaddress.ip_address(ip.strip())
        except ValueError:
            raise click.UsageError(f"{ip!r} is not an IP address") from None
    t = Target(
        name=parse_name(name) if name.strip() else None,
        phone=phone.strip() if phone else None,
        emails=[e.strip().lower() for e in emails if e.strip()],
        usernames=[u.strip().lstrip("@") for u in usernames if u.strip()],
        company=(company or "").strip() or None,
        domains=[clean_domain(d) for d in domains if clean_domain(d)],
        ips=[ip.strip() for ip in ips if ip.strip()],
        country=(country or "").strip().upper() or None,
        location=(location or "").strip() or None,
        urls=[u.strip() for u in urls if u.strip()],
    )
    if not (t.name or t.phone or t.emails or t.usernames or t.urls or t.company or t.domains or t.ips):
        raise click.UsageError("give at least a name, --phone, --email, --username, --company, --domain or --ip")
    return t


def run_options(f):  # noqa: ANN001, ANN201
    for opt in reversed(
        [
            click.option("--modules", "-m", help="Only these collectors, comma-separated (see `footprint modules`)"),
            click.option("--skip", help="Skip these collectors, comma-separated"),
            click.option("--offline", is_flag=True, help="Only the collectors that never touch the network (phone, dorks)"),
            click.option("--no-pivot", is_flag=True, help="No second round on the handles, addresses and hosts the first round found"),
            click.option("--breach-all", is_flag=True, help="Breach-check every guessed address, not only the ones you gave or a profile confirmed"),
            click.option("--engines", default="bing,mojeek", show_default=True, help="Search engines: bing, mojeek, ddg (ddg usually asks for a CAPTCHA)"),
            click.option("--timeout", default=12.0, show_default=True, help="Seconds per request"),
            click.option("--concurrency", default=24, show_default=True, help="Requests in flight at once"),
            click.option("--proxy", help="HTTP(S) or SOCKS proxy URL for every request"),
            click.option("--json", "json_path", type=click.Path(dir_okay=False, path_type=Path), help="Write the full result as JSON"),
            click.option("--html", "html_path", type=click.Path(dir_okay=False, path_type=Path), help="Write an HTML report"),
            click.option("--all", "show_all", is_flag=True, help="Print every lead, mention and query in full"),
            click.option("--quiet", "-q", is_flag=True, help="No progress bars"),
            click.option("--debug", is_flag=True, help="List every error and blocked site at the end"),
        ]
    ):
        f = opt(f)
    return f


def execute(target: Target, modules: str | None, skip: str | None, offline: bool, no_pivot: bool, breach_all: bool, engines: str, timeout: float, concurrency: int, proxy: str | None, json_path: Path | None, html_path: Path | None, show_all: bool, quiet: bool, debug: bool) -> None:
    utf8_stdout()
    console = Console()
    opts = engine.Options(
        modules=[m.strip() for m in modules.split(",")] if modules else None,
        skip=[m.strip() for m in skip.split(",")] if skip else [],
        offline=offline,
        pivot=not no_pivot,
        timeout=timeout,
        concurrency=concurrency,
        proxy=proxy,
        engines=tuple(e.strip() for e in engines.split(",") if e.strip()),
        breach_all=breach_all,
    )
    try:
        names = engine.selected_modules(opts)
    except ValueError as e:
        raise click.UsageError(str(e)) from None

    progress = Progress(SpinnerColumn(), TextColumn("{task.description}", style="bold"), BarColumn(bar_width=24), TaskProgressColumn(), TextColumn("{task.fields[status]}", style="dim"), console=console, transient=True, disable=quiet)
    tasks: dict[str, int] = {}

    def on_progress(event: str, mod: str, a: int, b: int) -> None:
        if event == "pivot":
            progress.console.print(f"[dim]round two: {a} new handles, {b} new addresses, sites and hosts[/dim]")
            for tid in tasks.values():
                progress.remove_task(tid)
            tasks.clear()
            return
        if mod not in tasks:
            tasks[mod] = progress.add_task(mod, total=None, status="")
        tid = tasks[mod]
        if event == "tick":
            progress.update(tid, total=b or None, completed=a)
        elif event == "done":
            progress.update(tid, status=f"{a} found", completed=progress.tasks[tid].total or 1, total=progress.tasks[tid].total or 1)
        elif event == "error":
            progress.update(tid, status="failed")

    console.print(f"[bold yellow]footprint[/bold yellow] [dim]{__version__}[/dim]  {target.label}  [dim]({len(names)} collectors)[/dim]")
    with progress:
        result = asyncio.run(engine.run(target, opts, on_progress if not quiet else None))
    # Files first, so a terminal that cannot draw a character never loses the result.
    if json_path:
        json_path.write_text(result.to_json(), encoding="utf-8")
    if html_path:
        html_path.write_text(render_html(result), encoding="utf-8")
    render(console, result, show_all=show_all, debug=debug)
    if json_path:
        console.print(f"[dim]wrote {json_path}[/dim]")
    if html_path:
        console.print(f"[dim]wrote {html_path}[/dim]")


def utf8_stdout() -> None:
    """Profiles carry every script there is; a cp1252 console must not crash on them."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass


@click.group(context_settings={"help_option_names": ["-h", "--help"]}, epilog=EPILOG, invoke_without_command=True)
@click.version_option(__version__, prog_name="footprint")
@click.pass_context
def main(ctx: click.Context) -> None:
    """What can a stranger find out from a name, a number, a domain or a company?

    \b
      footprint                              a menu: pick what you have, answer a few questions
      footprint person "Jane Doe" -p "+1 415 555 0134"
      footprint domain example.com
      footprint company "Acme Inc" -d acme.com
      footprint find "Jane Doe" -c "Acme Inc" -d acme.com    anything, all at once
    """
    if ctx.invoked_subcommand is None:
        menu()


def menu() -> None:
    """Ask what the user has, then run the matching command with its questions."""
    utf8_stdout()
    click.echo(click.style("footprint", fg="yellow", bold=True) + click.style(f" {__version__}", dim=True))
    click.echo(MENU)
    choice = click.prompt("  >", type=click.IntRange(1, 7), prompt_suffix=" ")
    kwargs: dict = {}
    if choice == 1:
        kwargs["name"] = click.prompt("  full name")
        kwargs["phone"] = click.prompt(f"  phone number, like {PHONE_EXAMPLE} (enter to skip)", default="", show_default=False) or None
        kwargs["emails"] = tuple(e for e in click.prompt("  email addresses, comma-separated (enter to skip)", default="", show_default=False).split(",") if e.strip())
        kwargs["usernames"] = tuple(u for u in click.prompt("  handles, comma-separated (enter to skip)", default="", show_default=False).split(",") if u.strip())
        kwargs["company"] = click.prompt("  where they work (enter to skip)", default="", show_default=False) or None
        kwargs["location"] = click.prompt("  city or country (enter to skip)", default="", show_default=False) or None
    elif choice == 2:
        kwargs["phone"] = click.prompt(f"  phone number, like {PHONE_EXAMPLE}")
        if not kwargs["phone"].strip().startswith("+"):
            kwargs["country"] = click.prompt("  the number has no +country code: which country is it from? (two letters, like MA, FR, US)", default="", show_default=False) or None
        kwargs["name"] = click.prompt("  a name to go with it (enter to skip)", default="", show_default=False)
    elif choice == 3:
        kwargs["emails"] = (click.prompt("  email address"),)
        kwargs["name"] = click.prompt("  a name to go with it (enter to skip)", default="", show_default=False)
    elif choice == 4:
        kwargs["usernames"] = (click.prompt("  handle"),)
        kwargs["name"] = click.prompt("  a name to go with it (enter to skip)", default="", show_default=False)
    elif choice == 5:
        kwargs["domains"] = (click.prompt("  domain or URL"),)
    elif choice == 6:
        kwargs["company"] = click.prompt("  company name")
        kwargs["domains"] = tuple(d for d in click.prompt("  its domain (enter to skip)", default="", show_default=False).split(",") if d.strip())
    elif choice == 7:
        kwargs["ips"] = (click.prompt("  IP address"),)
    target = make_target(**kwargs)
    html_path = click.prompt("  write an HTML report to (enter to skip)", default="", show_default=False) or None
    click.echo()
    execute(target, None, None, False, False, False, "bing,mojeek", 12.0, 24, None, None, Path(html_path) if html_path else None, False, False, False)


def target_options(f):  # noqa: ANN001, ANN201
    for opt in reversed(
        [
            click.option("--phone", "-p", help=f"Phone number with the country code first: {PHONE_EXAMPLE}. Spaces and dashes are fine. Without a +code, add --country"),
            click.option("--email", "-e", multiple=True, help="A known email address (repeatable)"),
            click.option("--username", "-u", multiple=True, help="A known handle (repeatable)"),
            click.option("--url", multiple=True, help="A known personal site (repeatable)"),
            click.option("--company", "-c", help="An organisation's name"),
            click.option("--domain", "-d", multiple=True, help="A website or mail domain: example.com (repeatable)"),
            click.option("--ip", multiple=True, help="An IP address (repeatable)"),
            click.option("--country", help="Two-letter country code, to read a number written without +cc"),
            click.option("--location", "-l", help="A city or country to pair with the name in searches"),
        ]
    ):
        f = opt(f)
    return f


@main.command()
@click.argument("name", nargs=-1)
@target_options
@run_options
def find(name: tuple[str, ...], phone, email, username, url, company, domain, ip, country, location, **run) -> None:  # noqa: ANN001
    """Anything at once.

    A name, a number, addresses, handles, a company, domains, IPs, in one run.
    """
    execute(make_target(" ".join(name), phone, email, username, company, domain, ip, country, location, url), **run)


@main.command()
@click.argument("name", nargs=-1, required=True)
@target_options
@run_options
def person(name: tuple[str, ...], phone, email, username, url, company, domain, ip, country, location, **run) -> None:  # noqa: ANN001
    """A person, from a full name.

    Add the number, addresses, handles, employer and city if you have them.
    """
    execute(make_target(" ".join(name), phone, email, username, company, domain, ip, country, location, url), **run)


@main.command()
@click.argument("number")
@click.option("--name", "-n", default="", help="A name to go with the number")
@click.option("--country", help="Two-letter country code (MA, FR, US) when the number is written without its +code")
@run_options
def phone(number: str, name: str, country: str | None, **run) -> None:  # noqa: ANN001
    """A phone number.

    Write it with the country code first: +212 6 12 34 56 78, +33 6 12 34 56 78,
    +1 415 555 0134. Spaces and dashes do not matter. A number without +code
    needs --country MA (or FR, US...).
    """
    execute(make_target(name, phone=number, country=country), **run)


@main.command()
@click.argument("address")
@click.option("--name", "-n", default="", help="A name to go with the address")
@run_options
def email(address: str, name: str, **run) -> None:  # noqa: ANN001
    """An email address.

    Gravatar, breaches, and where the address appears online.
    """
    execute(make_target(name, emails=(address,)), **run)


@main.command()
@click.argument("handle")
@click.option("--name", "-n", default="", help="A name to go with the handle")
@run_options
def username(handle: str, name: str, **run) -> None:  # noqa: ANN001
    """A handle, from anywhere.

    The sites it exists on, Keybase proofs, and what those profiles link to.
    """
    execute(make_target(name, usernames=(handle,)), **run)


@main.command()
@click.argument("domains", nargs=-1, required=True)
@click.option("--company", "-c", help="The organisation behind it")
@run_options
def domain(domains: tuple[str, ...], company: str | None, **run) -> None:  # noqa: ANN001
    """A domain or website.

    DNS, registration, subdomains, the site itself, and the hosts behind it.
    """
    execute(make_target(company=company, domains=domains), **run)


@main.command()
@click.argument("name", nargs=-1, required=True)
@click.option("--domain", "-d", multiple=True, help="The company's domain (repeatable)")
@run_options
def company(name: tuple[str, ...], domain: tuple[str, ...], **run) -> None:  # noqa: ANN001
    """A company, by name.

    Registrations, Wikidata, GitHub organisation, social handles, and its domain if given.
    """
    execute(make_target(company=" ".join(name), domains=domain), **run)


@main.command()
@click.argument("addresses", nargs=-1, required=True)
@run_options
def ip(addresses: tuple[str, ...], **run) -> None:  # noqa: ANN001
    """An IP address.

    Location, network owner, reverse DNS, and what Shodan has already seen on it.
    """
    execute(make_target(ips=addresses), **run)


@main.command()
@click.argument("name", nargs=-1)
@target_options
@click.option("--links", is_flag=True, help="Print a Google URL for each query instead of the query")
def dorks(name: tuple[str, ...], phone, email, username, url, company, domain, ip, country, location, links: bool) -> None:  # noqa: ANN001
    """Queries to run by hand.

    For Google and the sites that block scripts.
    """
    target = make_target(" ".join(name), phone, email, username, company, domain, ip, country, location, url)
    for what, q in build_dorks(target):
        click.echo(f"# {what}\n{google_url(q) if links else q}\n")


@main.command()
@click.argument("name", nargs=-1, required=True)
@click.option("--domain", "-d", multiple=True, help="A work domain, for work addresses")
def candidates(name: tuple[str, ...], domain: tuple[str, ...]) -> None:
    """The handles and addresses a name turns into.

    Nothing is checked.
    """
    target = make_target(" ".join(name), domains=domain)
    assert target.name
    click.echo("handles:")
    for u in username_candidates(target.name):
        click.echo(f"  {u}")
    click.echo("addresses:")
    for e in email_candidates(target.name, target.work_domain):
        click.echo(f"  {e}")


@main.command(name="sites")
@click.option("--category", help="Only this category: dev, social, media, gaming, creative, writing, money, identity, other")
def list_sites(category: str | None) -> None:
    """The sites the usernames collector checks."""
    rows = [s for s in sites() if not category or s["category"] == category]
    for s in sorted(rows, key=lambda s: (s["category"], s["name"].lower())):
        click.echo(f"{s['category']:<9} {s['name']:<16} {s['url']}")
    click.echo(f"\n{len(rows)} sites")


@main.command(name="modules")
def list_modules() -> None:
    """The collectors and what each one does."""
    for n in MODULE_NAMES:
        m = load(n)
        tags = " ".join(t for t in ["offline" if m.OFFLINE else "", "round two" if m.PIVOT else ""] if t)
        click.echo(f"{n:<14} {m.DESCRIPTION}" + (f"  [{tags}]" if tags else ""))


@main.command()
@click.option("--host", default="127.0.0.1", show_default=True, help="Address to bind. 127.0.0.1 is this machine only; 0.0.0.0 opens it to your network or a host")
@click.option("--port", default=8713, show_default=True, help="Port to serve on")
@click.option("--no-open", is_flag=True, help="Do not open a browser automatically")
@click.option("--public", is_flag=True, help="Public build: domains, companies, IPs and handles only, no name/phone/email lookups, with a per-visitor rate limit. Use this for any instance strangers can reach")
def web(host: str, port: int, no_open: bool, public: bool) -> None:
    """Open the point-and-click version in a browser.

    Starts a small server on your own machine and opens a page where you fill in
    what you have and watch the findings arrive. Same engine as the CLI, same
    sources, nothing leaves your computer. Ctrl+C stops it.

    Add --public to run the shareable build (no person lookups) that the Docker
    image and the free hosts use. See docs/DEPLOY.md to put it online.
    """
    from footprint.web import serve

    serve(host=host, port=port, open_browser=not no_open, public=public)


@main.command()
@click.argument("json_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--out", "-o", type=click.Path(dir_okay=False, path_type=Path), help="Where to write the HTML (default: next to the JSON)")
@click.option("--all", "show_all", is_flag=True, help="Print every lead, mention and query in full")
def report(json_file: Path, out: Path | None, show_all: bool) -> None:
    """Print a saved JSON result again, write its HTML.

    """
    utf8_stdout()
    result = Result.from_json(json_file.read_text(encoding="utf-8"))
    render(Console(), result, show_all=show_all)
    out = out or json_file.with_suffix(".html")
    out.write_text(render_html(result), encoding="utf-8")
    click.echo(f"wrote {out}")


@main.command()
@click.argument("which", type=click.Choice(["person", "company"]), default="person")
@click.option("--all", "show_all", is_flag=True, help="Print every lead, mention and query in full")
@click.option("--html", "html_path", type=click.Path(dir_okay=False, path_type=Path), help="Also write the HTML report")
def demo(which: str, show_all: bool, html_path: Path | None) -> None:
    """A finished run, from a made-up person or company.

    No network.
    """
    utf8_stdout()
    text = resources.files("footprint.data").joinpath(f"demo-{which}.json").read_text(encoding="utf-8")
    result = Result.from_json(text)
    render(Console(), result, show_all=show_all)
    if html_path:
        html_path.write_text(render_html(result), encoding="utf-8")
        click.echo(f"wrote {html_path}")


if __name__ == "__main__":
    main(sys.argv[1:])
