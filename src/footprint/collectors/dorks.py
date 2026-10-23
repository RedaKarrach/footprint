"""Search queries worth running by hand, in the engines that block scripts
(Google first). Generated offline from whatever identifiers were given.
"""

from __future__ import annotations

from urllib.parse import quote_plus

from footprint.collectors import Context
from footprint.collectors.phone import parse as parse_phone
from footprint.collectors.phone import search_variants
from footprint.findings import Confidence, Finding
from footprint.target import Target

NAME = "dorks"
DESCRIPTION = "Search queries to run by hand in Google, grouped by what they would surface (offline)"
OFFLINE = True
PIVOT = False


def person(target: Target) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    name = f'"{target.name.full}"' if target.name and target.name.last else None
    variants: list[str] = []
    if target.phone:
        num = parse_phone(target.phone, target.country)
        if num:
            variants = search_variants(num)
    if name:
        out += [
            ("everything with the exact name", name),
            ("LinkedIn profile", f"{name} site:linkedin.com/in"),
            ("Facebook", f"{name} site:facebook.com"),
            ("Instagram", f"{name} site:instagram.com"),
            ("X / Twitter", f"{name} (site:x.com OR site:twitter.com)"),
            ("TikTok", f"{name} site:tiktok.com"),
            ("YouTube", f"{name} site:youtube.com"),
            ("documents that mention the name", f"{name} (filetype:pdf OR filetype:doc OR filetype:docx)"),
            ("spreadsheets and lists", f"{name} (filetype:xls OR filetype:xlsx OR filetype:csv)"),
            ("a CV or resume", f'{name} ("curriculum vitae" OR resume OR CV)'),
            ("an email address next to the name", f'{name} ("@gmail.com" OR "@outlook.com" OR "@hotmail.com" OR "@yahoo.com" OR email)'),
            ("a phone number next to the name", f'{name} (phone OR tel OR mobile OR "+")'),
            ("a home or work address", f"{name} (address OR street OR avenue)"),
            ("paste sites and leaks", f"{name} (site:pastebin.com OR site:ghostbin.com OR site:throwbin.io)"),
            ("news and press", f"{name} (site:news.google.com OR intitle:news)"),
            ("photos", f"{name} (site:flickr.com OR site:imgur.com OR site:pinterest.com)"),
        ]
        if target.location:
            out.append(("name with the place", f'{name} "{target.location}"'))
        if target.company:
            out.append(("name with the company", f'{name} "{target.company}"'))
        for d in target.domains[:1]:
            out.append(("name on the company site", f"{name} site:{d}"))
    for v in variants:
        out.append(("the number, written this way", f'"{v}"'))
    if variants:
        out.append(("the number on social sites", f'"{variants[0]}" (site:facebook.com OR site:linkedin.com OR site:instagram.com)'))
        out.append(("the number in classified ads", f'"{variants[0]}" (site:craigslist.org OR site:leboncoin.fr OR site:avito.ma OR site:olx.com OR site:marktplaats.nl)'))
        out.append(("the number in business listings", f'"{variants[0]}" (site:yelp.com OR site:yellowpages.com OR site:pagesjaunes.fr OR site:google.com/maps)'))
    for e in target.emails:
        out.append(("the address anywhere", f'"{e}"'))
        out.append(("the address in pastes and code", f'"{e}" (site:pastebin.com OR site:github.com)'))
    for u in target.usernames:
        h = u.lstrip("@")
        out.append(("the handle anywhere", f'"{h}"'))
        out.append(("the handle on sites footprint cannot check", f'"{h}" (site:instagram.com OR site:x.com OR site:facebook.com OR site:linkedin.com OR site:threads.net)'))
    return out


def organisation(target: Target) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if target.company and not target.name:
        c = f'"{target.company}"'
        out += [
            ("the company page on LinkedIn", f"{c} site:linkedin.com/company"),
            ("people who work there", f'{c} site:linkedin.com/in'),
            ("people who say they work there", f'"at {target.company}" (site:linkedin.com/in OR site:x.com OR site:github.com)'),
            ("funding and ownership", f"{c} (site:crunchbase.com OR site:pitchbook.com)"),
            ("company registrations", f"https://opencorporates.com/companies?q={quote_plus(target.company)}"),
            ("what employees say", f"{c} (site:glassdoor.com OR site:indeed.com)"),
            ("open roles, which say what they run", f"{c} (site:greenhouse.io OR site:lever.co OR site:workable.com OR site:jobs.ashbyhq.com)"),
            ("news", f"{c} (announces OR raises OR acquires OR lawsuit OR breach)"),
            ("code and keys left on GitHub", f"{c} site:github.com"),
            ("documents", f"{c} (filetype:pdf OR filetype:pptx OR filetype:xlsx)"),
            ("social accounts", f"{c} (site:x.com OR site:instagram.com OR site:facebook.com OR site:youtube.com OR site:tiktok.com)"),
        ]
    for d in target.domains:
        out += [
            ("everything on the site", f"site:{d}"),
            ("subdomains Google knows", f"site:*.{d} -site:www.{d}"),
            ("documents on the site", f"site:{d} (filetype:pdf OR filetype:doc OR filetype:docx OR filetype:xls OR filetype:xlsx OR filetype:csv OR filetype:txt)"),
            ("login and admin pages", f"site:{d} (inurl:login OR inurl:admin OR inurl:signin OR inurl:portal OR intitle:login)"),
            ("directory listings and config", f'site:{d} (intitle:"index of" OR inurl:.env OR inurl:config OR inurl:backup OR ext:sql OR ext:log)'),
            ("email addresses at the domain", f'"@{d}"'),
            ("the domain in pastes and code", f'"{d}" (site:pastebin.com OR site:github.com OR site:gitlab.com)'),
            ("who links to it", f'"{d}" -site:{d}'),
            ("what Shodan has", f"https://www.shodan.io/search?query=hostname%3A{d}"),
            ("what Censys has", f"https://search.censys.io/search?resource=hosts&q={d}"),
            ("certificates", f"https://crt.sh/?q=%25.{d}"),
            ("the history of the site", f"https://web.archive.org/web/*/{d}"),
            ("URLs the Wayback Machine has", f"https://web.archive.org/cdx/search/cdx?url={d}/*&output=txt&fl=original&collapse=urlkey&limit=500"),
            ("DNS history and neighbours", f"https://securitytrails.com/domain/{d}/history/a"),
            ("reputation", f"https://www.virustotal.com/gui/domain/{d}"),
        ]
    for ip in target.ips:
        out += [
            ("the address anywhere", f'"{ip}"'),
            ("what Shodan has", f"https://www.shodan.io/host/{ip}"),
            ("what Censys has", f"https://search.censys.io/hosts/{ip}"),
            ("abuse reports", f"https://www.abuseipdb.com/check/{ip}"),
            ("reputation", f"https://www.virustotal.com/gui/ip-address/{ip}"),
            ("sites hosted on it", f"https://viewdns.info/reverseip/?host={ip}&t=1"),
        ]
    return out


def build(target: Target) -> list[tuple[str, str]]:
    """(what it finds, query or URL)."""
    return person(target) + organisation(target)


def google_url(q: str) -> str:
    if q.startswith("http"):
        return q
    return f"https://www.google.com/search?q={quote_plus(q)}"


def applies(target: Target) -> bool:
    return bool(build(target))


async def run(target: Target, ctx: Context) -> list[Finding]:
    out: list[Finding] = []
    for what, q in build(target):
        links = {"google": google_url(q)}
        if not q.startswith("http"):
            links["bing"] = f"https://www.bing.com/search?q={quote_plus(q)}"
            links["ddg"] = f"https://duckduckgo.com/?q={quote_plus(q)}"
        out.append(Finding("dork", what, q, "dorks", Confidence.INFO, "", links, [], target.pivot_round))
    return out
