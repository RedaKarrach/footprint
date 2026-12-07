<p align="center"><img src="docs/assets/logo-wordmark.png" width="860" alt="footprint: what a stranger can find from a name and a number"></p>

# footprint

What can a stranger find out about you from a name and a phone number?

![footprint in a terminal: a person from a name, a number and a handle, then a company from its domain](docs/assets/demo.gif)

Try it on a made-up person, step by step, with real output: **https://redakarrach.github.io/footprint/**

I kept running into the same thing. Someone gets a strange call, or a message that knows a bit
too much about them, and they ask me "how did they get this?". The answer is almost always
boring: it was already out there, in ten places, and someone put it on one screen. A handle
reused on a chess site and a code forge. An old address in a breach dump. A phone number on a
classified ad from 2019. A staging server with a certificate in a public log.

footprint is that one screen. You give it what you have, it asks the public sources the way a
patient stranger would, and it tells you what it found and how sure it is. Run it on yourself,
on your company, or on someone who asked you to.

## Is this you?

- You want to know what your own name and number give away before someone else looks.
- You do security work and need the passive part of a recon done in a minute, with the
  sources written down, instead of thirty browser tabs.
- You are about to trust a company, a contractor, a seller, a domain, and want to see what
  is behind the name.
- Someone is being harassed and you need to work out what the harasser could already know.

## Two ways to run it

In the terminal, run it with nothing and it asks what you have:

```
  What do you have?

    1  a person          a name, and whatever else you know about them
    2  a phone number    with the country code first: +212 6 12 34 56 78
    3  an email address
    4  a handle          a username, from anywhere
    5  a domain          a website or a mail domain
    6  a company         a name; add the domain if you know it
    7  an IP address
```

Or, if you would rather click than type, open the same thing in a browser:

```bash
footprint web
```

That starts a small server on your own machine and opens a page where you fill in a
form and watch the findings arrive live. It is the same engine, the same sources,
and nothing leaves your computer.

There is also a **public build** for a shareable link: `footprint web --public` (and the
`Dockerfile` the free hosts use) serves a recon tool for **domains, companies, IPs and
handles** only. It will not look a person up by name, phone or email, the page says so,
and the server refuses it even if the request is crafted by hand. That line is on
purpose: a one-click site where anyone types a stranger's name and number is a doxing
tool, so the person lookups stay on the machine of whoever runs them.
[docs/DEPLOY.md](docs/DEPLOY.md) puts the public build online for free in a few clicks.

## What it does

Or skip the menu on the command line:

```bash
footprint person "Imogen Thackwray" -p "+44 20 7946 0958" -u imogen_tk
```

```bash
footprint company "Halvard Logistics" -d halvardlogistics.example --html halvard.html
```

```bash
footprint find "Imogen Thackwray" -c "Halvard Logistics" -d halvardlogistics.example --ip 203.0.113.40
```

For a person, it turns the name into the handles and addresses that person is likely to have
chosen, checks each of them on 63 sites, and looks for the name on every page it finds. It
reads Gravatar, Keybase, GitHub (including the email addresses people leave in public
commits), Bluesky, Wikidata, ORCID, OpenAlex, Stack Overflow and Hacker News by name or
handle. It checks confirmed addresses against breach databases, and searches GitHub code and
commits for the addresses and handles you gave it. It reads the phone number for its country,
area, carrier and line type without touching the network. It searches the web for the name,
the number, and the two together, and keeps only the results that actually contain them.

For a domain or a company, it reads DNS (and tells you whether the mail can be spoofed),
the registration record, every subdomain that ever had a TLS certificate or resolves in DNS,
the website itself (what it runs on, the addresses and numbers printed on it, the accounts it
links to, what robots.txt hides, which files sit in the Wayback Machine), its public page
scans on urlscan, the hosts behind it with the open ports and CVEs Shodan has already seen,
the GitHub organisation and its public members, and the company registries.

Then it runs a second round on what the first round found: a handle a profile linked to, an
address a commit carried, the site a bio pointed at, the host a domain resolves to.

At the top of every run it prints **the picture**: a short, plain-language roll-up of what it
all adds up to. Who this seems to be, where to reach them, where they are, what is worth
closing, and the two or three links to open first. It is derived only from the findings below
it, so it never claims more than the evidence.

Everything is read-only and passive. footprint never logs in anywhere, never sends a message,
never scans a port. It reads what is public and writes it down.

## The part most tools skip

A handle that exists is not a person. `imogen_tk` on a chess site could be anyone. Most
username checkers print a long green list and leave the thinking to you. footprint opens
each page it finds and looks for the full name on it, and it refuses to count the handle
itself as the name (`imogen_tk` on a page is not evidence that the page is about Imogen).

Every finding carries one of four words:

| | |
| --- | --- |
| **confirmed** | about something you gave it: the number, the address, the handle you typed |
| **strong** | a guess, but the page it led to shows the full name |
| **lead** | a guess that exists somewhere; the name was not on the page |
| **info** | context: a format of the number, a query to run, a header that is missing |

The strong ones are the ones worth your time. The leads are grouped by handle at the bottom,
with the sites each one exists on, so you can skim them and open the two that fit.

The same care goes into breaches. footprint will guess thirty addresses for a name, but it
only checks the ones it has a reason to believe are the target's: the ones you typed, and the
ones a profile confirmed in the first round. Pass `--breach-all` if you want all of them.

## Install

Python 3.11 or newer.

With [uv](https://docs.astral.sh/uv/):

```bash
uv tool install git+https://github.com/RedaKarrach/footprint
```

Or run it once without installing anything:

```bash
uvx --from git+https://github.com/RedaKarrach/footprint footprint
```

With pipx:

```bash
pipx install git+https://github.com/RedaKarrach/footprint
```

## What it looks like

A shortened run on the bundled made-up person. Nothing here is real.

```text
╭────────────────────────────────────────────────────────────────────────────────╮
│ footprint  Imogen Thackwray / +44 20 7946 0958 / @imogen_tk                    │
│                                                                                │
│ 8 confirmed  15 strong  23 leads  2 info                                       │
│ With this to start from, a stranger gets to: 9 profiles, 3 email addresses,    │
│ 3 breaches, 1 identity, 1 domain, 1 web mention.                               │
│ 611 checks in 38s / round two on 2 usernames, 2 emails, 1 urls                 │
╰────────────────────────────────────────────────────────────────────────────────╯

 Phone number
 Number     +442079460958        valid fixed line number in United Kingdom
 Area       London               from the number prefix; mobile prefixes give a country, landlines a city
 Carrier    ...

 Profiles tied to the target (9)
 Site      Handle           Conf       URL                                        Why
 GitHub    imogenthackwray  strong     https://github.com/imogenthackwray         profile name matches / Imogen Thackwray
 Mastodon  imogen_tk        confirmed  https://mastodon.social/@imogen_tk         handle you gave / Imogen Thackwray
 Codeberg  imogen_tk        strong     https://codeberg.org/imogen_tk             page shows the full name / Imogen Thackwray
 ...

 Email addresses
 Gravatar profile         imogen.thackwray@example.com  strong  profile shows the full name / Imogen Thackwray
 Email in public commits  imogen@thackwray.example      strong  commit author 'Imogen Thackwray' on github.com/imogenthackwray
 In data breaches         imogen.thackwray@example.com  strong  3 breach(es): Canva, Dropbox, LinkedIn

 Web mentions (5)
 strong  Imogen Thackwray, illustrator in London: commissions
         https://imogenthackwray.example/commissions
         Commissions are open for autumn. Call or text +44 20 7946 0958, or email ...
         name and number on the same page (Bing)
```

`footprint demo person` and `footprint demo company` print the full thing, offline.

## Where it looks

| Collector | Source | What it gives |
| --- | --- | --- |
| `phone` | libphonenumber, offline | country, area, carrier, line type, time zone, the formats people write it in |
| `usernames` | 63 sites, `footprint sites` lists them | which likely handles exist, and whether the page shows the name |
| `gravatar` | gravatar.com | a public profile behind an address: display name, location, linked accounts |
| `breaches` | XposedOrNot; HIBP with `HIBP_API_KEY` | which breaches an address appears in, and what leaked |
| `github` | api.github.com | users with that display name, their profile, emails in their public commits |
| `keybase` | keybase.io | people by name or handle, with the accounts they cryptographically proved they own |
| `bluesky`, `wikidata`, `orcid`, `stackexchange` | public APIs | profiles, notable namesakes, researchers, developers with that name |
| `scholar` | OpenAlex | researchers by name, with institutions, fields, citation counts and ORCID |
| `hackernews` | HN Algolia | posts by a given handle, and threads that name the person |
| `code` | GitHub code and commit search | where a given email, handle or domain shows up in public code (needs a token) |
| `search` | Bing, Mojeek | pages that contain the name, the number, or both |
| `domains` | DNS + the page | personal domains (firstlast.com and friends) that resolve, and whether they carry the name |
| `dns` | the resolver | A/AAAA, name servers, mail provider, SPF, DMARC, TXT verifications (what the company uses) |
| `registration` | RDAP | registrar, dates, registrant when not redacted; the owner of an IP block |
| `subdomains` | crt.sh, hackertarget | every host that ever got a certificate or resolves in DNS, with vpn/staging/jira/mail flagged |
| `urlscan` | urlscan.io | public page scans: when, what IP and server, the addresses it has resolved to over time |
| `website` | the site | stack, addresses and numbers on it, social links, robots.txt, security headers, cookies, Wayback pages and files |
| `hosts` | ipwho.is, Shodan InternetDB | location, network, reverse DNS, open ports and CVEs already seen by Shodan |
| `company` | Wikidata, GitHub; OpenCorporates with a key | the organisation's entry, its GitHub org and public members, its registrations |
| `dorks` | offline | the queries to run yourself in Google and the sites that block scripts |

`footprint modules` prints this list. `--modules usernames,gravatar` runs only those,
`--skip search` leaves one out, `--offline` keeps it to phone and dorks.

A few environment variables make it better. `GITHUB_TOKEN` raises the GitHub rate limit and
turns on the code and commit search (the anonymous limit runs out after a couple of people;
if you are logged in with the `gh` CLI its token is used automatically). `HIBP_API_KEY` adds
Have I Been Pwned to the breach check. `OPENCORPORATES_API_KEY` turns on the company registry
lookup, which stopped answering without one.

## A note on phone numbers

Write a phone number with its country code first, so footprint knows where it is from:

```bash
footprint phone "+212 6 12 34 56 78"      # Morocco
footprint phone "+33 6 12 34 56 78"       # France
footprint phone "+1 415 555 0134"         # US / Canada
```

Spaces, dashes and brackets do not matter. If you only have the national form, add the
two-letter country code so it can be read:

```bash
footprint phone "06 12 34 56 78" --country MA
```

## What it cannot do

- Instagram, X, Facebook, LinkedIn, TikTok and Threads do not answer scripts, so footprint
  does not pretend to check them. It hands you the exact queries to run there by hand
  (`footprint dorks`), and the HTML report has them as links.
- Search engines increasingly answer scripts with a CAPTCHA or with junk. footprint keeps
  only results that actually contain the name or the number, so a bad day gives you zero
  web mentions rather than wrong ones. The errors list says when an engine refused.
- The carrier is the one the number range was allocated to. Numbers get ported.
- A lead is a lead. Two people can have the same name, and a handle made from a name can
  belong to anyone. footprint tells you which pages show the name; it does not decide for you.
- It is passive. It cannot tell you where a phone is right now, who owns an unlisted number,
  or anything a login would be needed for.

## Being careful with it

Everything footprint reads is public already. Putting it on one screen is the point, and it
is also the thing to be careful with. Run it on yourself, your own company, or someone who
asked you to. If you are doing this for work, have the authorisation in writing before you
start. If you are helping someone who is being harassed, you are looking for what the
harasser could know, not building a file on anyone.

Nothing leaves your machine except the lookups themselves, which go straight to the sources.
There is no telemetry and no account.

## For scripts and reports

```bash
footprint domain example.com --json example.json --html example.html -q
```

```bash
footprint report example.json
```

The JSON has every finding with its category, confidence, evidence, details and the pivots it
opened. `report` prints it again and writes the HTML. `--all` prints every lead, mention and
query in full instead of the short view.

## Development

```bash
uv sync --extra dev
```

```bash
uv run pytest
```

The tests never touch the network: every site is played by an `httpx.MockTransport`, and the
DNS collector gets a stubbed resolver. `uv.lock` pins every dependency; CI installs from it
with `uv sync --locked` and runs the suite on Linux, macOS and Windows.

Adding a site is one line in `src/footprint/data/sites.json`: the profile URL, how to tell
"exists" from "missing" (a status code, a missing text, a present text, or a JSON field),
and which fields carry the display name. Sites that block scripts were left out on purpose
rather than left in to print noise.

## License

MIT.
